// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Stream endpoint: exchanges Ethernet frames with a peer over a Unix stream
//! socket. Each frame is preceded by its length as a 32-bit big-endian
//! integer, the framing QEMU's stream netdev uses.

use crate::BufferAccess;
use crate::Endpoint;
use crate::Queue;
use crate::QueueConfig;
use crate::RssConfig;
use crate::RxId;
use crate::RxMetadata;
use crate::TxError;
use crate::TxId;
use crate::TxSegment;
use crate::linearize;
use crate::next_packet;
use crate::resolve::ResolveEndpointParams;
use crate::resolve::ResolvedEndpoint;
use async_trait::async_trait;
use futures::AsyncRead;
use futures::AsyncWrite;
use inspect::InspectMut;
use net_backend_resources::stream::StreamHandle;
use pal_async::socket::PolledSocket;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Context;
use std::task::Poll;
use std::task::Waker;
use unix_socket::UnixStream;
use vm_resource::ResolveResource;
use vm_resource::declare_static_resolver;
use vm_resource::kind::NetEndpointHandleKind;

const LENGTH_PREFIX: usize = 4;
const MIN_FRAME: usize = 14;
const MAX_FRAME: usize = 65535;
const MAX_FRAMES_PER_POLL: usize = 64;
const MAX_UNSENT: usize = 4 << 20;

pub struct StreamResolver;

declare_static_resolver! {
    StreamResolver,
    (NetEndpointHandleKind, StreamHandle),
}

impl ResolveResource<NetEndpointHandleKind, StreamHandle> for StreamResolver {
    type Output = ResolvedEndpoint;
    type Error = io::Error;

    fn resolve(
        &self,
        resource: StreamHandle,
        _input: ResolveEndpointParams,
    ) -> Result<Self::Output, Self::Error> {
        let socket = UnixStream::connect(&resource.path)?;
        Ok(StreamEndpoint::new(socket).into())
    }
}

/// The connection and the bytes in flight, kept by the endpoint while no queue
/// is using them, so a frame cut in half by a queue restart is not lost.
struct Connection {
    /// `None` once the peer is gone.
    socket: Option<UnixStream>,
    received: Vec<u8>,
    unsent: VecDeque<u8>,
}

/// An endpoint that exchanges frames with the peer of a Unix stream socket.
#[derive(InspectMut)]
#[inspect(skip)]
pub struct StreamEndpoint {
    connection: Arc<Mutex<Option<Connection>>>,
}

impl StreamEndpoint {
    /// Returns a new endpoint using `socket`.
    pub fn new(socket: UnixStream) -> Self {
        Self {
            connection: Arc::new(Mutex::new(Some(Connection {
                socket: Some(socket),
                received: Vec::new(),
                unsent: VecDeque::new(),
            }))),
        }
    }
}

#[async_trait]
impl Endpoint for StreamEndpoint {
    fn endpoint_type(&self) -> &'static str {
        "stream"
    }

    async fn get_queues(
        &mut self,
        config: Vec<QueueConfig>,
        _rss: Option<&RssConfig<'_>>,
        queues: &mut Vec<Box<dyn Queue>>,
    ) -> anyhow::Result<()> {
        let [config] = <[QueueConfig; 1]>::try_from(config)
            .map_err(|_| anyhow::anyhow!("the stream endpoint has one queue"))?;
        let connection = self.connection.lock().take().ok_or_else(|| {
            anyhow::anyhow!("the stream endpoint's connection is in use or was lost")
        })?;
        let socket = connection
            .socket
            .map(|socket| PolledSocket::new(&config.driver, socket))
            .transpose()?;
        queues.push(Box::new(StreamQueue {
            socket,
            received: connection.received,
            unsent: connection.unsent,
            rx_avail: VecDeque::new(),
            rx_done: VecDeque::new(),
            home: self.connection.clone(),
        }));
        Ok(())
    }

    async fn stop(&mut self) {}

    fn is_ordered(&self) -> bool {
        true
    }
}

#[derive(InspectMut)]
#[inspect(skip)]
struct StreamQueue {
    socket: Option<PolledSocket<UnixStream>>,
    received: Vec<u8>,
    unsent: VecDeque<u8>,
    rx_avail: VecDeque<RxId>,
    rx_done: VecDeque<RxId>,
    home: Arc<Mutex<Option<Connection>>>,
}

impl Drop for StreamQueue {
    fn drop(&mut self) {
        *self.home.lock() = Some(Connection {
            socket: self.socket.take().map(PolledSocket::into_inner),
            received: std::mem::take(&mut self.received),
            unsent: std::mem::take(&mut self.unsent),
        });
    }
}

impl StreamQueue {
    fn send_unsent(&mut self, cx: &mut Context<'_>) {
        while !self.unsent.is_empty() {
            let Some(socket) = &mut self.socket else {
                return;
            };
            let (front, _) = self.unsent.as_slices();
            match Pin::new(socket).poll_write(cx, front) {
                Poll::Ready(Ok(n)) if n > 0 => {
                    self.unsent.drain(..n);
                }
                Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::Interrupted => {}
                Poll::Ready(result) => {
                    tracing::warn!(?result, "stream endpoint send failed, closing");
                    self.close();
                }
                Poll::Pending => break,
            }
        }
    }

    /// Drops the connection. Frames that already arrived whole still reach
    /// the guest, and nothing more is sent or read.
    fn close(&mut self) {
        self.socket = None;
        self.unsent.clear();
    }

    /// Returns the length of the frame at the front of `received`, once all of
    /// it has arrived.
    fn next_frame_len(&mut self) -> Option<usize> {
        let prefix = self.received.first_chunk::<LENGTH_PREFIX>()?;
        let len = u32::from_be_bytes(*prefix) as usize;
        if !(MIN_FRAME..=MAX_FRAME).contains(&len) {
            tracing::warn!(
                len,
                "stream endpoint peer sent a frame of invalid size, closing"
            );
            self.close();
            self.received.clear();
            return None;
        }
        (self.received.len() >= LENGTH_PREFIX + len).then_some(len)
    }

    fn receive(&mut self, cx: &mut Context<'_>, pool: &mut dyn BufferAccess) {
        for _ in 0..MAX_FRAMES_PER_POLL {
            if let Some(len) = self.next_frame_len() {
                let Some(&rx_id) = self.rx_avail.front() else {
                    return;
                };
                let frame = &self.received[LENGTH_PREFIX..LENGTH_PREFIX + len];
                if len <= pool.capacity(rx_id) as usize {
                    pool.write_packet(
                        rx_id,
                        &RxMetadata {
                            offset: 0,
                            len,
                            ..Default::default()
                        },
                        frame,
                    );
                    self.rx_avail.pop_front();
                    self.rx_done.push_back(rx_id);
                }
                self.received.drain(..LENGTH_PREFIX + len);
                continue;
            }
            let Some(socket) = &mut self.socket else {
                return;
            };
            let mut chunk = [0; 16384];
            match Pin::new(socket).poll_read(cx, &mut chunk) {
                Poll::Ready(Ok(n)) if n > 0 => self.received.extend_from_slice(&chunk[..n]),
                Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::Interrupted => {}
                Poll::Ready(result) => {
                    tracing::warn!(?result, "stream endpoint peer closed the connection");
                    self.close();
                    return;
                }
                Poll::Pending => return,
            }
        }
        cx.waker().wake_by_ref();
    }
}

impl Queue for StreamQueue {
    fn poll_ready(&mut self, cx: &mut Context<'_>, pool: &mut dyn BufferAccess) -> Poll<()> {
        self.send_unsent(cx);
        self.receive(cx, pool);
        if self.rx_done.is_empty() {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    }

    fn rx_avail(&mut self, _pool: &mut dyn BufferAccess, done: &[RxId]) {
        self.rx_avail.extend(done);
    }

    fn rx_poll(
        &mut self,
        _pool: &mut dyn BufferAccess,
        packets: &mut [RxId],
    ) -> anyhow::Result<usize> {
        let n = packets.len().min(self.rx_done.len());
        for (d, s) in packets.iter_mut().zip(self.rx_done.drain(..n)) {
            *d = s;
        }
        Ok(n)
    }

    fn tx_avail(
        &mut self,
        pool: &mut dyn BufferAccess,
        mut segments: &[TxSegment],
    ) -> anyhow::Result<(bool, usize)> {
        let total = segments.len();
        while !segments.is_empty() {
            let (head, _, rest) = next_packet(segments);
            let len = head.len as usize;
            if self.socket.is_none()
                || !(MIN_FRAME..=MAX_FRAME).contains(&len)
                || self.unsent.len() + LENGTH_PREFIX + len > MAX_UNSENT
            {
                segments = rest;
                continue;
            }
            let Ok(frame) = linearize(pool, &mut segments) else {
                segments = rest;
                continue;
            };
            self.unsent.extend((frame.len() as u32).to_be_bytes());
            self.unsent.extend(frame);
        }
        self.send_unsent(&mut Context::from_waker(Waker::noop()));
        Ok((true, total))
    }

    fn tx_poll(
        &mut self,
        _pool: &mut dyn BufferAccess,
        _done: &mut [TxId],
    ) -> Result<usize, TxError> {
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TxMetadata;
    use crate::TxSegmentType;
    use crate::tests::Bufs;
    use guestmem::GuestMemory;
    use pal_async::DefaultDriver;
    use std::future::poll_fn;
    use std::io::Read;
    use std::io::Write;

    const PATIENCE: usize = 5000;

    struct Link {
        endpoint: StreamEndpoint,
        peer: UnixStream,
        pool: Bufs,
        driver: DefaultDriver,
    }

    impl Link {
        fn new(driver: DefaultDriver) -> Self {
            let (socket, peer) = UnixStream::pair().unwrap();
            peer.set_nonblocking(true).unwrap();
            Self {
                endpoint: StreamEndpoint::new(socket),
                peer,
                pool: Bufs::new(GuestMemory::allocate(128 * 1024)),
                driver,
            }
        }

        async fn queue(&mut self) -> Box<dyn Queue> {
            let mut queues = Vec::new();
            self.endpoint
                .get_queues(
                    vec![QueueConfig {
                        driver: Box::new(self.driver.clone()),
                        enabled_rx_offloads: Default::default(),
                    }],
                    None,
                    &mut queues,
                )
                .await
                .unwrap();
            queues.pop().unwrap()
        }

        /// Waits until the queue reports that it has frames for the guest.
        async fn ready(&mut self, queue: &mut dyn Queue) {
            let mut timer = pal_async::timer::PolledTimer::new(&self.driver);
            let ready = poll_fn(|cx| queue.poll_ready(cx, &mut self.pool));
            let timeout = timer.sleep(std::time::Duration::from_secs(10));
            match futures::future::select(std::pin::pin!(timeout), std::pin::pin!(ready)).await {
                futures::future::Either::Left(_) => panic!("the queue never became ready"),
                futures::future::Either::Right(_) => {}
            }
        }

        async fn poll_once(&mut self, queue: &mut dyn Queue) {
            let _ = poll_fn(|cx| Poll::Ready(queue.poll_ready(cx, &mut self.pool))).await;
            pal_async::timer::PolledTimer::new(&self.driver)
                .sleep(std::time::Duration::from_millis(1))
                .await;
        }

        /// Returns the ids of the first `count` receive buffers the guest gets.
        async fn received(&mut self, queue: &mut dyn Queue, count: usize) -> Vec<u32> {
            let mut ids = Vec::new();
            while ids.len() < count {
                self.ready(queue).await;
                let mut done = [RxId(0); 4];
                let n = queue.rx_poll(&mut self.pool, &mut done).unwrap();
                assert!(n > 0, "the queue was ready with nothing for the guest");
                ids.extend(done[..n].iter().map(|id| id.0));
            }
            ids
        }

        fn frame_in(&self, id: u32) -> Vec<u8> {
            let len = self.pool.rx_metadata(RxId(id)).unwrap().len;
            let mut frame = vec![0; len];
            self.pool
                .guest_memory()
                .read_at(id as u64 * 2048, &mut frame)
                .unwrap();
            frame
        }

        /// Sends `frame` from the guest, through guest memory at address 0.
        fn send_from_guest(&mut self, queue: &mut dyn Queue, frame: &[u8]) {
            self.pool.guest_memory().write_at(0, frame).unwrap();
            let segment = TxSegment {
                ty: TxSegmentType::Head(TxMetadata {
                    id: TxId(7),
                    segment_count: 1,
                    len: frame.len() as u32,
                    ..Default::default()
                }),
                gpa: 0,
                len: frame.len() as u32,
            };
            assert_eq!(
                queue.tx_avail(&mut self.pool, &[segment]).unwrap(),
                (true, 1)
            );
        }

        /// Returns the bytes the peer reads until `want` have arrived or the
        /// connection closes, or until patience runs out.
        async fn peer_reads(&mut self, queue: &mut dyn Queue, want: usize) -> Vec<u8> {
            let mut got = Vec::new();
            for _ in 0..PATIENCE {
                self.poll_once(queue).await;
                let mut chunk = [0; 65536];
                match self.peer.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => got.extend_from_slice(&chunk[..n]),
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                    Err(err) => panic!("read from the peer: {err}"),
                }
                if got.len() >= want {
                    break;
                }
            }
            got
        }
    }

    fn framed(frame: &[u8]) -> Vec<u8> {
        let mut bytes = (frame.len() as u32).to_be_bytes().to_vec();
        bytes.extend_from_slice(frame);
        bytes
    }

    #[pal_async::async_test]
    async fn frames_from_the_peer_reach_the_guest(driver: DefaultDriver) {
        let mut link = Link::new(driver);
        let mut queue = link.queue().await;
        queue.rx_avail(&mut link.pool, &[RxId(1), RxId(2)]);

        let mut bytes = framed(b"the first frame");
        bytes.extend(framed(b"the second frame"));
        link.peer.write_all(&bytes).unwrap();

        assert_eq!(link.received(queue.as_mut(), 2).await, [1, 2]);
        assert_eq!(link.frame_in(1), b"the first frame");
        assert_eq!(link.frame_in(2), b"the second frame");
    }

    #[pal_async::async_test]
    async fn frames_from_the_guest_reach_the_peer(driver: DefaultDriver) {
        let mut link = Link::new(driver);
        let mut queue = link.queue().await;

        link.send_from_guest(queue.as_mut(), b"a frame from the guest");

        let want = framed(b"a frame from the guest");
        assert_eq!(link.peer_reads(queue.as_mut(), want.len()).await, want);
    }

    #[pal_async::async_test]
    async fn a_frame_cut_by_a_queue_restart_is_kept(driver: DefaultDriver) {
        for cut in [2, 9] {
            let mut link = Link::new(driver.clone());
            let bytes = framed(b"one whole frame");
            let (start, rest) = bytes.split_at(cut);
            link.peer.write_all(start).unwrap();

            let mut restarts = 0;
            loop {
                let mut queue = link.queue().await;
                queue.rx_avail(&mut link.pool, &[RxId(1)]);
                for _ in 0..20 {
                    link.poll_once(queue.as_mut()).await;
                }
                drop(queue);
                let connection = link.endpoint.connection.lock();
                if connection.as_ref().unwrap().received == start {
                    break;
                }
                restarts += 1;
                assert!(restarts < 500, "cut at {cut}: the start never arrived");
            }

            let mut queue = link.queue().await;
            queue.rx_avail(&mut link.pool, &[RxId(3)]);
            link.peer.write_all(rest).unwrap();
            assert_eq!(link.received(queue.as_mut(), 1).await, [3], "cut at {cut}");
            assert_eq!(link.frame_in(3), b"one whole frame", "cut at {cut}");
        }
    }

    #[pal_async::async_test]
    async fn frames_held_back_by_a_slow_peer_are_sent_when_it_catches_up(driver: DefaultDriver) {
        struct Woken(std::sync::atomic::AtomicBool);
        impl std::task::Wake for Woken {
            fn wake(self: Arc<Self>) {
                self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }

        let mut link = Link::new(driver);
        let mut queue = link.queue().await;
        for _ in 0..20 {
            link.poll_once(queue.as_mut()).await;
        }
        let mut want = Vec::new();
        for fill in 0..64u8 {
            let frame = vec![fill; 60000];
            link.send_from_guest(queue.as_mut(), &frame);
            want.extend(framed(&frame));
        }

        for _ in 0..20 {
            link.poll_once(queue.as_mut()).await;
        }
        let woken = Arc::new(Woken(false.into()));
        let waker = Waker::from(woken.clone());
        let _ = queue.poll_ready(&mut Context::from_waker(&waker), &mut link.pool);
        assert!(
            !woken.0.load(std::sync::atomic::Ordering::SeqCst),
            "the queue was woken before the peer made room"
        );

        let mut got = Vec::new();
        let mut chunk = vec![0; 65536];
        for _ in 0..PATIENCE {
            match link.peer.read(&mut chunk) {
                Ok(n) => got.extend_from_slice(&chunk[..n]),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                Err(err) => panic!("read from the peer: {err}"),
            }
            if woken.0.load(std::sync::atomic::Ordering::SeqCst) || got.len() == want.len() {
                break;
            }
            pal_async::timer::PolledTimer::new(&link.driver)
                .sleep(std::time::Duration::from_millis(1))
                .await;
        }
        // Where the socket took every frame at once, nothing was held back.
        assert!(
            woken.0.load(std::sync::atomic::Ordering::SeqCst) || got.len() == want.len(),
            "the peer read {} of {} bytes and the queue was not woken to send the rest",
            got.len(),
            want.len()
        );

        drop(queue);
        let mut queue = link.queue().await;
        let rest = link
            .peer_reads(queue.as_mut(), want.len() - got.len())
            .await;
        got.extend(rest);
        assert!(
            got == want,
            "the peer read {} bytes, want {}",
            got.len(),
            want.len()
        );
    }

    #[pal_async::async_test]
    async fn a_frame_too_short_to_be_ethernet_from_the_guest_is_dropped(driver: DefaultDriver) {
        let mut link = Link::new(driver);
        let mut queue = link.queue().await;

        link.send_from_guest(queue.as_mut(), b"thirteen byte");
        link.send_from_guest(queue.as_mut(), b"fourteen bytes");
        let want = framed(b"fourteen bytes");
        assert_eq!(link.peer_reads(queue.as_mut(), want.len()).await, want);
    }

    #[pal_async::async_test]
    async fn a_frame_in_unreadable_guest_memory_is_skipped(driver: DefaultDriver) {
        let mut link = Link::new(driver);
        let mut queue = link.queue().await;
        link.pool
            .guest_memory()
            .write_at(0, b"a readable frame")
            .unwrap();

        let segment = |gpa| TxSegment {
            ty: TxSegmentType::Head(TxMetadata {
                id: TxId(7),
                segment_count: 1,
                len: 16,
                ..Default::default()
            }),
            gpa,
            len: 16,
        };
        let sent = queue.tx_avail(&mut link.pool, &[segment(1 << 40), segment(0)]);
        assert_eq!(sent.unwrap(), (true, 2));

        let want = framed(b"a readable frame");
        assert_eq!(link.peer_reads(queue.as_mut(), want.len()).await, want);
    }

    #[pal_async::async_test]
    async fn a_frame_of_invalid_size_from_the_peer_closes_the_connection(driver: DefaultDriver) {
        for len in [0, MIN_FRAME as u32 - 1, MAX_FRAME as u32 + 1] {
            let mut link = Link::new(driver.clone());
            let mut queue = link.queue().await;
            queue.rx_avail(&mut link.pool, &[RxId(1), RxId(2)]);

            let mut bytes = framed(b"a whole frame first");
            bytes.extend(len.to_be_bytes());
            link.peer.write_all(&bytes).unwrap();
            assert_eq!(link.received(queue.as_mut(), 1).await, [1], "length {len}");
            assert_eq!(
                link.peer_reads(queue.as_mut(), 1).await,
                b"",
                "length {len}"
            );
            assert!(link.peer.read(&mut [0; 1]).is_ok_and(|n| n == 0));

            drop(queue);
            let mut restarted = link.queue().await;
            link.poll_once(restarted.as_mut()).await;
        }
    }
}
