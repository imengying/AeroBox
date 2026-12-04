use super::*;
use futures::task::AtomicWaker;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

const PASSWORD: &str = "gecko-test-password";

fn source(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

fn fragment(id: u8, index: u8, count: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![0x80, id, (index << 4) | count, 0, 3, 9, 8, 7];
    frame.extend_from_slice(payload);
    frame
}

fn official_vectors() -> serde_json::Value {
    serde_json::from_str(include_str!(
        "../../../tests/network/fixtures/tuic-peer/gecko-vectors/vectors.json"
    ))
    .unwrap()
}

fn hex(value: &str) -> Vec<u8> {
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn official_sing_quic_wire_vectors_reassemble_out_of_order() {
    let vectors = official_vectors();
    for vector in vectors["vectors"].as_array().unwrap() {
        let mut reassembly = Reassembly::default();
        let mut decoded = Vec::new();
        for frame in vector["frames"].as_array().unwrap().iter().rev() {
            let mut wire = hex(frame.as_str().unwrap());
            let length =
                salamander::decode(vectors["password"].as_str().unwrap(), &mut wire).unwrap();
            if let Some(packet) = reassembly.decode(source(443), &wire[..length], Instant::now()) {
                decoded.push(packet);
            }
        }
        assert_eq!(
            decoded,
            [hex(vector["payload"].as_str().unwrap())],
            "{}",
            vector["name"]
        );
        assert!(reassembly.entries.is_empty());
        assert_eq!(reassembly.bytes, 0);
    }
}

#[test]
fn fragments_are_isolated_by_source_and_expire_without_accepting_conflicts() {
    let now = Instant::now();
    let mut reassembly = Reassembly::default();
    for malformed in [
        vec![],
        vec![0x80],
        vec![0x80, 1, 1, 0, 0],
        vec![0x80, 1, 9, 0, 0],
        vec![0x80, 1, 0x22, 0, 0],
        vec![0x80, 1, 2, 0xff, 0xff],
    ] {
        assert!(reassembly.decode(source(1), &malformed, now).is_none());
    }
    assert!(reassembly.entries.is_empty());
    assert!(
        reassembly
            .decode(source(1), &fragment(4, 0, 2, b"one-"), now)
            .is_none()
    );
    assert!(
        reassembly
            .decode(source(1), &fragment(4, 0, 2, b"poison"), now)
            .is_none()
    );
    assert!(
        reassembly
            .decode(source(1), &fragment(4, 1, 3, b"wrong-count"), now)
            .is_none()
    );
    assert!(
        reassembly
            .decode(source(2), &fragment(4, 1, 2, b"two"), now)
            .is_none()
    );
    assert_eq!(
        reassembly.decode(source(1), &fragment(4, 1, 2, b"one"), now),
        Some(b"one-one".to_vec())
    );
    assert_eq!(
        reassembly.decode(source(2), &fragment(4, 0, 2, b"two-"), now),
        Some(b"two-two".to_vec())
    );
    assert_eq!(reassembly.bytes, 0);

    assert!(
        reassembly
            .decode(source(1), &fragment(9, 0, 2, b"expired"), now)
            .is_none()
    );
    // A late tail cannot complete a packet whose first fragment has expired.
    let later = now + REASSEMBLY_TTL;
    assert!(
        reassembly
            .decode(source(1), &fragment(9, 1, 2, b"tail"), later)
            .is_none()
    );
    assert_eq!(reassembly.bytes, 4);
    reassembly.expire(later + REASSEMBLY_TTL);
    assert!(reassembly.entries.is_empty());
    assert_eq!(reassembly.bytes, 0);
}

#[test]
fn incomplete_packets_have_per_source_global_and_byte_limits() {
    let now = Instant::now();
    let mut reassembly = Reassembly::default();
    for id in 0..MAX_PER_SOURCE as u8 + 1 {
        assert!(
            reassembly
                .decode(source(1), &fragment(id, 0, 2, b"held"), now)
                .is_none()
        );
    }
    assert_eq!(reassembly.entries.len(), MAX_PER_SOURCE);
    assert_eq!(reassembly.bytes, MAX_PER_SOURCE * 4);
    assert_eq!(
        reassembly.decode(source(1), &fragment(0, 1, 2, b"done"), now),
        Some(b"helddone".to_vec())
    );
    for port in 2..100 {
        reassembly.decode(source(port), &fragment(1, 0, 2, b"held"), now);
    }
    assert_eq!(reassembly.entries.len(), MAX_REASSEMBLY);
    assert_eq!(reassembly.bytes, MAX_REASSEMBLY * 4);

    let mut reassembly = Reassembly::default();
    let large = vec![1; 60_000];
    for port in 1..=20 {
        reassembly.decode(source(port), &fragment(1, 0, 2, &large), now);
        assert!(reassembly.bytes <= MAX_REASSEMBLY_BYTES);
    }
    assert_eq!(reassembly.entries.len(), MAX_REASSEMBLY_BYTES / large.len());
    // An oversized reconstructed datagram releases its entire partial entry.
    let before = reassembly.bytes;
    assert!(
        reassembly
            .decode(source(1), &fragment(1, 1, 2, &large), now)
            .is_none()
    );
    assert_eq!(reassembly.bytes, before - large.len());
    reassembly.expire(now + REASSEMBLY_TTL);
    assert_eq!(reassembly.bytes, 0);
    assert!(reassembly.entries.is_empty());
}

#[derive(Debug, Default)]
struct Socket {
    budget: AtomicUsize,
    failed: AtomicBool,
    writes: Mutex<Vec<Vec<u8>>>,
    incoming: Mutex<VecDeque<(RecvMeta, Vec<u8>)>>,
    writer: AtomicWaker,
    reader: AtomicWaker,
}

impl Socket {
    fn allow(&self, count: usize) {
        self.budget.store(count, Ordering::Release);
        self.writer.wake();
    }

    fn receive(&self, addr: SocketAddr, wire: Vec<u8>, stride: usize) {
        self.incoming.lock().push_back((
            RecvMeta {
                addr,
                len: wire.len(),
                stride,
                ecn: Some(EcnCodepoint::Ect0),
                dst_ip: Some("127.0.0.2".parse().unwrap()),
            },
            wire,
        ));
        self.reader.wake();
    }
}

#[derive(Debug)]
struct Poller(Arc<Socket>);

impl UdpPoller for Poller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.writer.register(cx.waker());
        if self.0.failed.load(Ordering::Acquire) {
            Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
        } else if self.0.budget.load(Ordering::Acquire) > 0 {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
}

impl AsyncUdpSocket for Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Poller(self))
    }
    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if self.failed.load(Ordering::Acquire) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.budget
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
            .map_err(|_| io::Error::from(io::ErrorKind::WouldBlock))?;
        assert_eq!(transmit.destination, source(443));
        assert!(transmit.segment_size.is_none());
        self.writes.lock().push(transmit.contents.to_vec());
        Ok(())
    }
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.reader.register(cx.waker());
        let Some((meta, bytes)) = self.incoming.lock().pop_front() else {
            return Poll::Pending;
        };
        assert!(bufs[0].len() >= bytes.len());
        bufs[0][..bytes.len()].copy_from_slice(&bytes);
        metas[0] = meta;
        Poll::Ready(Ok(1))
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(source(1000))
    }
}

fn send(socket: &dyn AsyncUdpSocket, payload: &[u8]) -> io::Result<()> {
    socket.try_send(&Transmit {
        destination: source(443),
        contents: payload,
        ecn: None,
        segment_size: None,
        src_ip: None,
    })
}

#[tokio::test]
async fn partial_writes_keep_the_same_fragments_bound_queue_and_wake_waiters() {
    for (size, accepted) in [(1200, MAX_SEND_BATCHES), (MAX_DATAGRAM, 3)] {
        let inner = Arc::new(Socket::default());
        let written_prefix = usize::from(size == 1200);
        inner.allow(written_prefix);
        let socket = Gecko::wrap(inner.clone(), Secret(PASSWORD.into()), 2048, 2048).unwrap();
        let mut expected = Vec::new();
        for sequence in 0..accepted {
            let mut payload = vec![sequence as u8; size];
            payload[0] = 0xc0;
            send(socket.as_ref(), &payload).unwrap();
            expected.push(payload);
        }
        assert_eq!(inner.writes.lock().len(), written_prefix);
        assert_eq!(
            send(socket.as_ref(), b"full").unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        let mut poller = socket.clone().create_io_poller();
        assert!(
            poller
                .as_mut()
                .poll_writable(&mut Context::from_waker(std::task::Waker::noop()))
                .is_pending()
        );
        inner.allow(usize::MAX);
        tokio::time::timeout(
            Duration::from_secs(2),
            poll_fn(|cx| poller.as_mut().poll_writable(cx)),
        )
        .await
        .unwrap()
        .unwrap();

        let mut reassembly = Reassembly::default();
        let mut actual = Vec::new();
        for mut wire in std::mem::take(&mut *inner.writes.lock()) {
            if size == 1200 {
                assert_eq!(wire.len(), 2048);
            } else {
                assert!(wire.len() > 2048, "the padding target is not a hard MTU");
            }
            let size = salamander::decode(PASSWORD, &mut wire).unwrap();
            if let Some(packet) = reassembly.decode(source(443), &wire[..size], Instant::now()) {
                actual.push(packet);
            }
        }
        assert_eq!(actual, expected);
        assert!(
            reassembly.entries.is_empty(),
            "a retransmitted prefix must not leave phantom fragments"
        );
        if size == 1200 {
            for _ in 0..255 {
                send(socket.as_ref(), b"short header").unwrap();
            }
            assert_eq!(inner.writes.lock().len(), 255);
            inner.writes.lock().clear();
            send(socket.as_ref(), &[0xc0; 1200]).unwrap();
            for mut wire in std::mem::take(&mut *inner.writes.lock()) {
                salamander::decode(PASSWORD, &mut wire).unwrap();
                assert_eq!(wire[0], 0x80);
                assert_eq!(
                    wire[1],
                    (accepted + 1) as u8,
                    "short-header traffic must not cycle the fragmented message ID"
                );
            }
        }
        inner.failed.store(true, Ordering::Release);
        assert_eq!(
            send(socket.as_ref(), b"fail").unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(
            poll_fn(|cx| poller.as_mut().poll_writable(cx))
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(
            send(socket.as_ref(), b"again").unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }
}

#[tokio::test]
async fn receive_gro_preserves_datagrams_and_discards_oversized_packets_whole() {
    let vectors = official_vectors();
    let password = vectors["password"].as_str().unwrap();
    let padded = vectors["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|vector| vector["name"] == "maximum-padding-target")
        .unwrap();
    let inner = Arc::new(Socket::default());
    let socket = Gecko::wrap(inner.clone(), Secret(password.into()), 512, 1200).unwrap();
    // Official 2048-byte fragments, larger than Quinn's receive buffer below,
    // in reverse order inside one GRO aggregate. Reassembly must see each full
    // wire datagram before copying the recovered 1200-byte packet to Quinn.
    let wire = padded["frames"]
        .as_array()
        .unwrap()
        .iter()
        .rev()
        .flat_map(|frame| {
            let bytes = hex(frame.as_str().unwrap());
            assert_eq!(bytes.len(), 2048);
            bytes
        })
        .collect();
    inner.receive(source(443), wire, 2048);
    // A short-header aggregate must be split into individual Quinn datagrams.
    let short = [vec![0x41; 60], vec![0x42; 60]];
    let wire: Vec<_> = short
        .iter()
        .flat_map(|packet| salamander::encode(password, packet))
        .collect();
    inner.receive(source(444), wire, 68);
    let mut buffer = vec![0; 1280];
    let mut meta = [RecvMeta::default()];
    for expected in [
        hex(padded["payload"].as_str().unwrap()),
        short[0].clone(),
        short[1].clone(),
    ] {
        let count =
            poll_fn(|cx| socket.poll_recv(cx, &mut [IoSliceMut::new(&mut buffer)], &mut meta))
                .await
                .unwrap();
        assert_eq!(count, 1);
        assert_eq!(&buffer[..meta[0].len], expected);
        assert_eq!(meta[0].stride, expected.len());
        assert_eq!(
            meta[0].addr,
            source(if expected.len() == 1200 { 443 } else { 444 })
        );
        assert_eq!(meta[0].ecn, Some(EcnCodepoint::Ect0));
        assert_eq!(meta[0].dst_ip, Some("127.0.0.2".parse().unwrap()));
    }
    inner.receive(source(443), salamander::encode(password, &[0x40; 1400]), 0);
    inner.receive(source(443), salamander::encode(password, b"valid"), 0);
    poll_fn(|cx| socket.poll_recv(cx, &mut [IoSliceMut::new(&mut buffer)], &mut meta))
        .await
        .unwrap();
    assert_eq!(&buffer[..meta[0].len], b"valid");
}

#[tokio::test]
async fn dropping_a_hopped_socket_or_network_lifetime_releases_pending_driver() {
    for cancel_network in [false, true] {
        let owner = crate::net::network_tasks::NetworkLifetime::default();
        let inner = Arc::new(Socket::default());
        let weak = Arc::downgrade(&inner);
        let socket = owner
            .scope(async {
                Gecko::wrap(inner.clone(), Secret(PASSWORD.into()), 512, 1200).unwrap()
            })
            .await;
        send(socket.as_ref(), &[0xc0; 1200]).unwrap();
        tokio::task::yield_now().await;
        if cancel_network {
            owner.cancel();
            tokio::time::timeout(Duration::from_secs(2), owner.wait())
                .await
                .unwrap();
        }
        drop(socket);
        drop(inner);
        tokio::time::timeout(Duration::from_secs(2), async {
            while weak.upgrade().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the send queue and timer retained a retired UDP socket");
        owner.cancel();
        owner.wait().await;
    }
}
