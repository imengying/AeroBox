use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::mpsc,
    task::JoinHandle,
};

// An independent wire peer: enough HTTP/2 to accept one tunnel and optionally ACK PING.
// It deliberately does not use the production h2 driver, and can blackhole PINGs while
// continuing to send DATA, exercising read-idle rather than a fixed-period timer.
struct Peer {
    send: mpsc::UnboundedSender<Vec<u8>>,
    pings: Arc<AtomicUsize>,
    tasks: [JoinHandle<()>; 2],
}
impl Drop for Peer {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}
fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![
        (payload.len() >> 16) as u8,
        (payload.len() >> 8) as u8,
        payload.len() as u8,
        kind,
        flags,
    ];
    frame.extend(stream.to_be_bytes());
    frame.extend(payload);
    frame
}
fn make_peer(responsive: bool) -> (tokio::io::DuplexStream, Peer) {
    make_peer_with_response(responsive, true)
}
fn make_peer_with_response(responsive: bool, respond: bool) -> (tokio::io::DuplexStream, Peer) {
    let (client, server) = tokio::io::duplex(8192);
    let (mut read, mut write) = tokio::io::split(server);
    let (send, mut writes) = mpsc::unbounded_channel::<Vec<u8>>();
    let pings = Arc::new(AtomicUsize::new(0));
    let tx = send.clone();
    let count = pings.clone();
    let reader = tokio::spawn(async move {
        let mut preface = [0; 24];
        read.read_exact(&mut preface).await.unwrap();
        assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        tx.send(frame(4, 0, 0, &[])).unwrap();
        loop {
            let mut header = [0; 9];
            if read.read_exact(&mut header).await.is_err() {
                return;
            }
            let length =
                usize::from(header[0]) << 16 | usize::from(header[1]) << 8 | usize::from(header[2]);
            let mut payload = vec![0; length];
            if read.read_exact(&mut payload).await.is_err() {
                return;
            }
            match (header[3], header[4]) {
                (4, 0) => {
                    let _ = tx.send(frame(4, 1, 0, &[]));
                }
                (1, _) if respond => {
                    // HPACK static entry 8 = :status: 200; no END_STREAM.
                    tx.send(frame(1, 4, 1, &[0x88])).unwrap();
                    tx.send(frame(0, 0, 1, b"R")).unwrap();
                }
                (6, 0) => {
                    count.fetch_add(1, Ordering::SeqCst);
                    if responsive {
                        let _ = tx.send(frame(6, 1, 0, &payload));
                    }
                }
                (7, _) => return,
                _ => {}
            }
        }
    });
    let writer = tokio::spawn(async move {
        while let Some(bytes) = writes.recv().await {
            if write.write_all(&bytes).await.is_err() {
                return;
            }
        }
    });
    (
        client,
        Peer {
            send,
            pings,
            tasks: [reader, writer],
        },
    )
}

#[derive(Debug)]
struct CarrierFailure;
impl std::fmt::Display for CarrierFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("carrier permission revoked")
    }
}
impl std::error::Error for CarrierFailure {}

#[derive(Default)]
struct FailureSwitch {
    failed: std::sync::atomic::AtomicBool,
    waker: futures::task::AtomicWaker,
}
struct FailingCarrier {
    io: tokio::io::DuplexStream,
    switch: Arc<FailureSwitch>,
}
impl tokio::io::AsyncRead for FailingCarrier {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.switch.waker.register(cx.waker());
        if self.switch.failed.load(Ordering::SeqCst) {
            return std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                CarrierFailure,
            )));
        }
        std::pin::Pin::new(&mut self.io).poll_read(cx, buf)
    }
}
impl tokio::io::AsyncWrite for FailingCarrier {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_shutdown(cx)
    }
}
impl aerobox_http2_transport_check::async_stream::AsyncPing for FailingCarrier {
    fn supports_ping(&self) -> bool {
        false
    }
    fn poll_write_ping(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<bool>> {
        std::task::Poll::Ready(Ok(false))
    }
}
impl aerobox_http2_transport_check::async_stream::AsyncStream for FailingCarrier {}

fn contains_carrier_failure(error: &std::io::Error) -> bool {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(error) = source {
        if error.is::<CarrierFailure>()
            || error.downcast_ref::<std::io::Error>().is_some_and(|error| {
                error
                    .get_ref()
                    .is_some_and(|inner| inner.is::<CarrierFailure>())
            })
        {
            return true;
        }
        source = error.source();
    }
    false
}

async fn open_test_stream(
    session: &aerobox_http2_transport_check::client::H2ClientSession,
    connect: bool,
) -> std::io::Result<Box<dyn aerobox_http2_transport_check::async_stream::AsyncStream>> {
    if connect {
        aerobox_http2_transport_check::open_connect_stream(session).await
    } else {
        aerobox_http2_transport_check::open_stream(session).await
    }
}

#[tokio::test]
async fn tunnel_errors_preserve_the_carrier_cause_before_and_after_response_headers() {
    tokio::time::timeout(Duration::from_secs(2), async {
        for connect in [false, true] {
            for operation in ["open", "headers", "read", "write", "shutdown"] {
                if connect && operation == "headers" {
                    continue;
                }
                let (io, _peer) = make_peer_with_response(true, operation != "headers");
                let switch = Arc::new(FailureSwitch::default());
                let session = aerobox_http2_transport_check::client::H2ClientSession::new(
                    Box::new(FailingCarrier {
                        io,
                        switch: switch.clone(),
                    }),
                )
                .await
                .unwrap();
                let mut stream = open_test_stream(&session, connect).await.unwrap();
                if operation != "headers" {
                    assert_eq!(stream.read_u8().await.unwrap(), b'R');
                }
                switch.failed.store(true, Ordering::SeqCst);
                switch.waker.wake();
                while session.is_ready() {
                    tokio::task::yield_now().await;
                }
                let error = match operation {
                    "open" => open_test_stream(&session, connect).await.err().unwrap(),
                    "headers" | "read" => stream.read_u8().await.unwrap_err(),
                    "write" => stream
                        .write_all(b"after carrier failure")
                        .await
                        .unwrap_err(),
                    "shutdown" => stream.shutdown().await.unwrap_err(),
                    _ => unreachable!(),
                };
                assert!(
                    contains_carrier_failure(&error),
                    "connect={connect}, {operation}: {error:?}"
                );
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_remote_stream_reset_is_not_replaced_by_a_later_connection_timeout() {
    let (io, peer) = make_peer(false);
    let (session, mut stream) = aerobox_http2_transport_check::open(
        io,
        Some((Duration::from_secs(10), Duration::from_secs(3))),
    )
    .await
    .unwrap();
    assert_eq!(stream.read_u8().await.unwrap(), b'R');
    peer.send.send(frame(3, 0, 1, &8u32.to_be_bytes())).unwrap();
    let reset = stream.read_u8().await.unwrap_err();
    assert_eq!(
        reset
            .get_ref()
            .unwrap()
            .downcast_ref::<h2::Error>()
            .unwrap()
            .reason(),
        Some(h2::Reason::CANCEL)
    );
    tokio::time::sleep(Duration::from_secs(14)).await;
    assert!(!session.is_ready());
    for error in [
        stream.write_all(b"after reset").await.unwrap_err(),
        stream.shutdown().await.unwrap_err(),
    ] {
        assert_eq!(
            error
                .get_ref()
                .unwrap()
                .downcast_ref::<h2::Error>()
                .unwrap()
                .reason(),
            Some(h2::Reason::CANCEL)
        );
    }
}

#[tokio::test(start_paused = true)]
async fn configured_ping_timeout_closes_an_active_blackholed_tunnel() {
    let (io, peer) = make_peer(false);
    let (session, mut stream) = aerobox_http2_transport_check::open(
        io,
        Some((Duration::from_secs(10), Duration::from_secs(3))),
    )
    .await
    .unwrap();
    assert_eq!(stream.read_u8().await.unwrap(), b'R');
    tokio::time::sleep(Duration::from_secs(9)).await;
    assert_eq!(peer.pings.load(Ordering::SeqCst), 0);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(peer.pings.load(Ordering::SeqCst), 1);
    assert!(session.is_ready());
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(!session.is_ready());
    let error = tokio::time::timeout(Duration::from_secs(1), stream.read_u8())
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
}

#[tokio::test(start_paused = true)]
async fn incoming_data_postpones_ping_and_responsive_idle_peers_stay_open() {
    let (io, peer) = make_peer(false);
    let (session, mut stream) = aerobox_http2_transport_check::open(
        io,
        Some((Duration::from_secs(10), Duration::from_secs(3))),
    )
    .await
    .unwrap();
    assert_eq!(stream.read_u8().await.unwrap(), b'R');
    for _ in 0..4 {
        tokio::time::sleep(Duration::from_secs(8)).await;
        peer.send.send(frame(0, 0, 1, b"D")).unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), b'D');
        assert!(session.is_ready());
    }
    assert_eq!(peer.pings.load(Ordering::SeqCst), 0);
    drop(stream);
    drop(session);
    drop(peer);

    let (io, peer) = make_peer(true);
    let (session, mut stream) = aerobox_http2_transport_check::open(
        io,
        Some((Duration::from_secs(10), Duration::from_secs(3))),
    )
    .await
    .unwrap();
    assert_eq!(stream.read_u8().await.unwrap(), b'R');
    tokio::time::sleep(Duration::from_secs(45)).await;
    assert!(session.is_ready());
    assert!(peer.pings.load(Ordering::SeqCst) >= 3);
}

#[tokio::test(start_paused = true)]
async fn disabled_keepalive_and_default_ping_deadline_match_http2_transport() {
    let (io, peer) = make_peer(false);
    let (session, mut stream) =
        aerobox_http2_transport_check::open(io, Some((Duration::ZERO, Duration::ZERO)))
            .await
            .unwrap();
    assert_eq!(stream.read_u8().await.unwrap(), b'R');
    tokio::time::sleep(Duration::from_secs(90)).await;
    assert_eq!(peer.pings.load(Ordering::SeqCst), 0);
    assert!(session.is_ready());
    drop(stream);
    drop(session);
    drop(peer);

    let (io, peer) = make_peer(false);
    let (session, mut stream) =
        aerobox_http2_transport_check::open(io, Some((Duration::from_secs(10), Duration::ZERO)))
            .await
            .unwrap();
    assert_eq!(stream.read_u8().await.unwrap(), b'R');
    tokio::time::sleep(Duration::from_secs(24)).await;
    assert_eq!(peer.pings.load(Ordering::SeqCst), 1);
    assert!(session.is_ready());
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!session.is_ready());
}

#[tokio::test(start_paused = true)]
async fn ordinary_proxy_sessions_still_retire_without_breaking_active_streams() {
    let (io, peer) = make_peer(false);
    let (session, mut stream) = aerobox_http2_transport_check::open(io, None).await.unwrap();
    assert_eq!(stream.read_u8().await.unwrap(), b'R');
    tokio::time::sleep(Duration::from_secs(36)).await;
    assert_eq!(peer.pings.load(Ordering::SeqCst), 1);
    assert!(!session.is_ready());
    peer.send.send(frame(0, 0, 1, b"D")).unwrap();
    assert_eq!(stream.read_u8().await.unwrap(), b'D');
}

#[tokio::test(start_paused = true)]
async fn grpc_idle_ping_policy_tracks_stream_creation_and_removal() {
    for permit in [false, true] {
        let (io, peer) = make_peer(true);
        let session = aerobox_http2_transport_check::transport_session(
            io,
            Duration::from_secs(10),
            Duration::from_secs(3),
            permit,
        )
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_secs(35)).await;
        let idle_pings = peer.pings.load(Ordering::SeqCst);
        assert_eq!(idle_pings > 0, permit, "idle session, permit={permit}");
        assert!(session.is_ready());

        let mut stream = aerobox_http2_transport_check::open_stream(&session)
            .await
            .unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), b'R');
        tokio::time::sleep(Duration::from_secs(11)).await;
        assert!(
            peer.pings.load(Ordering::SeqCst) > idle_pings,
            "active stream must be checked"
        );
        drop(stream);
        tokio::task::yield_now().await;
        let after_close = peer.pings.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_secs(35)).await;
        assert_eq!(
            peer.pings.load(Ordering::SeqCst) > after_close,
            permit,
            "last stream closed, permit={permit}"
        );
        assert!(session.is_ready());
    }
    let (io, peer) = make_peer(false);
    let session = aerobox_http2_transport_check::transport_session(
        io,
        Duration::from_secs(10),
        Duration::from_secs(3),
        true,
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_secs(14)).await;
    assert_eq!(peer.pings.load(Ordering::SeqCst), 1);
    assert!(
        !session.is_ready(),
        "unanswered PING also closes an idle permitted session"
    );
}

#[tokio::test(start_paused = true)]
async fn http_proxy_timeouts_reach_the_active_connection() {
    use aerobox_http2_transport_check::{
        config::HttpVersion, connect_http_proxy, dial_options::DialDuration,
        http_proxy::HttpClientOptions,
    };
    let (io, peer) = make_peer(false);
    let mut result = connect_http_proxy(
        HttpVersion::H2,
        HttpClientOptions {
            idle_timeout: Some(DialDuration(Duration::from_secs(10))),
            ping_timeout: Some(DialDuration(Duration::from_secs(3))),
            ..Default::default()
        },
        Some(b"h2"),
        io,
    )
    .await
    .unwrap();
    assert_eq!(result.client_stream.read_u8().await.unwrap(), b'R');
    tokio::time::sleep(Duration::from_secs(14)).await;
    assert_eq!(peer.pings.load(Ordering::SeqCst), 1);
    let error = result.client_stream.read_u8().await.unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
}
