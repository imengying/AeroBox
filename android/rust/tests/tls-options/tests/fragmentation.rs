use aerobox_tls_options_check::{
    async_stream::{AsyncPing, AsyncStream},
    fragmented,
    tls::{TlsClientOptions, TlsKeyExchangeGroups},
    try_create_client_config_with_options,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use rustls::{ClientConnection, HandshakeKind, ServerConfig, ServerConnection};
use std::{
    io::{self, Read, Write},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::Instant;

const CERT: &[u8] = include_bytes!("../../../../../crates/aerobox-crypto/tests/fixtures/ecdsa-cert.der");
const KEY: &[u8] = include_bytes!("../../../../../crates/aerobox-crypto/tests/fixtures/ecdsa-key.der");

struct Capture {
    bytes: Arc<Mutex<Vec<u8>>>,
    writes: Arc<Mutex<Vec<(Instant, usize)>>>,
    pending: bool,
}
impl AsyncRead for Capture {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}
impl AsyncWrite for Capture {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.pending = !self.pending;
        if self.pending {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let n = data.len().min(17);
        self.bytes.lock().unwrap().extend_from_slice(&data[..n]);
        self.writes.lock().unwrap().push((Instant::now(), n));
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
impl AsyncPing for Capture {
    fn supports_ping(&self) -> bool {
        false
    }
    fn poll_write_ping(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}
impl AsyncStream for Capture {}

fn peers(retry: bool) -> (ClientConnection, ServerConnection) {
    let groups: TlsKeyExchangeGroups = serde_json::from_str(r#"["X25519","SecP256r1"]"#).unwrap();
    let client = try_create_client_config_with_options(
        true,
        vec![],
        vec![],
        true,
        None,
        false,
        &groups,
        &TlsClientOptions {
            root_certificates: vec![format!(
                "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----",
                STANDARD.encode(CERT)
            )],
            ..Default::default()
        },
    )
    .unwrap();
    let mut provider = aerobox_crypto::provider();
    provider.kx_groups.retain(|g| {
        g.name()
            == if retry {
                rustls::NamedGroup::secp256r1
            } else {
                rustls::NamedGroup::X25519
            }
    });
    let server = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CERT.into()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(KEY.to_vec()).into(),
        )
        .unwrap();
    (
        ClientConnection::new(Arc::new(client), "localhost".try_into().unwrap()).unwrap(),
        ServerConnection::new(Arc::new(server)).unwrap(),
    )
}

fn records(mut wire: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut result = Vec::new();
    while !wire.is_empty() {
        let len = u16::from_be_bytes([wire[3], wire[4]]) as usize;
        result.push((wire[0], wire[5..5 + len].to_vec()));
        wire = &wire[5 + len..];
    }
    result
}

#[tokio::test]
async fn both_platforms_fragment_actual_retry_hello_and_preserve_authenticated_payload() {
    tokio::time::timeout(Duration::from_secs(12), async {
        for linux in [false, true] {
            for retry in [false, true] {
                for (packet, record) in [(false, true), (true, false), (true, true)] {
                    for chunk in [1, usize::MAX] {
                        let (mut client, mut server) = peers(retry);
                        let bytes = Arc::new(Mutex::new(Vec::new()));
                        let writes = Arc::new(Mutex::new(Vec::new()));
                        let mut output = fragmented(
                            Box::new(Capture {
                                bytes: bytes.clone(),
                                writes: writes.clone(),
                                pending: false,
                            }),
                            linux,
                            packet,
                            record,
                        )
                        .unwrap();
                        let mut hello_count = 0;
                        for _ in 0..8 {
                            let mut sent = Vec::new();
                            client.write_tls(&mut sent).unwrap();
                            let before = records(&sent);
                            let has_hello = before
                                .iter()
                                .any(|(kind, body)| *kind == 22 && body.first() == Some(&1));
                            // Exercise both coalesced CCS+Hello and a flushed,
                            // separate CCS, followed by arbitrarily short writes.
                            let prefix = if chunk == 1 && sent.starts_with(&[20, 3, 3, 0, 1, 1]) {
                                6
                            } else {
                                0
                            };
                            if prefix > 0 {
                                output.write_all(&sent[..prefix]).await.unwrap();
                                output.flush().await.unwrap();
                            }
                            for part in sent[prefix..].chunks(chunk) {
                                output.write_all(part).await.unwrap();
                            }
                            let writes_before_resume = if packet && has_hello {
                                // Dropping a pending flush must retain exactly
                                // the bytes and deadline of each Hello, including HRR.
                                assert!(
                                    tokio::time::timeout(Duration::from_millis(1), output.flush())
                                        .await
                                        .is_err(),
                                    "packet wait did not survive cancellation: linux={linux} retry={retry} hello={hello_count}"
                                );
                                let emitted = bytes.lock().unwrap().len();
                                let expected_len = sent.len() + usize::from(record) * 5;
                                assert!(emitted > 0 && emitted < expected_len);
                                Some(writes.lock().unwrap().len())
                            } else {
                                None
                            };
                            output.flush().await.unwrap();
                            let wire = std::mem::take(&mut *bytes.lock().unwrap());
                            let flight_writes = std::mem::take(&mut *writes.lock().unwrap());
                            assert_eq!(
                                flight_writes.iter().map(|(_, n)| n).sum::<usize>(),
                                wire.len()
                            );
                            if let Some(prefix_writes) = writes_before_resume {
                                assert!(flight_writes.len() > prefix_writes);
                                assert!(
                                    flight_writes.windows(2).any(|pair| {
                                        pair[1].0 - pair[0].0 >= Duration::from_millis(20)
                                    }),
                                    "missing packet delay: linux={linux} retry={retry} hello={hello_count}"
                                );
                            }
                            if !record {
                                assert_eq!(
                                    wire, sent,
                                    "packet fragmentation must preserve every wire byte"
                                );
                            }
                            let after = records(&wire);
                            let flatten = |records: &Vec<(u8, Vec<u8>)>, kind| {
                                records
                                    .iter()
                                    .filter(|(k, _)| *k == kind)
                                    .flat_map(|(_, b)| b.iter().copied())
                                    .collect::<Vec<_>>()
                            };
                            for kind in [20, 22, 23] {
                                assert_eq!(flatten(&before, kind), flatten(&after, kind));
                            }
                            if has_hello {
                                hello_count += 1;
                                assert_eq!(
                                    after.iter().filter(|(k, _)| *k == 22).count(),
                                    if record { 2 } else { 1 },
                                    "linux={linux} hello={hello_count}"
                                );
                            }
                            server.read_tls(&mut wire.as_slice()).unwrap();
                            server.process_new_packets().unwrap();
                            let mut response = Vec::new();
                            server.write_tls(&mut response).unwrap();
                            client.read_tls(&mut response.as_slice()).unwrap();
                            client.process_new_packets().unwrap();
                            if !client.is_handshaking() && !server.is_handshaking() {
                                break;
                            }
                        }
                        assert!(!server.is_handshaking());
                        assert_eq!(hello_count, if retry { 2 } else { 1 });
                        assert_eq!(
                            client.handshake_kind(),
                            Some(if retry {
                                HandshakeKind::FullWithHelloRetryRequest
                            } else {
                                HandshakeKind::Full
                            })
                        );
                        client.writer().write_all(b"authenticated payload").unwrap();
                        let mut sent = Vec::new();
                        client.write_tls(&mut sent).unwrap();
                        output.write_all(&sent).await.unwrap();
                        output.flush().await.unwrap();
                        let wire = std::mem::take(&mut *bytes.lock().unwrap());
                        assert_eq!(
                            wire, sent,
                            "completed handshake must stop inspecting application data"
                        );
                        server.read_tls(&mut wire.as_slice()).unwrap();
                        server.process_new_packets().unwrap();
                        let mut payload = [0; 21];
                        server.reader().read_exact(&mut payload).unwrap();
                        assert_eq!(&payload, b"authenticated payload");
                    }
                }
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn incomplete_or_non_tls_records_flush_without_loss_or_waiting() {
    for linux in [false, true] {
        for input in [
            &[22, 3, 3, 0][..],
            b"plain protocol",
            &[20, 3, 3, 0, 1, 1][..],
        ] {
            let bytes = Arc::new(Mutex::new(Vec::new()));
            let mut output = fragmented(
                Box::new(Capture {
                    bytes: bytes.clone(),
                    writes: Arc::default(),
                    pending: false,
                }),
                linux,
                true,
                true,
            )
            .unwrap();
            output.write_all(input).await.unwrap();
            tokio::time::timeout(Duration::from_millis(100), output.flush())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(*bytes.lock().unwrap(), input);
        }
    }
}

#[tokio::test]
async fn plain_tcp_is_available_only_after_retry_inspection_and_pending_writes_finish() {
    use tokio::io::AsyncReadExt;
    for linux in [false, true] {
        let (mut client, _) = peers(false);
        let mut hello = Vec::new();
        client.write_tls(&mut hello).unwrap();
        for retry in [false, true] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let tcp = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            tcp.set_nodelay(false).unwrap();
            let (mut peer, _) = listener.accept().await.unwrap();
            let mut output = fragmented(Box::new(tcp), linux, false, true).unwrap();
            assert!(output.plain_tcp().is_none());
            output.write_all(&hello).await.unwrap();
            assert!(output.plain_tcp().is_none());
            output.flush().await.unwrap();
            assert!(
                output.plain_tcp().is_none(),
                "retry decision is still pending"
            );
            peer.read_exact(&mut vec![0; hello.len() + 5])
                .await
                .unwrap();
            output.write_all(&[20, 3, 3, 0, 1, 1]).await.unwrap();
            output.flush().await.unwrap();
            assert!(
                output.plain_tcp().is_none(),
                "CCS must not complete inspection"
            );
            peer.read_exact(&mut [0; 6]).await.unwrap();
            let final_record = if retry {
                hello.clone()
            } else {
                vec![23, 3, 3, 0, 1, 0]
            };
            output.write_all(&final_record).await.unwrap();
            output.flush().await.unwrap();
            let tcp = output
                .plain_tcp()
                .expect("finished inspection must allow socket handoff");
            assert!(!tcp.nodelay().unwrap());
            peer.read_exact(&mut vec![0; final_record.len() + if retry { 5 } else { 0 }])
                .await
                .unwrap();
        }
    }
}
