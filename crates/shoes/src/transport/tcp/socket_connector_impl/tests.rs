use super::*;
use crate::option_util::NoneOrOne;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;
use tokio::time::Instant;

#[derive(Debug)]
struct FixedResolver(Vec<SocketAddr>);

impl Resolver for FixedResolver {
    fn resolve_location(
        &self,
        _location: &NetLocation,
    ) -> Pin<Box<dyn std::future::Future<Output = std::io::Result<Vec<SocketAddr>>> + Send>> {
        let addresses = self.0.clone();
        Box::pin(async move { Ok(addresses) })
    }
}

#[tokio::test]
async fn routed_ip_pins_first_answer_instead_of_dialing_an_unjudged_fallback() {
    use crate::address::NetLocationMask;
    use crate::network::client_proxy_selector::{
        ClientProxySelector, ConnectAction, ConnectDecision, ConnectRule,
    };
    let refused = tokio::net::TcpSocket::new_v4().unwrap();
    refused.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let reachable = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    let good = SocketAddr::from(([127, 0, 0, 1], reachable.local_addr().unwrap().port()));
    let resolver: Arc<dyn Resolver> =
        Arc::new(FixedResolver(vec![refused.local_addr().unwrap(), good]));
    let selector = ClientProxySelector::new(vec![ConnectRule::new(
        vec![NetLocationMask::from("127.0.0.0/8").unwrap()],
        ConnectAction::new_allow(
            None,
            super::super::chain_builder::build_direct_chain_group(resolver.clone()),
        ),
    )]);
    let location: ResolvedLocation = NetLocation::from_str("fallback.example:443", None)
        .unwrap()
        .into();
    let ConnectDecision::Allow {
        remote_location, ..
    } = selector.judge(location.clone(), &resolver).await.unwrap()
    else {
        panic!("expected allow")
    };
    assert_eq!(
        remote_location.resolved_addr(),
        Some(refused.local_addr().unwrap())
    );
    let connector = SocketConnectorImpl::new_tcp(None, true);
    assert!(
        connector
            .connect(&resolver, &remote_location)
            .await
            .is_err()
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(20), reachable.accept())
            .await
            .is_err()
    );
    let stream = connector.connect(&resolver, &location).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), reachable.accept())
        .await
        .unwrap()
        .unwrap();
    drop(stream);
}

#[tokio::test]
async fn quic_hostname_verification_survives_explicit_null_sni() {
    check_quic_verification(
        "localhost",
        "localhost",
        NoneOrOne::None,
        false,
        true,
        &["{type: socks}"],
    )
    .await;
}

const QUIC_PROTOCOLS: &[&str] = &[
    "{type: socks}",
    "{type: hysteria2, password: password}",
    "{type: tuic, uuid: 01234567-89ab-4def-8123-456789abcdef, password: password}",
];

#[tokio::test]
async fn quic_verifies_ip_certificates_without_sni() {
    for (host, ipv6) in [("127.0.0.1", false), ("::1", true)] {
        for sni in [NoneOrOne::Unspecified, NoneOrOne::None] {
            check_quic_verification(host, host, sni, ipv6, true, QUIC_PROTOCOLS).await;
        }
    }
}

#[tokio::test]
async fn quic_verifies_hostnames_and_sni_overrides() {
    use NoneOrOne::{One, Unspecified};

    for (host, certificate_name, sni, ipv6, succeeds) in [
        ("localhost", "localhost", Unspecified, false, true),
        ("localhost", "localhost", NoneOrOne::None, true, true),
        ("127.0.0.1", "localhost", One("localhost"), false, true),
        ("::1", "localhost", One("localhost"), true, true),
        ("127.0.0.1", "localhost", Unspecified, false, false),
        ("::1", "localhost", NoneOrOne::None, true, false),
        ("127.0.0.1", "example.com", NoneOrOne::None, false, false),
        ("::1", "example.com", Unspecified, true, false),
        ("localhost", "localhost", One("wrong.example"), true, false),
    ] {
        check_quic_verification(host, certificate_name, sni, ipv6, succeeds, QUIC_PROTOCOLS).await;
    }
}

async fn check_quic_verification(
    host: &str,
    certificate_name: &str,
    sni: NoneOrOne<&str>,
    ipv6: bool,
    succeeds: bool,
    protocols: &[&str],
) {
    let certificate = rcgen::generate_simple_self_signed(vec![certificate_name.into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate.cert.der().clone()).unwrap();
    let mut server_tls =
        rustls::ServerConfig::builder_with_provider(Arc::new(aerobox_crypto::provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(
                    certificate.signing_key.serialize_der(),
                )
                .into(),
            )
            .unwrap();
    server_tls.alpn_protocols = vec![b"h3".to_vec()];
    let server = quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).unwrap(),
        )),
        if ipv6 { "[::]:0" } else { "0.0.0.0:0" }.parse().unwrap(),
    )
    .unwrap();
    let port = server.local_addr().unwrap().port();
    let peer_address = format!("{}:{port}", if ipv6 { "[::1]" } else { "127.0.0.1" });
    let resolver: Arc<dyn Resolver> = Arc::new(FixedResolver(vec![peer_address.parse().unwrap()]));
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::new(aerobox_crypto::provider()),
    )
    .build()
    .unwrap();
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let sni_yaml = match sni {
        NoneOrOne::Unspecified => String::new(),
        NoneOrOne::None => "sni_hostname: null, ".into(),
        NoneOrOne::One(name) => format!("sni_hostname: '{name}', "),
    };
    for protocol in protocols {
        let config: ResolvedClientConfig = crate::config::test_support::from_yaml(&format!(
            "address: '{host}:{port}'\ntransport: quic\nquic_settings: {{verify: true, {sni_yaml}alpn_protocols: [h3]}}\nprotocol: {protocol}\n"
        ))
        .unwrap();
        let expected_sni = match sni {
            NoneOrOne::Unspecified => config.address.address().hostname(),
            NoneOrOne::None => None,
            NoneOrOne::One(name) => Some(name),
        };
        let mut connector =
            SocketConnectorImpl::from_config(&config, Some(&config.address)).unwrap();
        let TransportConfig::Quic(quic) = &mut connector.transport else {
            unreachable!()
        };
        let QuicEndpoints::Fixed { endpoints, .. } = &mut quic.endpoints else {
            unreachable!()
        };
        let sni_hostname = &quic.sni_hostname;
        assert_eq!(sni_hostname.as_deref(), expected_sni);
        let mut client_tls = TlsClientParams {
            alpn_protocols: &["h3".into()],
            enable_sni: sni_hostname.is_some(),
            ..Default::default()
        }
        .build(&Default::default(), &Default::default())
        .unwrap();
        // Trusts the local test certificate without bypassing name verification.
        client_tls
            .dangerous()
            .set_certificate_verifier(verifier.clone());
        let client_config = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap(),
        ));
        for endpoint in endpoints {
            Arc::get_mut(endpoint)
                .unwrap()
                .set_default_client_config(client_config.clone());
        }
        tokio::time::timeout(Duration::from_secs(3), async {
            let target = ResolvedLocation::new(config.address.clone());
            let (client, peer) = tokio::join!(connector.connect_quic(&resolver, &target), async {
                server.accept().await.unwrap().await
            },);
            if !succeeds {
                let error = match client {
                    Err(error) => error,
                    Ok(_) => panic!("certificate name mismatch unexpectedly succeeded"),
                };
                assert!(error.to_string().contains("not valid for name"), "{error}");
                assert!(peer.is_err());
                return;
            }
            let client = client.unwrap();
            let peer = peer.unwrap();
            let handshake = peer
                .handshake_data()
                .unwrap()
                .downcast::<quinn::crypto::rustls::HandshakeData>()
                .unwrap();
            assert_eq!(handshake.server_name.as_deref(), expected_sni);
            client.connection.close(0u32.into(), b"done");
        })
        .await
        .unwrap();
    }
    server.close(0u32.into(), b"done");
}

#[tokio::test]
async fn hostname_quic_prefers_ipv4_without_waiting_for_stalled_ipv6() {
    use tokio::io::AsyncWriteExt;
    let Ok(blackhole) = UdpSocket::bind("[::1]:0").await else {
        return;
    };
    let stalled = blackhole.local_addr().unwrap();
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let server_config = quinn::ServerConfig::with_single_cert(
        vec![certificate.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der()).into(),
    )
    .unwrap();
    for bind in ["127.0.0.1:0", "[::1]:0"] {
        let server = quinn::Endpoint::server(server_config.clone(), bind.parse().unwrap()).unwrap();
        let server_addr = server.local_addr().unwrap();
        let addresses = if server_addr.is_ipv4() {
            vec![stalled, server_addr]
        } else {
            vec![server_addr]
        };
        let resolver: Arc<dyn Resolver> = Arc::new(FixedResolver(addresses));
        let config: ResolvedClientConfig = crate::config::test_support::from_yaml("address: 'localhost:443'\ntransport: quic\nquic_settings: {verify: false}\nprotocol: {type: socks}\n").unwrap();
        let connector = SocketConnectorImpl::from_config(&config, Some(&config.address)).unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            let (client, received) = tokio::join!(
                async {
                    let mut stream = connector
                        .connect(&resolver, &ResolvedLocation::new(config.address.clone()))
                        .await
                        .unwrap();
                    stream.write_all(b"ping").await.unwrap();
                    stream.flush().await.unwrap();
                    stream
                },
                async {
                    let connection = server.accept().await.unwrap().await.unwrap();
                    let (_send, mut recv) = connection.accept_bi().await.unwrap();
                    let mut data = [0; 4];
                    recv.read_exact(&mut data).await.unwrap();
                    assert_eq!(&data, b"ping");
                    connection
                },
            );
            drop((client, received));
        })
        .await
        .unwrap();
        server.close(0u32.into(), b"done");
    }
}

fn addresses(count: u16) -> Vec<SocketAddr> {
    (1..=count)
        .map(|port| SocketAddr::from(([127, 0, 0, 1], port)))
        .collect()
}

#[derive(Default)]
struct Attempts {
    active: AtomicUsize,
    peak: AtomicUsize,
    starts: parking_lot::Mutex<Vec<(SocketAddr, Instant)>>,
}

struct ActiveAttempt(Arc<Attempts>);

impl Attempts {
    fn start(self: &Arc<Self>, address: SocketAddr) -> ActiveAttempt {
        let active = self.active.fetch_add(1, Ordering::Relaxed) + 1;
        self.peak.fetch_max(active, Ordering::Relaxed);
        self.starts.lock().push((address, Instant::now()));
        ActiveAttempt(self.clone())
    }
}

impl Drop for ActiveAttempt {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Relaxed);
    }
}

#[test]
fn address_interleaving_preserves_resolver_family_preference() {
    let v4 = addresses(3);
    let v6: Vec<SocketAddr> = ["[::1]:1", "[::1]:2"].map(|s| s.parse().unwrap()).to_vec();
    assert_eq!(
        interleave_tcp_addresses(vec![v4[0], v4[1], v6[0], v6[1], v4[2]]),
        vec![v4[0], v6[0], v4[1], v6[1], v4[2]]
    );
    assert_eq!(
        interleave_tcp_addresses(vec![v6[0], v6[1], v4[0], v4[1]]),
        vec![v6[0], v4[0], v6[1], v4[1]]
    );
    assert_eq!(interleave_tcp_addresses(v4.clone()), v4);
    assert!(interleave_tcp_addresses(vec![]).is_empty());
}

#[tokio::test(start_paused = true)]
async fn stagger_keeps_slow_viable_attempts_and_cancels_losers() {
    let attempts = Arc::new(Attempts::default());
    let start = Instant::now();
    let winner = connect_tcp_candidates(addresses(3), |address| {
        let guard = attempts.start(address);
        Ok(async move {
            let _guard = guard;
            if address.port() != 1 {
                std::future::pending::<()>().await;
            }
            tokio::time::sleep(Duration::from_millis(750)).await;
            Ok(address)
        })
    })
    .await
    .unwrap();
    assert_eq!(winner.port(), 1);
    assert_eq!(start.elapsed(), Duration::from_millis(750));
    let starts = attempts.starts.lock();
    assert_eq!(starts.len(), 2);
    assert_eq!(starts[1].1 - starts[0].1, TCP_FALLBACK_DELAY);
    assert_eq!(attempts.peak.load(Ordering::Relaxed), 2);
    assert_eq!(attempts.active.load(Ordering::Relaxed), 0);
}

#[tokio::test(start_paused = true)]
async fn attempt_timeout_reaches_later_candidates_without_exceeding_the_cap() {
    let attempts = Arc::new(Attempts::default());
    let start = Instant::now();
    let winner = connect_tcp_candidates(addresses(4), |address| {
        let guard = attempts.start(address);
        Ok(async move {
            let _guard = guard;
            if address.port() < 3 {
                std::future::pending::<()>().await;
            }
            Ok(address)
        })
    })
    .await
    .unwrap();
    assert_eq!(winner.port(), 3);
    assert_eq!(start.elapsed(), TCP_ATTEMPT_TIMEOUT);
    assert_eq!(attempts.starts.lock().len(), 3);
    assert_eq!(attempts.peak.load(Ordering::Relaxed), MAX_TCP_ATTEMPTS);
    assert_eq!(attempts.active.load(Ordering::Relaxed), 0);
}

#[tokio::test(start_paused = true)]
async fn failures_advance_immediately_and_singletons_keep_their_deadline() {
    let start = Instant::now();
    let error = connect_tcp_candidates(addresses(3), |address| {
        Ok(async move { Err::<(), _>(std::io::Error::other(address.to_string())) })
    })
    .await
    .unwrap_err();
    assert_eq!(start.elapsed(), Duration::ZERO);
    assert_eq!(error.to_string(), "127.0.0.1:3");
    connect_tcp_candidates(addresses(1), |_| {
        Ok(async {
            tokio::time::sleep(TCP_ATTEMPT_TIMEOUT * 2).await;
            Ok(())
        })
    })
    .await
    .unwrap();
    assert_eq!(start.elapsed(), TCP_ATTEMPT_TIMEOUT * 2);
}

#[tokio::test(start_paused = true)]
async fn outer_cancellation_drops_every_pending_socket() {
    let attempts = Arc::new(Attempts::default());
    let mut connect = Box::pin(connect_tcp_candidates(addresses(4), |address| {
        let guard = attempts.start(address);
        Ok(async move {
            let _guard = guard;
            std::future::pending::<std::io::Result<()>>().await
        })
    }));
    assert!(futures::poll!(&mut connect).is_pending());
    tokio::time::advance(TCP_FALLBACK_DELAY).await;
    assert!(futures::poll!(&mut connect).is_pending());
    assert_eq!(attempts.active.load(Ordering::Relaxed), 2);
    drop(connect);
    assert_eq!(attempts.active.load(Ordering::Relaxed), 0);
}

#[tokio::test(start_paused = true)]
async fn bounded_fallback_recycles_the_fork_when_the_primary_fails() {
    let budget = tokio::sync::Semaphore::new(1);
    let attempts = Arc::new(Attempts::default());
    let start = Instant::now();
    let winner = connect_tcp_candidates_bounded(addresses(3), Some(&budget), |address| {
        let guard = attempts.start(address);
        Ok(async move {
            let _guard = guard;
            match address.port() {
                1 => {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    Err(std::io::ErrorKind::ConnectionRefused.into())
                }
                2 => std::future::pending().await,
                _ => Ok(address),
            }
        })
    })
    .await
    .unwrap();
    assert_eq!(winner.port(), 3);
    assert_eq!(start.elapsed(), Duration::from_millis(300));
    assert_eq!(attempts.peak.load(Ordering::Relaxed), 2);
    assert_eq!(attempts.active.load(Ordering::Relaxed), 0);
    assert_eq!(budget.available_permits(), 1);
}

#[tokio::test(start_paused = true)]
async fn bounded_fallback_keeps_primary_progress_while_waiting_for_capacity() {
    let budget = tokio::sync::Semaphore::new(1);
    let held = budget.acquire().await.unwrap();
    let attempts = Arc::new(Attempts::default());
    let start = Instant::now();
    let winner = connect_tcp_candidates_bounded(addresses(2), Some(&budget), |address| {
        let guard = attempts.start(address);
        Ok(async move {
            let _guard = guard;
            if address.port() == 1 {
                tokio::time::sleep(Duration::from_millis(300)).await;
                return Err(std::io::ErrorKind::ConnectionRefused.into());
            }
            Ok(address)
        })
    })
    .await
    .unwrap();
    assert_eq!(winner.port(), 2);
    assert_eq!(start.elapsed(), Duration::from_millis(300));
    assert_eq!(attempts.peak.load(Ordering::Relaxed), 1);
    assert_eq!(attempts.active.load(Ordering::Relaxed), 0);
    assert_eq!(budget.available_permits(), 0);
    drop(held);

    let mut connect = Box::pin(connect_tcp_candidates_bounded(
        addresses(2),
        Some(&budget),
        |address| {
            let guard = attempts.start(address);
            Ok(async move {
                let _guard = guard;
                std::future::pending::<std::io::Result<()>>().await
            })
        },
    ));
    let held = budget.acquire().await.unwrap();
    assert!(futures::poll!(&mut connect).is_pending());
    tokio::time::advance(TCP_FALLBACK_DELAY).await;
    assert!(futures::poll!(&mut connect).is_pending());
    assert_eq!(attempts.active.load(Ordering::Relaxed), 1);
    drop(connect);
    assert_eq!(attempts.active.load(Ordering::Relaxed), 0);
    drop(held);
    assert_eq!(budget.available_permits(), 1);
}

#[tokio::test(start_paused = true)]
async fn socket_creation_failure_does_not_bypass_protection_or_binding() {
    let attempts = Arc::new(Attempts::default());
    let error = connect_tcp_candidates(addresses(3), |address| {
        if address.port() == 2 {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
        let guard = attempts.start(address);
        Ok(async move {
            let _guard = guard;
            std::future::pending::<std::io::Result<()>>().await
        })
    })
    .await
    .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    assert_eq!(attempts.starts.lock().len(), 1);
    assert_eq!(attempts.active.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn pinned_tcp_target_bypasses_dns() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    #[derive(Debug)]
    struct NoDns;
    impl Resolver for NoDns {
        fn resolve_location(
            &self,
            _: &NetLocation,
        ) -> Pin<Box<dyn std::future::Future<Output = std::io::Result<Vec<SocketAddr>>> + Send>>
        {
            panic!("a policy-pinned target must not resolve again")
        }
    }
    let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    let address = SocketAddr::from(([127, 0, 0, 1], listener.local_addr().unwrap().port()));
    let target = ResolvedLocation::with_resolved(
        NetLocation::from_str("unknown.invalid:443", None).unwrap(),
        address,
    );
    let resolver: Arc<dyn Resolver> = Arc::new(NoDns);
    let mut stream = SocketConnectorImpl::new_tcp(None, true)
        .connect(&resolver, &target)
        .await
        .unwrap();
    let (mut peer, _) = listener.accept().await.unwrap();
    stream.write_all(b"pinned").await.unwrap();
    let mut data = [0; 6];
    peer.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"pinned");
}

#[test]
fn test_new_tcp() {
    let connector = SocketConnectorImpl::new_tcp(Some("eth0".to_string()), true);
    assert!(matches!(
        connector.transport,
        TransportConfig::Tcp { no_delay: true }
    ));
    assert_eq!(connector.bind_interface, Some("eth0".to_string()));
}

#[test]
fn test_from_config_direct_protocol() {
    let config = ResolvedClientConfig::default(); // default is direct protocol
    let connector = SocketConnectorImpl::from_config(&config, None);
    assert!(connector.is_ok());
    assert!(matches!(
        connector.unwrap().transport,
        TransportConfig::Tcp { .. }
    ));
}
