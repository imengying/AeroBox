use super::*;
use shadowsocks_service::shadowsocks::{
    ProxyClientStream,
    config::{Mode, ServerType, ServerUser, ServerUserManager},
    context::Context as SsContext,
    crypto::CipherKind,
    relay::{
        socks5::Address,
        udprelay::{ProxySocket, options::UdpSocketControlData},
    },
};
use shoes::protocol::tsubasa;
use std::{io, net::SocketAddr};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::{sleep, timeout},
};

// EmbeddedCore has one process-wide owner, even across separate Tokio runtimes.
static CORE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn assert_closed(stream: &mut TcpStream) {
    match timeout(Duration::from_secs(2), stream.read(&mut [0; 1]))
        .await
        .expect("connection was not retired")
    {
        Ok(0) => {}
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
            ) => {}
        other => panic!("expected a closed stream: {other:?}"),
    }
}

#[tokio::test]
async fn ss_handshake_timeout_keeps_established_streams_alive() {
    timeout(Duration::from_secs(10), async {
        let setup_timeout = Duration::from_millis(250);
        let mut config = ServerConfig::new(
            "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
            STANDARD.encode([42; 16]),
            CipherKind::AEAD2022_BLAKE3_AES_128_GCM,
        )
        .unwrap();
        config.set_mode(Mode::TcpOnly);
        let server =
            shadowsocks_builder(config.clone(), setup_timeout, SsrfPolicy::new(true, false))
                .build()
                .await
                .unwrap();
        let proxy = server.tcp_server().unwrap().local_addr().unwrap();
        config.set_addr(proxy);
        let mut workers = JoinSet::new();
        workers.spawn(async move { server.run().await.unwrap() });

        let mut idle = TcpStream::connect(proxy).await.unwrap();
        assert_closed(&mut idle).await;

        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let destination = echo.local_addr().unwrap();
        workers.spawn(async move {
            let (mut stream, _) = echo.accept().await.unwrap();
            let (mut read, mut write) = stream.split();
            tokio::io::copy(&mut read, &mut write).await.unwrap();
        });
        let mut client = ProxyClientStream::connect(
            SsContext::new_shared(ServerType::Local),
            &config,
            destination,
        )
        .await
        .unwrap();
        client.write_all(b"a").await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), b'a');
        sleep(setup_timeout * 2).await;
        client.write_all(b"b").await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), b'b');
        drop(client);
        workers.shutdown().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn ss_udp_users_own_their_sessions_and_replays_cannot_redirect_replies() {
    timeout(Duration::from_secs(10), async {
        for cipher in [
            CipherKind::AEAD2022_BLAKE3_AES_128_GCM,
            CipherKind::AEAD2022_BLAKE3_AES_256_GCM,
        ] {
            let server_key = STANDARD.encode(vec![3; cipher.key_len()]);
            let user_keys = [
                STANDARD.encode(vec![1; cipher.key_len()]),
                STANDARD.encode(vec![2; cipher.key_len()]),
            ];
            let mut config = ServerConfig::new(
                "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
                server_key.clone(),
                cipher,
            )
            .unwrap();
            let mut users = ServerUserManager::new();
            for (index, key) in user_keys.iter().enumerate() {
                users.add_user(ServerUser::with_encoded_key(index.to_string(), key).unwrap());
            }
            config.set_user_manager(users);
            config.set_mode(Mode::UdpOnly);
            let server = shadowsocks_builder(
                config,
                OUTBOUND_CONNECT_TIMEOUT,
                SsrfPolicy::new(true, false),
            )
            .build()
            .await
            .unwrap();
            let proxy = server.udp_server().unwrap().local_addr().unwrap();
            let mut workers = JoinSet::new();
            workers.spawn(async move { server.run().await.unwrap() });
            let destination = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let address = Address::from(destination.local_addr().unwrap());
            let context = SsContext::new_shared(ServerType::Local);
            let mut clients = Vec::new();
            for key in [&user_keys[0], &user_keys[1], &user_keys[0]] {
                let config =
                    ServerConfig::new(proxy, format!("{server_key}:{key}"), cipher).unwrap();
                clients.push(
                    ProxySocket::connect(context.clone(), &config)
                        .await
                        .unwrap(),
                );
            }
            let mut control = UdpSocketControlData::default();
            control.client_session_id = 0x12345;
            control.packet_id = 1;
            let mut buffer = [0; 4096];
            let mut sources = Vec::new();
            // Equal session AND packet IDs must remain independent across users.
            for (client, request) in clients.iter().zip([b"user-A", b"user-B"]) {
                client
                    .send_with_ctrl(&address, &control, request)
                    .await
                    .unwrap();
                let (length, source) =
                    timeout(Duration::from_secs(2), destination.recv_from(&mut buffer))
                        .await
                        .unwrap()
                        .unwrap();
                assert_eq!(&buffer[..length], request);
                sources.push(source);
            }
            assert_ne!(
                sources[0], sources[1],
                "users shared an outbound UDP socket"
            );
            for (client, source, reply) in [
                (&clients[0], sources[0], b"reply-A"),
                (&clients[1], sources[1], b"reply-B"),
            ] {
                destination.send_to(reply, source).await.unwrap();
                let (length, _, _, _) = client.recv_with_ctrl(&mut buffer).await.unwrap();
                assert_eq!(&buffer[..length], reply);
            }

            // Replay the first user's packet from a different UDP source port.
            clients[2]
                .send_with_ctrl(&address, &control, b"user-A")
                .await
                .unwrap();
            assert!(
                timeout(
                    Duration::from_millis(200),
                    destination.recv_from(&mut buffer)
                )
                .await
                .is_err(),
                "replayed packet was forwarded"
            );
            destination.send_to(b"still-A", sources[0]).await.unwrap();
            let (length, _, _, _) = clients[0].recv_with_ctrl(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..length], b"still-A");
            assert!(
                timeout(
                    Duration::from_millis(200),
                    clients[2].recv_with_ctrl(&mut buffer)
                )
                .await
                .is_err(),
                "replay changed the reply address"
            );

            // A fresh authenticated packet may legitimately move the same user's endpoint.
            control.packet_id = 2;
            clients[2]
                .send_with_ctrl(&address, &control, b"moved-A")
                .await
                .unwrap();
            let (length, source) = destination.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..length], b"moved-A");
            assert_eq!(source, sources[0]);
            destination.send_to(b"moved-reply", source).await.unwrap();
            let (length, _, _, _) = clients[2].recv_with_ctrl(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..length], b"moved-reply");
            workers.shutdown().await;
        }
    })
    .await
    .unwrap();
}

fn vless_config(address: SocketAddr) -> shoes::config::Config {
    serde_json::from_value(serde_json::json!({
        "address": address.to_string(),
        "protocol": {
            "type": "vless",
            "user_id": "66b8b05a-1cf3-4a9a-8633-7cc50c6f0f71"
        }
    }))
    .unwrap()
}

#[tokio::test]
async fn server_without_app_tracking_retains_connection_and_listener_ownership() {
    let _owner = CORE.lock().await;
    timeout(Duration::from_secs(10), async {
        let reservation = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = reservation.local_addr().unwrap();
        drop(reservation);

        // A later listener's bind failure must release earlier sockets and the core lease.
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let invalid = vec![
            vless_config(proxy),
            vless_config(occupied.local_addr().unwrap()),
        ];
        assert!(EmbeddedCore::start_server(invalid).await.is_err());
        drop(TcpListener::bind(proxy).await.unwrap());
        drop(occupied);

        let configs = vec![vless_config(proxy)];
        let core = EmbeddedCore::start_server(configs.clone()).await.unwrap();
        assert!(
            core.stats().await.is_err(),
            "server created app flow tracking"
        );
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let destination = echo.local_addr().unwrap();
        let target = tokio::spawn(async move {
            let (mut stream, _) = echo.accept().await.unwrap();
            let (mut read, mut write) = stream.split();
            tokio::io::copy(&mut read, &mut write).await.unwrap();
        });
        let mut client = TcpStream::connect(proxy).await.unwrap();
        let mut request = vec![0];
        request.extend_from_slice(
            uuid::Uuid::parse_str("66b8b05a-1cf3-4a9a-8633-7cc50c6f0f71")
                .unwrap()
                .as_bytes(),
        );
        request.extend_from_slice(&[0, 1]);
        request.extend_from_slice(&destination.port().to_be_bytes());
        request.extend_from_slice(&[1, 127, 0, 0, 1, b'a']);
        client.write_all(&request).await.unwrap();
        let mut reply = [0; 3];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [0, 0, b'a']);

        core.reload(configs.clone()).await.unwrap();
        assert!(
            core.stats().await.is_err(),
            "reload enabled app flow tracking"
        );
        client.write_all(b"b").await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), b'b');
        core.shutdown().await.unwrap();
        assert_closed(&mut client).await;
        target.await.unwrap();
        drop(TcpListener::bind(proxy).await.unwrap());

        let restarted = EmbeddedCore::start_server(configs).await.unwrap();
        restarted.shutdown().await.unwrap();
        drop(TcpListener::bind(proxy).await.unwrap());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn ss_blocks_loopback_targets_by_default() {
    timeout(Duration::from_secs(10), async {
        let mut config = ServerConfig::new(
            "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
            STANDARD.encode([7; 16]),
            CipherKind::AEAD2022_BLAKE3_AES_128_GCM,
        )
        .unwrap();
        config.set_mode(Mode::TcpOnly);
        let server = shadowsocks_builder(
            config.clone(),
            OUTBOUND_CONNECT_TIMEOUT,
            SsrfPolicy::default(),
        )
        .build()
        .await
        .unwrap();
        let proxy = server.tcp_server().unwrap().local_addr().unwrap();
        config.set_addr(proxy);
        let mut workers = JoinSet::new();
        workers.spawn(async move { server.run().await.unwrap() });

        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let destination = echo.local_addr().unwrap();
        let mut client = ProxyClientStream::connect(
            SsContext::new_shared(ServerType::Local),
            &config,
            destination,
        )
        .await
        .unwrap();
        client.write_all(b"probe").await.unwrap();
        let mut byte = [0u8; 1];
        match timeout(Duration::from_secs(2), client.read(&mut byte)).await {
            Ok(Ok(0)) | Ok(Err(_)) => {}
            other => panic!("loopback target was unexpectedly forwarded: {other:?}"),
        }
        workers.shutdown().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn vless_blocks_loopback_targets_by_default() {
    let _owner = CORE.lock().await;
    timeout(Duration::from_secs(10), async {
        let _ssrf_guard = shoes::embedding::install_server_ssrf_policy(SsrfPolicy::default());
        let reservation = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = reservation.local_addr().unwrap();
        drop(reservation);

        let core = EmbeddedCore::start_server(vec![vless_config(proxy)])
            .await
            .unwrap();
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let destination = echo.local_addr().unwrap();

        // Both literal 127.0.0.1 and domain "localhost" must be rejected.
        for addr_bytes in [
            vec![1, 127, 0, 0, 1],
            [vec![2, b"localhost".len() as u8], b"localhost".to_vec()].concat(),
        ] {
            let mut client = TcpStream::connect(proxy).await.unwrap();
            let mut request = vec![0];
            request.extend_from_slice(
                uuid::Uuid::parse_str("66b8b05a-1cf3-4a9a-8633-7cc50c6f0f71")
                    .unwrap()
                    .as_bytes(),
            );
            request.extend_from_slice(&[0, 1]);
            request.extend_from_slice(&destination.port().to_be_bytes());
            request.extend_from_slice(&addr_bytes);
            request.push(b'x');
            client.write_all(&request).await.unwrap();
            assert_closed(&mut client).await;
        }

        core.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tsubasa_tcp_udp_echo_and_blocks_loopback_by_default() {
    use shoes::protocol::tsubasa::{
        ClientConfig, DefaultUdpSocketFactory, LookMode, ObfsMode, TsubasaClient,
    };

    timeout(Duration::from_secs(15), async {
        let echo_tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_dest = echo_tcp.local_addr().unwrap();
        let echo_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_dest = echo_udp.local_addr().unwrap();

        let mut helpers = JoinSet::new();
        helpers.spawn(async move {
            while let Ok((mut s, _)) = echo_tcp.accept().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        helpers.spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok((n, peer)) = echo_udp.recv_from(&mut buf).await {
                let _ = echo_udp.send_to(&buf[..n], peer).await;
            }
        });

        let psk = [0x91u8; 32];

        // 1. With allow_loopback = true, TCP & UDP echo succeed cleanly.
        let srv_allow = TsubasaServer::bind(
            tsubasa::ServerConfig {
                listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
                credentials: vec![tsubasa::ServerCredential::Psk(psk)],
                look_site: None,
                fec: false,
                pq: true,
                max_rate: 0,
            },
            Arc::new(ServerOutboundDialer::new(SsrfPolicy::new(true, false))),
        )
        .await
        .unwrap();
        let allow_addr = srv_allow.local_addrs()[0];
        let mut workers = JoinSet::new();
        workers.spawn(async move {
            let _ = srv_allow.run().await;
        });

        let (cli, driver) = TsubasaClient::connect(
            ClientConfig {
                server_addr: allow_addr,
                also_addrs: Vec::new(),
                ports: Vec::new(),
                psk,
                obfs: true,
                obfs_mode: ObfsMode::Tls,
                look: LookMode::None,
                sni: String::new(),
                fec: false,
                paths: 1,
                pq: true,
                hop_secs: 0,
            },
            Arc::new(DefaultUdpSocketFactory),
        )
        .await
        .unwrap();
        workers.spawn(driver.run());

        let mut st = cli.open_tcp(&tcp_dest.to_string()).unwrap();
        st.write_all(b"tsubasa-server-tcp").await.unwrap();
        st.shutdown().await.unwrap();
        let mut got = Vec::new();
        st.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"tsubasa-server-tcp");

        let udp = cli.open_udp(&udp_dest.to_string()).unwrap();
        udp.send_datagram(b"tsubasa-server-udp").unwrap();
        let reply = udp.recv_datagram().await.unwrap().unwrap();
        assert_eq!(reply, b"tsubasa-server-udp");
        cli.close();
        workers.shutdown().await;

        // 2. With allow_loopback = false (default), both 127.0.0.1 and localhost are refused.
        let srv_deny = TsubasaServer::bind(
            tsubasa::ServerConfig {
                listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
                credentials: vec![tsubasa::ServerCredential::Psk(psk)],
                look_site: None,
                fec: false,
                pq: true,
                max_rate: 0,
            },
            Arc::new(ServerOutboundDialer::new(SsrfPolicy::default())),
        )
        .await
        .unwrap();
        let deny_addr = srv_deny.local_addrs()[0];
        let mut workers = JoinSet::new();
        workers.spawn(async move {
            let _ = srv_deny.run().await;
        });

        let (cli, driver) = TsubasaClient::connect(
            ClientConfig {
                server_addr: deny_addr,
                also_addrs: Vec::new(),
                ports: Vec::new(),
                psk,
                obfs: false,
                obfs_mode: ObfsMode::Tls,
                look: LookMode::Quic,
                sni: "www.cloudflare.com".into(),
                fec: false,
                paths: 1,
                pq: true,
                hop_secs: 0,
            },
            Arc::new(DefaultUdpSocketFactory),
        )
        .await
        .unwrap();
        workers.spawn(driver.run());

        for target in [
            tcp_dest.to_string(),
            format!("localhost:{}", tcp_dest.port()),
        ] {
            let mut st = cli.open_tcp(&target).unwrap();
            let _ = st.write_all(b"x").await;
            let mut b = [0u8; 1];
            match timeout(Duration::from_secs(3), st.read(&mut b)).await {
                Ok(Err(_)) | Ok(Ok(0)) => {}
                other => panic!("loopback target {target} was unexpectedly allowed: {other:?}"),
            }
        }
        cli.close();
        workers.shutdown().await;
        helpers.shutdown().await;
    })
    .await
    .unwrap();
}

#[test]
fn cli_parser_supports_flags_in_any_order_and_rejects_duplicates() {
    let os = |items: &[&str]| items.iter().map(OsString::from).collect::<Vec<_>>();

    assert_eq!(
        parse_args(&os(&["run", "-c", "a.json"])).unwrap(),
        Command::Run {
            path: PathBuf::from("a.json"),
            ssrf: SsrfPolicy::new(false, false),
        }
    );
    assert_eq!(
        parse_args(&os(&[
            "run",
            "--block-private",
            "-c",
            "a.json",
            "--allow-loopback"
        ]))
        .unwrap(),
        Command::Run {
            path: PathBuf::from("a.json"),
            ssrf: SsrfPolicy::new(true, true),
        }
    );
    assert!(parse_args(&os(&["run", "--block-private"])).is_err());
    assert!(
        parse_args(&os(&[
            "run",
            "-c",
            "a.json",
            "--block-private",
            "--block-private"
        ]))
        .is_err()
    );
    assert!(parse_args(&os(&["run", "-c", "a.json", "--unknown"])).is_err());
}

#[tokio::test]
async fn tsubasa_dialer_enforces_block_private_and_connect_timeout() {
    let dialer = ServerOutboundDialer {
        ssrf_policy: SsrfPolicy::new(true, true),
        connect_timeout: Duration::from_millis(80),
    };
    for target in [
        "10.0.0.1:80",
        "192.168.1.1:443",
        "100.64.0.1:53",
        "[fd00::1]:80",
    ] {
        let err = match dialer.dial_tcp(target).await {
            Ok(_) => panic!("private target {target} should be refused"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    // RFC 5737 TEST-NET-1 is non-routable on test runners; with a tiny connect timeout
    // the dialer must return promptly (either TimedOut or immediate NetworkUnreachable).
    let permissive = ServerOutboundDialer {
        ssrf_policy: SsrfPolicy::new(true, false),
        connect_timeout: Duration::from_millis(50),
    };
    let start = Instant::now();
    let res = permissive.dial_tcp("192.0.2.1:81").await;
    assert!(res.is_err());
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "outbound dialer hung past connect_timeout"
    );
}

#[test]
fn ssrf_filter_enforces_loopback_and_private_policies() {
    let default = SsrfPolicy::default();
    let allow_lb = SsrfPolicy::new(true, false);
    let strict = SsrfPolicy::new(false, true);

    for ip in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
        let ip: std::net::IpAddr = ip.parse().unwrap();
        assert!(default.is_blocked(ip));
        assert!(!allow_lb.is_blocked(ip));
        assert!(strict.is_blocked(ip));
    }
    for restricted in [
        "0.0.0.0",
        "::",
        "169.254.169.254",
        "::ffff:169.254.169.254",
        "fe80::1",
        "224.0.0.1",
        "255.255.255.255",
        "ff02::1",
    ] {
        let ip: std::net::IpAddr = restricted.parse().unwrap();
        assert!(default.is_blocked(ip));
        assert!(allow_lb.is_blocked(ip));
        assert!(strict.is_blocked(ip));
    }
    for private in [
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "100.64.0.1",
        "fd00::1",
    ] {
        let ip: std::net::IpAddr = private.parse().unwrap();
        assert!(!default.is_blocked(ip));
        assert!(strict.is_blocked(ip));
    }
    assert!(!strict.is_blocked("1.1.1.1".parse().unwrap()));
}

#[tokio::test]
async fn mixed_reload_restores_workers_on_either_bind_failure() {
    use crate::listeners::{ReloadError, RunningListeners};
    let _owner = CORE.lock().await;
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let blocked = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let vless = tcp.local_addr().unwrap();
    let old = udp.local_addr().unwrap();
    let new = other.local_addr().unwrap();
    let policy = SsrfPolicy::default();
    let config = |tcp, udp| config::Listeners {
        vless: vec![vless_config(tcp)],
        log_level: log::LevelFilter::Off,
        workers: config::WorkerConfig {
            tsubasa: vec![tsubasa::ServerConfig {
                listen_addrs: vec![udp],
                credentials: vec![tsubasa::ServerCredential::Psk([7; 32])],
                look_site: None,
                fec: false,
                pq: false,
                max_rate: 0,
            }],
            ..Default::default()
        },
    };
    drop((tcp, udp));
    let mut active = RunningListeners::start(config(vless, old), policy)
        .await
        .unwrap();
    let mut occupied = Some(other);
    for target in [vless, blocked.local_addr().unwrap()] {
        let err = active
            .reload(config(target, new), policy)
            .await
            .unwrap_err();
        assert!(matches!(err, ReloadError::Rejected(_)), "{err:?}");
        assert_eq!(
            UdpSocket::bind(old).await.unwrap_err().kind(),
            io::ErrorKind::AddrInUse
        );
        TcpStream::connect(vless).await.unwrap();
        // Free the UDP candidate so the second failure occurs in VLESS.
        drop(occupied.take());
    }
    active.reload(config(vless, new), policy).await.unwrap();
    UdpSocket::bind(old).await.unwrap();
    active.shutdown().await.unwrap();
    UdpSocket::bind(new).await.unwrap();
}
