use std::sync::Arc;
use std::time::Duration;

use super::{
    ClientConfig, DefaultOutboundDialer, DefaultUdpSocketFactory, DialTcpFuture, DialUdpFuture,
    LookMode, ObfsMode, OutboundDialer, ServerConfig, ServerCredential, TsubasaClient,
    TsubasaServer,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

async fn loopback_config(
    obfs: bool,
    obfs_mode: ObfsMode,
    look: LookMode,
    fec: bool,
    pq: bool,
    paths: u8,
) -> (ClientConfig, TsubasaServer) {
    // The password derivation has a separate test.
    let psk = [0x5a; 32];
    let server = TsubasaServer::bind(
        ServerConfig {
            listen_addrs: vec!["127.0.0.1:0".parse().unwrap(); paths as usize],
            credentials: vec![ServerCredential::Psk(psk)],
            look_site: None,
            fec,
            pq,
            max_rate: 0,
        },
        Arc::new(DefaultOutboundDialer),
    )
    .await
    .unwrap();
    let config = ClientConfig {
        server_addr: server.local_addrs()[0],
        also_addrs: Vec::new(),
        ports: Vec::new(),
        psk,
        obfs,
        obfs_mode,
        look,
        sni: "local.test".into(),
        fec,
        paths,
        pq,
        hop_secs: 0,
    };
    (config, server)
}

#[tokio::test]
async fn shutdown_releases_all_udp_ports_before_returning() {
    let (_, server) = loopback_config(false, ObfsMode::Tls, LookMode::None, false, true, 2).await;
    let addrs = server.local_addrs();
    assert_eq!(addrs.len(), 2);
    server.run_until(tokio::task::yield_now()).await.unwrap();
    for addr in addrs {
        UdpSocket::bind(addr)
            .await
            .expect("immediate listener reload");
    }
}

async fn run_e2e_case(
    obfs: bool,
    obfs_mode: ObfsMode,
    look: LookMode,
    fec: bool,
    pq: bool,
    paths: u8,
) {
    // Start a local TCP echo server.
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp_listener.local_addr().unwrap();
    let tcp_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = tcp_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    // Start a local UDP echo server.
    let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_addr = udp_sock.local_addr().unwrap();
    let udp_task = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, peer)) = udp_sock.recv_from(&mut buf).await {
            let _ = udp_sock.send_to(&buf[..n], peer).await;
        }
    });

    let (cfg, server) = loopback_config(obfs, obfs_mode, look, fec, pq, paths).await;
    let srv_task = tokio::spawn(server.run());
    let (client, driver) = TsubasaClient::connect(cfg, Arc::new(DefaultUdpSocketFactory))
        .await
        .unwrap();
    let cli_task = tokio::spawn(driver.run());

    // Verify TCP stream echo (multi-chunk payload > MTU to exercise stream framing + flow control).
    let mut stream = client.open_tcp(&tcp_addr.to_string()).unwrap();
    let payload: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
    stream.write_all(&payload).await.unwrap();
    stream.shutdown().await.unwrap();

    let mut echoed = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut echoed))
        .await
        .expect("tcp echo timeout")
        .unwrap();
    assert_eq!(echoed, payload);

    // Verify UDP datagram echo.
    let udp_flow = client.open_udp(&udp_addr.to_string()).unwrap();
    for i in 0..5u8 {
        let msg = vec![0xA0 + i; 200];
        udp_flow.send_datagram(&msg).unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(5), udp_flow.recv_datagram())
            .await
            .expect("udp echo timeout")
            .unwrap()
            .expect("udp datagram");
        assert_eq!(reply, msg);
    }

    client.close();
    cli_task.abort();
    srv_task.abort();
    tcp_task.abort();
    udp_task.abort();
}

#[tokio::test]
async fn e2e_plain_pq_tcp_and_udp() {
    run_e2e_case(false, ObfsMode::Plain, LookMode::None, false, true, 1).await;
}

#[tokio::test]
async fn e2e_obfs_tls_fec_multipath_pq() {
    run_e2e_case(true, ObfsMode::Tls, LookMode::None, true, true, 2).await;
}

#[tokio::test]
async fn e2e_obfs_plain_no_pq() {
    run_e2e_case(true, ObfsMode::Plain, LookMode::None, true, false, 1).await;
}

#[tokio::test]
async fn e2e_quic_look_multipath_tcp_and_udp() {
    run_e2e_case(false, ObfsMode::Tls, LookMode::Quic, false, true, 2).await;
}

#[tokio::test]
async fn unanswered_also_handshake_does_not_delay_primary_stream() {
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = tcp.local_addr().unwrap();
    let echo = tokio::spawn(async move {
        let (mut conn, _) = tcp.accept().await.unwrap();
        let (mut read, mut write) = conn.split();
        tokio::io::copy(&mut read, &mut write).await.unwrap();
    });
    let (mut cfg, server) =
        loopback_config(false, ObfsMode::Tls, LookMode::Quic, false, true, 2).await;
    cfg.also_addrs = vec![silent.local_addr().unwrap()];
    let server_task = tokio::spawn(server.run());
    let (client, driver) = TsubasaClient::connect(cfg, Arc::new(DefaultUdpSocketFactory))
        .await
        .unwrap();
    let driver_task = tokio::spawn(driver.run());
    tokio::time::timeout(Duration::from_secs(2), async {
        // Observing the handshake also verifies that slot 1 used the extra address.
        silent.recv_from(&mut [0u8; 1500]).await.unwrap();
        let mut stream = client.open_tcp(&target.to_string()).unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut reply = [0; 4];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ping");
    })
    .await
    .expect("primary stream stalled or also address skipped");
    client.close();
    driver_task.abort();
    server_task.abort();
    echo.abort();
}

#[tokio::test]
async fn expired_hop_does_not_keep_polling_during_rekey() {
    let (mut cfg, server) =
        loopback_config(false, ObfsMode::Plain, LookMode::None, false, false, 1).await;
    cfg.hop_secs = 30;
    // Keep the server bound but stop answering after the first connection.
    let mut server = std::pin::pin!(server.run());
    let (client, driver) = tokio::select! {
        _ = &mut server => panic!("server exited before the handshake"),
        result = TsubasaClient::connect(cfg, Arc::new(DefaultUdpSocketFactory)) => result.unwrap(),
    };
    tokio::time::pause();
    let mut driver = Box::pin(driver.run());
    let polls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = Arc::clone(&polls);
    let task = tokio::spawn(std::future::poll_fn(move |cx| {
        count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        driver.as_mut().poll(cx)
    }));
    tokio::task::yield_now().await;
    // Jump past the maximum jittered hop deadline, then hold time fixed.
    tokio::time::advance(Duration::from_secs(41)).await;
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    assert!(!task.is_finished());
    assert!(polls.load(std::sync::atomic::Ordering::Relaxed) < 20);
    client.close();
    task.abort();
}

struct SlowProbeDialer {
    slow_site: String,
}

impl OutboundDialer for SlowProbeDialer {
    fn dial_tcp<'a>(&'a self, target: &'a str) -> DialTcpFuture<'a> {
        DefaultOutboundDialer.dial_tcp(target)
    }

    fn dial_udp<'a>(&'a self, target: &'a str) -> DialUdpFuture<'a> {
        let is_slow = target == self.slow_site;
        Box::pin(async move {
            if is_slow {
                tokio::time::sleep(Duration::from_secs(2)).await;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "simulated slow probe site",
                ));
            }
            DefaultOutboundDialer.dial_udp(target).await
        })
    }
}

#[tokio::test]
async fn slow_probe_site_dial_does_not_stall_active_sessions() {
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp_listener.local_addr().unwrap();
    let tcp_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = tcp_listener.accept().await {
            let mut buf = [0u8; 256];
            if let Ok(n) = s.read(&mut buf).await {
                let _ = s.write_all(&buf[..n]).await;
            }
        }
    });

    let psk = [0x6Bu8; 32];
    let srv = TsubasaServer::bind(
        ServerConfig {
            listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            credentials: vec![ServerCredential::Psk(psk)],
            look_site: Some("slow-probe.invalid:443".into()),
            fec: false,
            pq: true,
            max_rate: 0,
        },
        Arc::new(SlowProbeDialer {
            slow_site: "slow-probe.invalid:443".into(),
        }),
    )
    .await
    .unwrap();
    let srv_addr = srv.local_addrs()[0];
    let srv_task = tokio::spawn(async move {
        let _ = srv.run().await;
    });

    // Fire stranger probe packets from multiple distinct UDP source ports to trigger
    // several 2-second slow look_site dials.
    for _ in 0..4 {
        let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        stranger
            .send_to(b"stranger-probe-payload-1234567890", srv_addr)
            .await
            .unwrap();
    }

    // Genuine client handshake + TCP echo must finish well below the 2s probe stall.
    tokio::time::timeout(Duration::from_millis(1200), async {
        let (client, driver) = TsubasaClient::connect(
            ClientConfig {
                server_addr: srv_addr,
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
        let cli_task = tokio::spawn(driver.run());

        let mut stream = client.open_tcp(&tcp_addr.to_string()).unwrap();
        stream.write_all(b"no-stall").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        stream.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, b"no-stall");

        client.close();
        cli_task.abort();
    })
    .await
    .expect("active session was stalled by slow look_site probe dial");

    srv_task.abort();
    tcp_task.abort();
}

#[tokio::test]
async fn aborting_client_driver_closes_client_and_unblocks_streams() {
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp_listener.local_addr().unwrap();
    let _tcp_task = tokio::spawn(async move {
        if let Ok((_conn, _)) = tcp_listener.accept().await {
            // Hold the connection open indefinitely to prove stream read unblocks on abort.
            std::future::pending::<()>().await;
        }
    });

    let psk = [0x33u8; 32];
    let srv = TsubasaServer::bind(
        ServerConfig {
            listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            credentials: vec![ServerCredential::Psk(psk)],
            look_site: None,
            fec: false,
            pq: false,
            max_rate: 0,
        },
        Arc::new(DefaultOutboundDialer),
    )
    .await
    .unwrap();
    let srv_addr = srv.local_addrs()[0];
    let srv_task = tokio::spawn(async move {
        let _ = srv.run().await;
    });

    let (client, driver) = TsubasaClient::connect(
        ClientConfig {
            server_addr: srv_addr,
            also_addrs: Vec::new(),
            ports: Vec::new(),
            psk,
            obfs: true,
            obfs_mode: ObfsMode::Tls,
            look: LookMode::None,
            sni: String::new(),
            fec: false,
            paths: 1,
            pq: false,
            hop_secs: 0,
        },
        Arc::new(DefaultUdpSocketFactory),
    )
    .await
    .unwrap();
    let cli_task = tokio::spawn(driver.run());

    let mut stream = client.open_tcp(&tcp_addr.to_string()).unwrap();
    stream.write_all(b"ping").await.unwrap();

    // Simulate `NetworkLifetime::cancel()` aborting the driver task mid-await.
    cli_task.abort();
    let _ = cli_task.await;

    assert!(
        client.is_closed(),
        "aborting driver must mark TsubasaClient closed immediately"
    );
    let mut buf = [0u8; 16];
    let read_res = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
        .await
        .expect("stream read must unblock when driver is aborted");
    assert!(
        matches!(read_res, Ok(0) | Err(_)),
        "expected EOF or error after driver abort, got {read_res:?}"
    );

    srv_task.abort();
}

#[tokio::test]
async fn trigger_rekey_switches_session_without_breaking_active_stream() {
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp_listener.local_addr().unwrap();
    let tcp_task = tokio::spawn(async move {
        let (mut conn, _) = tcp_listener.accept().await.unwrap();
        let (mut r, mut w) = conn.split();
        let _ = tokio::io::copy(&mut r, &mut w).await;
    });

    let psk = [0x44u8; 32];
    let srv = TsubasaServer::bind(
        ServerConfig {
            listen_addrs: vec![
                "127.0.0.1:0".parse().unwrap(),
                "127.0.0.1:0".parse().unwrap(),
            ],
            credentials: vec![ServerCredential::Psk(psk)],
            look_site: None,
            fec: true,
            pq: true,
            max_rate: 0,
        },
        Arc::new(DefaultOutboundDialer),
    )
    .await
    .unwrap();
    let srv_addr = srv.local_addrs()[0];
    let srv_task = tokio::spawn(async move {
        let _ = srv.run().await;
    });

    tokio::time::timeout(Duration::from_secs(10), async {
        let (client, driver) = TsubasaClient::connect(
            ClientConfig {
                server_addr: srv_addr,
                also_addrs: Vec::new(),
                ports: Vec::new(),
                psk,
                obfs: true,
                obfs_mode: ObfsMode::Tls,
                look: LookMode::None,
                sni: String::new(),
                fec: true,
                paths: 2,
                pq: true,
                hop_secs: 0,
            },
            Arc::new(DefaultUdpSocketFactory),
        )
        .await
        .unwrap();
        let cli_task = tokio::spawn(driver.run());

        let mut stream = client.open_tcp(&tcp_addr.to_string()).unwrap();
        stream.write_all(b"before-rekey").await.unwrap();
        let mut head = [0u8; 12];
        stream.read_exact(&mut head).await.unwrap();
        assert_eq!(&head, b"before-rekey");

        // Trigger immediate background rekey and keep writing through the same stream.
        client.trigger_rekey();
        tokio::time::sleep(Duration::from_millis(150)).await;
        stream.write_all(b"after-rekey!").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut tail = Vec::new();
        stream.read_to_end(&mut tail).await.unwrap();
        assert_eq!(&tail, b"after-rekey!");

        client.close();
        cli_task.abort();
    })
    .await
    .unwrap();

    srv_task.abort();
    tcp_task.abort();
}

#[tokio::test]
async fn single_auto_wire_server_serves_bare_obfs_and_quic_simultaneously() {
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp_listener.local_addr().unwrap();
    let tcp_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = tcp_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let psk = [0x6Bu8; 32];
    let srv = TsubasaServer::bind(
        ServerConfig {
            listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            credentials: vec![ServerCredential::Psk(psk)],
            look_site: None,
            fec: true,
            pq: true,
            max_rate: 0,
        },
        Arc::new(DefaultOutboundDialer),
    )
    .await
    .unwrap();
    let srv_addr = srv.local_addrs()[0];
    let srv_task = tokio::spawn(async move {
        let _ = srv.run().await;
    });

    let cases = [
        ("bare", false, ObfsMode::Plain, LookMode::None, ""),
        ("obfs-plain", true, ObfsMode::Plain, LookMode::None, ""),
        ("obfs-tls", true, ObfsMode::Tls, LookMode::None, ""),
        (
            "quic-look",
            false,
            ObfsMode::Tls,
            LookMode::Quic,
            "www.cloudflare.com",
        ),
    ];

    let mut handles = Vec::new();
    for (label, obfs, obfs_mode, look, sni) in cases {
        let (cli, drv) = TsubasaClient::connect(
            ClientConfig {
                server_addr: srv_addr,
                also_addrs: Vec::new(),
                ports: Vec::new(),
                psk,
                obfs,
                obfs_mode,
                look,
                sni: sni.into(),
                fec: true,
                paths: 1,
                pq: true,
                hop_secs: 0,
            },
            Arc::new(DefaultUdpSocketFactory),
        )
        .await
        .unwrap_or_else(|e| panic!("{label} connect failed: {e}"));
        let task = tokio::spawn(drv.run());
        handles.push((label, cli, task));
    }

    for (label, cli, _) in &handles {
        let mut st = cli.open_tcp(&tcp_addr.to_string()).unwrap();
        let payload = format!("auto-wire-payload-{label}-{}", "x".repeat(4096));
        st.write_all(payload.as_bytes()).await.unwrap();
        st.shutdown().await.unwrap();
        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), st.read_to_end(&mut got))
            .await
            .expect("echo timeout")
            .unwrap();
        assert_eq!(got, payload.as_bytes(), "{label} echo mismatch");
    }

    for (_, cli, task) in handles {
        cli.close();
        task.abort();
    }
    srv_task.abort();
    tcp_task.abort();
}

#[tokio::test]
async fn e2e_cap_last_knock_and_ports_subset() {
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut s, _) = echo.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                if s.read_to_end(&mut buf).await.is_ok() {
                    let _ = s.write_all(&buf).await;
                    let _ = s.shutdown().await;
                }
            });
        }
    });

    let psk = super::derive_psk(b"v314-cap-test");
    let server = TsubasaServer::bind(
        ServerConfig {
            listen_addrs: vec![
                "127.0.0.1:0".parse().unwrap(),
                "127.0.0.1:0".parse().unwrap(),
            ],
            credentials: vec![ServerCredential::Psk(psk)],
            look_site: None,
            fec: true,
            pq: true,
            max_rate: 0,
        },
        Arc::new(DefaultOutboundDialer),
    )
    .await
    .unwrap();
    let addrs = server.local_addrs();
    let srv_port0 = addrs[0].port();
    let srv_port1 = addrs[1].port();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let srv_task = tokio::spawn(async move {
        server
            .run_until(async {
                let _ = shutdown_rx.await;
            })
            .await
    });

    // Client configured with explicit `ports` list including an unreachable primary port + live port.
    let dead_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_sock.local_addr().unwrap();
    drop(dead_sock);

    let (client, driver) = TsubasaClient::connect(
        ClientConfig {
            server_addr: addrs[0],
            also_addrs: Vec::new(),
            ports: vec![srv_port0, srv_port1],
            psk,
            obfs: false,
            obfs_mode: ObfsMode::Tls,
            look: LookMode::None,
            sni: String::new(),
            fec: true,
            paths: 2,
            pq: true,
            hop_secs: 0,
        },
        Arc::new(DefaultUdpSocketFactory),
    )
    .await
    .unwrap();
    let driver_task = tokio::spawn(driver.run());

    // 1. CapLast: "last/" prefix is stripped on server and stream relays cleanly.
    let mut s_last = client.open_tcp_last(&echo_addr.to_string()).unwrap();
    s_last.write_all(b"background-last-stream").await.unwrap();
    s_last.shutdown().await.unwrap();
    let mut got = Vec::new();
    s_last.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"background-last-stream");

    // 2. CapKnock: server sends 3x 32B knock datagrams from srv_port1 to client's new socket.
    let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let local_port = receiver.local_addr().unwrap().port();
    let ok = client
        .request_knock(local_port, srv_port1, Duration::from_secs(3))
        .await;
    assert!(ok, "server must confirm knock for bound port");
    let mut buf = [0u8; 64];
    for _ in 0..3 {
        let (n, from) = tokio::time::timeout(Duration::from_secs(2), receiver.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 32);
        assert_eq!(from.port(), srv_port1);
        assert_eq!(buf[0] & 0xf0, 0x20);
    }

    // 3. CapKnock refusal: unbound server port returns false immediately.
    let refused = client
        .request_knock(local_port, dead_addr.port(), Duration::from_secs(3))
        .await;
    assert!(!refused, "server must refuse knock for unbound port");

    // 4. Trigger rekey (exercises CapThirds 3-piece PQ handshake since peer supports CAP_THIRDS).
    client.trigger_rekey();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut s_after = client.open_tcp(&echo_addr.to_string()).unwrap();
    s_after.write_all(b"after-thirds-rekey").await.unwrap();
    s_after.shutdown().await.unwrap();
    let mut got2 = Vec::new();
    s_after.read_to_end(&mut got2).await.unwrap();
    assert_eq!(got2, b"after-thirds-rekey");

    client.close();
    let _ = driver_task.await;
    let _ = shutdown_tx.send(());
    let _ = srv_task.await;
    let _ = echo_task.await;
}
