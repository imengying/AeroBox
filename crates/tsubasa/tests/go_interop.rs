//! Optional wire-level interoperability test against the official Go Tsubasa implementation.
//!
//! Set `TSUBASA_GO_INTEROP_BIN` to the built `interopcheck` helper and run
//! `cargo test -p aerobox-tsubasa --test go_interop -- --ignored`.

use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use aerobox_tsubasa::{
    ClientConfig, DefaultOutboundDialer, DefaultUdpSocketFactory, LookMode, ObfsMode, ServerConfig,
    ServerUser, TsubasaClient, TsubasaServer, derive_psk,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

fn go_bin() -> String {
    std::env::var("TSUBASA_GO_INTEROP_BIN")
        .expect("set TSUBASA_GO_INTEROP_BIN to the interopcheck binary")
}

#[test]
#[ignore = "requires TSUBASA_GO_INTEROP_BIN"]
fn argon2id_psk_matches_go_reference() {
    let bin = go_bin();
    let password = "aerobox-tsubasa-interop-password-2026!";
    let out = Command::new(&bin)
        .args(["psk", password])
        .output()
        .expect("run go interopcheck psk");
    assert!(out.status.success(), "go psk failed: {:?}", out);
    let go_hex = String::from_utf8(out.stdout).unwrap().trim().to_string();

    let rust_psk = derive_psk(password.as_bytes());
    let rust_hex: String = rust_psk.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(rust_hex, go_hex, "Argon2id PSK mismatch with Go reference");
}

async fn run_rust_client_vs_go_server(obfs: bool, obfs_mode: ObfsMode, look: LookMode, fec: bool) {
    let bin = go_bin();
    let password = "aerobox-interop-secret";
    let psk = derive_psk(password.as_bytes());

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

    let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_addr = udp_sock.local_addr().unwrap();
    let udp_task = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, peer)) = udp_sock.recv_from(&mut buf).await {
            let _ = udp_sock.send_to(&buf[..n], peer).await;
        }
    });

    let mode_arg = if look == LookMode::Quic {
        "quic"
    } else {
        match obfs_mode {
            ObfsMode::Plain => "none",
            ObfsMode::Tls => "tls",
        }
    };
    let mut child = Command::new(&bin)
        .args([
            "server",
            "127.0.0.1:0",
            password,
            if obfs && look == LookMode::None {
                "1"
            } else {
                "0"
            },
            mode_arg,
            if fec { "1" } else { "0" },
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn go server");

    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    stdout.read_line(&mut line).expect("read READY line");
    let srv_addr: SocketAddr = line
        .strip_prefix("READY ")
        .expect("READY prefix")
        .trim()
        .parse()
        .expect("parse go server addr");

    let (client, driver) = TsubasaClient::connect(
        ClientConfig {
            server_addr: srv_addr,
            also_addrs: Vec::new(),
            password: password.into(),
            psk: Some(psk),
            obfs: obfs && look == LookMode::None,
            obfs_mode,
            look,
            sni: "www.cloudflare.com".into(),
            fec,
            paths: 1,
            pq: true,
            hop_secs: 0,
            max_rate: 0,
            max_wire: 0,
        },
        Arc::new(DefaultUdpSocketFactory),
    )
    .await
    .expect("Rust client connect to Go server");
    let cli_task = tokio::spawn(driver.run());

    // TCP 64 KiB echo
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

    // UDP datagram echo
    let udp_flow = client.open_udp(&udp_addr.to_string()).unwrap();
    for i in 0..5u8 {
        let msg = vec![0xC0 + i; 200];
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
    drop(child.stdin.take());
    let _ = child.kill();
    let _ = child.wait();
    tcp_task.abort();
    udp_task.abort();
}

async fn run_go_client_vs_rust_server(
    obfs: bool,
    obfs_mode: ObfsMode,
    look: LookMode,
    fec: bool,
    paths: u8,
) {
    let bin = go_bin();
    let password = "aerobox-interop-secret";
    let psk = derive_psk(password.as_bytes());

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

    let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_addr = udp_sock.local_addr().unwrap();
    let udp_task = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, peer)) = udp_sock.recv_from(&mut buf).await {
            let _ = udp_sock.send_to(&buf[..n], peer).await;
        }
    });

    let listen_addrs: Vec<SocketAddr> = if paths > 1 {
        vec![
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
        ]
    } else {
        vec!["127.0.0.1:0".parse().unwrap()]
    };
    let srv = TsubasaServer::bind(
        ServerConfig {
            listen_addrs,
            users: vec![ServerUser {
                name: "interop".into(),
                password: password.into(),
                psk: Some(psk),
            }],
            look_site: None,
            fec,
            pq: true,
            max_rate: 0,
            max_wire: 0,
        },
        Arc::new(DefaultOutboundDialer),
    )
    .await
    .unwrap();
    let srv_addr = srv.local_addrs()[0];
    let srv_task = tokio::spawn(async move {
        let _ = srv.run().await;
    });

    let bin_owned = bin.clone();
    let srv_str = srv_addr.to_string();
    let tcp_str = tcp_addr.to_string();
    let udp_str = udp_addr.to_string();
    let prefix = if look == LookMode::Quic {
        "quic"
    } else {
        match obfs_mode {
            ObfsMode::Plain => "none",
            ObfsMode::Tls => "tls",
        }
    };
    let output = tokio::task::spawn_blocking(move || {
        Command::new(&bin_owned)
            .args([
                "client",
                &srv_str,
                password,
                if obfs && look == LookMode::None {
                    "1"
                } else {
                    "0"
                },
                prefix,
                if fec { "1" } else { "0" },
                &paths.to_string(),
                &tcp_str,
                &udp_str,
            ])
            .output()
            .expect("run go client")
    })
    .await
    .unwrap();

    srv_task.abort();
    tcp_task.abort();
    udp_task.abort();

    assert!(
        output.status.success(),
        "Go client vs Rust server failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "OK");
}

#[tokio::test]
#[ignore = "requires TSUBASA_GO_INTEROP_BIN"]
async fn rust_client_vs_go_server_plain_pq() {
    run_rust_client_vs_go_server(false, ObfsMode::Plain, LookMode::None, false).await;
}

#[tokio::test]
#[ignore = "requires TSUBASA_GO_INTEROP_BIN"]
async fn rust_client_vs_go_server_obfs_tls_fec_pq() {
    run_rust_client_vs_go_server(true, ObfsMode::Tls, LookMode::None, true).await;
}

#[tokio::test]
#[ignore = "requires TSUBASA_GO_INTEROP_BIN"]
async fn rust_client_vs_go_server_quic_look() {
    run_rust_client_vs_go_server(false, ObfsMode::Tls, LookMode::Quic, false).await;
}

#[tokio::test]
#[ignore = "requires TSUBASA_GO_INTEROP_BIN"]
async fn go_client_vs_rust_server_plain_pq() {
    run_go_client_vs_rust_server(false, ObfsMode::Plain, LookMode::None, false, 1).await;
}

#[tokio::test]
#[ignore = "requires TSUBASA_GO_INTEROP_BIN"]
async fn go_client_vs_rust_server_obfs_tls_fec_multipath_pq() {
    run_go_client_vs_rust_server(true, ObfsMode::Tls, LookMode::None, true, 2).await;
}

#[tokio::test]
#[ignore = "requires TSUBASA_GO_INTEROP_BIN"]
async fn go_client_vs_rust_server_quic_look() {
    run_go_client_vs_rust_server(false, ObfsMode::Tls, LookMode::Quic, false, 1).await;
}

#[tokio::test]
async fn rust_quic_look_end_to_end_tcp_udp_and_probe_fallback() {
    let password = "quic-look-rust-e2e-password";
    let psk = derive_psk(password.as_bytes());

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

    let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_addr = udp_sock.local_addr().unwrap();
    let udp_task = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, peer)) = udp_sock.recv_from(&mut buf).await {
            let _ = udp_sock.send_to(&buf[..n], peer).await;
        }
    });

    // Fake HTTP/3 fallback site that echoes any probe datagram with a "SITE:" prefix.
    let site_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let site_addr = site_sock.local_addr().unwrap();
    let site_task = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, peer)) = site_sock.recv_from(&mut buf).await {
            let mut reply = b"SITE:".to_vec();
            reply.extend_from_slice(&buf[..n]);
            let _ = site_sock.send_to(&reply, peer).await;
        }
    });

    let srv = TsubasaServer::bind(
        ServerConfig {
            listen_addrs: vec![
                "127.0.0.1:0".parse().unwrap(),
                "127.0.0.1:0".parse().unwrap(),
            ],
            users: vec![ServerUser {
                name: "quic-user".into(),
                password: password.into(),
                psk: Some(psk),
            }],
            look_site: Some(site_addr.to_string()),
            fec: false,
            pq: true,
            max_rate: 0,
            max_wire: 0,
        },
        Arc::new(DefaultOutboundDialer),
    )
    .await
    .unwrap();
    let srv_addr = srv.local_addrs()[0];
    let srv_task = tokio::spawn(async move {
        let _ = srv.run().await;
    });

    // 1. Stranger UDP probe is forwarded to look_site (within 3x amplification budget).
    let prober = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let probe_msg = b"not-a-tsubasa-packet-1234567890";
    prober.send_to(probe_msg, srv_addr).await.unwrap();
    let mut pbuf = [0u8; 256];
    let (pn, _) = tokio::time::timeout(Duration::from_secs(3), prober.recv_from(&mut pbuf))
        .await
        .expect("probe fallback timeout")
        .unwrap();
    assert_eq!(
        &pbuf[..pn],
        [b"SITE:".as_slice(), probe_msg.as_slice()].concat()
    );

    // 2. Genuine QUIC-look client completes 1-RTT hybrid handshake + multipath PathJoin + TCP/UDP.
    let (client, driver) = TsubasaClient::connect(
        ClientConfig {
            server_addr: srv_addr,
            also_addrs: Vec::new(),
            password: password.into(),
            psk: Some(psk),
            obfs: false,
            obfs_mode: ObfsMode::Tls,
            look: LookMode::Quic,
            sni: "www.bing.com".into(),
            fec: false,
            paths: 2,
            pq: true,
            hop_secs: 0,
            max_rate: 0,
            max_wire: 0,
        },
        Arc::new(DefaultUdpSocketFactory),
    )
    .await
    .expect("QUIC-look client connect");
    let cli_task = tokio::spawn(driver.run());

    let mut stream = client.open_tcp(&tcp_addr.to_string()).unwrap();
    let payload: Vec<u8> = (0..32 * 1024).map(|i| (i % 241) as u8).collect();
    stream.write_all(&payload).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut echoed = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut echoed))
        .await
        .expect("quic-look tcp echo timeout")
        .unwrap();
    assert_eq!(echoed, payload);

    let udp_flow = client.open_udp(&udp_addr.to_string()).unwrap();
    udp_flow.send_datagram(b"quic-look-udp-echo").unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(5), udp_flow.recv_datagram())
        .await
        .expect("quic-look udp timeout")
        .unwrap()
        .expect("udp packet");
    assert_eq!(reply, b"quic-look-udp-echo");

    client.close();
    cli_task.abort();
    srv_task.abort();
    tcp_task.abort();
    udp_task.abort();
    site_task.abort();
}

#[tokio::test]
#[ignore = "requires TSUBASA_GO_INTEROP_BIN"]
async fn single_rust_server_serves_all_go_clients_simultaneously() {
    let bin = go_bin();
    let password = "aerobox-interop-auto-wire-secret";
    let psk = derive_psk(password.as_bytes());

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

    let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_addr = udp_sock.local_addr().unwrap();
    let udp_task = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, peer)) = udp_sock.recv_from(&mut buf).await {
            let _ = udp_sock.send_to(&buf[..n], peer).await;
        }
    });

    let srv = TsubasaServer::bind(
        ServerConfig {
            listen_addrs: vec![
                "127.0.0.1:0".parse().unwrap(),
                "127.0.0.1:0".parse().unwrap(),
            ],
            users: vec![ServerUser {
                name: "interop".into(),
                password: password.into(),
                psk: Some(psk),
            }],
            look_site: None,
            fec: true,
            pq: true,
            max_rate: 0,
            max_wire: 0,
        },
        Arc::new(DefaultOutboundDialer),
    )
    .await
    .unwrap();
    let srv_addr = srv.local_addrs()[0].to_string();
    let srv_task = tokio::spawn(async move {
        let _ = srv.run().await;
    });

    let cases = [
        ("bare", "0", "none", "0", "1"),
        ("obfs-plain", "1", "none", "0", "1"),
        ("obfs-tls", "1", "tls", "1", "2"),
        ("quic-look", "0", "quic", "0", "1"),
    ];
    let mut handles = Vec::new();
    for (label, obfs, prefix, fec, paths) in cases {
        let bin_owned = bin.clone();
        let srv_str = srv_addr.clone();
        let tcp_str = tcp_addr.to_string();
        let udp_str = udp_addr.to_string();
        handles.push(tokio::task::spawn_blocking(move || {
            let out = Command::new(&bin_owned)
                .args([
                    "client", &srv_str, password, obfs, prefix, fec, paths, &tcp_str, &udp_str,
                ])
                .output()
                .expect("run go client");
            (label, out)
        }));
    }
    for h in handles {
        let (label, out) = h.await.unwrap();
        assert!(
            out.status.success() && String::from_utf8_lossy(&out.stdout).trim() == "OK",
            "Go {label} client failed against single auto-wire Rust server:
stdout: {}
stderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
    }

    srv_task.abort();
    tcp_task.abort();
    udp_task.abort();
}
