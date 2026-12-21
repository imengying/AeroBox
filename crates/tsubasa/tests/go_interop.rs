//! Optional wire-level interoperability test against the official Go Tsubasa implementation.
//!
//! Runs when `TSUBASA_GO_INTEROP_BIN` points to a built `interopcheck` helper binary;
//! otherwise passes immediately as a no-op so offline/pure-Rust CI never depends on Go.

use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use aerobox_tsubasa::{
    ClientConfig, DefaultOutboundDialer, DefaultUdpSocketFactory, ObfsMode, ServerConfig,
    ServerUser, TsubasaClient, TsubasaServer, derive_psk,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

fn go_bin() -> Option<String> {
    std::env::var("TSUBASA_GO_INTEROP_BIN")
        .ok()
        .filter(|s| !s.is_empty())
}

#[test]
fn argon2id_psk_matches_go_reference() {
    let Some(bin) = go_bin() else { return };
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

async fn run_rust_client_vs_go_server(obfs: bool, obfs_mode: ObfsMode, fec: bool) {
    let Some(bin) = go_bin() else { return };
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

    let mut child = Command::new(&bin)
        .args([
            "server",
            "127.0.0.1:0",
            password,
            if obfs { "1" } else { "0" },
            match obfs_mode {
                ObfsMode::Plain => "none",
                ObfsMode::Tls => "tls",
            },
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
            password: password.into(),
            psk: Some(psk),
            obfs,
            obfs_mode,
            fec,
            paths: 1,
            pq: true,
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

async fn run_go_client_vs_rust_server(obfs: bool, obfs_mode: ObfsMode, fec: bool, paths: u8) {
    let Some(bin) = go_bin() else { return };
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
            obfs,
            obfs_mode,
            fec,
            pq: true,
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
    let prefix = match obfs_mode {
        ObfsMode::Plain => "none",
        ObfsMode::Tls => "tls",
    };
    let output = tokio::task::spawn_blocking(move || {
        Command::new(&bin_owned)
            .args([
                "client",
                &srv_str,
                password,
                if obfs { "1" } else { "0" },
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
async fn rust_client_vs_go_server_plain_pq() {
    run_rust_client_vs_go_server(false, ObfsMode::Plain, false).await;
}

#[tokio::test]
async fn rust_client_vs_go_server_obfs_tls_fec_pq() {
    run_rust_client_vs_go_server(true, ObfsMode::Tls, true).await;
}

#[tokio::test]
async fn go_client_vs_rust_server_plain_pq() {
    run_go_client_vs_rust_server(false, ObfsMode::Plain, false, 1).await;
}

#[tokio::test]
async fn go_client_vs_rust_server_obfs_tls_fec_multipath_pq() {
    run_go_client_vs_rust_server(true, ObfsMode::Tls, true, 2).await;
}
