//! Optional wire-level interoperability test against the official Go Tsubasa implementation.
//!
//! Run `tools/test-protocols.sh --tsubasa` from the repository root.

use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use super::{
    ClientConfig, DefaultOutboundDialer, DefaultUdpSocketFactory, LookMode, ObfsMode, ServerConfig,
    ServerCredential, TsubasaClient, TsubasaServer, derive_psk,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinSet;

async fn echo_pair() -> (SocketAddr, SocketAddr, JoinSet<()>) {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addrs = (tcp.local_addr().unwrap(), udp.local_addr().unwrap());
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        while let Ok((mut stream, _)) = tcp.accept().await {
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });
    tasks.spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, peer)) = udp.recv_from(&mut buf).await {
            let _ = udp.send_to(&buf[..n], peer).await;
        }
    });
    (addrs.0, addrs.1, tasks)
}

fn go_bin() -> String {
    std::env::var("AEROBOX_TSUBASA_PEER")
        .expect("set AEROBOX_TSUBASA_PEER to the tsubasa-peer binary")
}

#[test]
#[ignore = "requires AEROBOX_TSUBASA_PEER"]
fn argon2id_psk_matches_go_reference() {
    let bin = go_bin();
    let password = "tsubasa-interop-password-2026!";
    let out = Command::new(&bin)
        .args(["psk", password])
        .output()
        .expect("run go tsubasa-peer psk");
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

    let (tcp_addr, udp_addr, _echo) = echo_pair().await;

    let mut child = Command::new(&bin)
        .args([
            "server",
            password,
            if fec { "1" } else { "0" },
            &tcp_addr.to_string(),
            &udp_addr.to_string(),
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
            ports: Vec::new(),
            psk,
            obfs: obfs && look == LookMode::None,
            obfs_mode,
            look,
            sni: "local.test".into(),
            fec,
            paths: 1,
            pq: true,
            hop_secs: 0,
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
        .unwrap_or_else(|_| panic!("TCP echo timed out after {} bytes", echoed.len()))
        .unwrap();
    assert_eq!(echoed, payload);

    // CapLast low-priority stream echo against Go v1.314.72 server
    let mut last_stream = client.open_tcp_last(&tcp_addr.to_string()).unwrap();
    last_stream
        .write_all(b"last-priority-go-interop")
        .await
        .unwrap();
    last_stream.shutdown().await.unwrap();
    let mut last_echoed = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(10),
        last_stream.read_to_end(&mut last_echoed),
    )
    .await
    .expect("CapLast TCP echo timeout")
    .unwrap();
    assert_eq!(last_echoed, b"last-priority-go-interop");

    // CapKnock: Go v1.314.72 server sends 3x 32-byte knock datagrams and refuses unbound ports
    let knock_rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let knock_port = knock_rx.local_addr().unwrap().port();
    assert!(
        client
            .request_knock(knock_port, srv_addr.port(), Duration::from_secs(3))
            .await,
        "Go v1.314.72 server must confirm knock"
    );
    let mut kbuf = [0u8; 64];
    for _ in 0..3 {
        let (n, from) = tokio::time::timeout(Duration::from_secs(2), knock_rx.recv_from(&mut kbuf))
            .await
            .expect("knock datagram timeout")
            .unwrap();
        assert_eq!(n, 32);
        assert_eq!(from.port(), srv_addr.port());
        assert_eq!(kbuf[0] & 0xf0, 0x20);
    }
    let unbound = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let unbound_port = unbound.local_addr().unwrap().port();
    drop(unbound);
    assert!(
        !client
            .request_knock(knock_port, unbound_port, Duration::from_secs(3))
            .await,
        "Go v1.314.72 server must refuse knock on unbound port"
    );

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

    // Rekey against Go v1.314.72 server (exercises CapThirds 3-piece PQ handshake over bare/obfs)
    client.trigger_rekey();
    tokio::time::sleep(Duration::from_millis(400)).await;
    let mut post_rekey = client.open_tcp(&tcp_addr.to_string()).unwrap();
    post_rekey.write_all(b"after-rekey-go-v314").await.unwrap();
    post_rekey.shutdown().await.unwrap();
    let mut post_echo = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(10),
        post_rekey.read_to_end(&mut post_echo),
    )
    .await
    .expect("post-rekey TCP echo timeout")
    .unwrap();
    assert_eq!(post_echo, b"after-rekey-go-v314");

    client.close();
    cli_task.abort();
    drop(child.stdin.take());
    assert!(child.wait().expect("wait for go server").success());
}

async fn run_go_clients(cases: &[(&'static str, bool, u8)]) {
    let password = "aerobox-interop-secret";
    let psk = derive_psk(password.as_bytes());
    let (tcp_addr, udp_addr, _echo) = echo_pair().await;
    let fec = cases.iter().any(|&(_, fec, _)| fec);
    let ports = cases.iter().map(|&(_, _, paths)| paths).max().unwrap();
    let srv = TsubasaServer::bind(
        ServerConfig {
            listen_addrs: vec!["127.0.0.1:0".parse().unwrap(); usize::from(ports)],
            credentials: vec![ServerCredential::Psk(psk)],
            look_site: None,
            fec,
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

    let mut clients = JoinSet::new();
    for &(mode, fec, paths) in cases {
        clients.spawn_blocking(move || {
            let out = Command::new(go_bin())
                .args([
                    "client",
                    password,
                    if fec { "1" } else { "0" },
                    &tcp_addr.to_string(),
                    &udp_addr.to_string(),
                    &srv_addr.to_string(),
                    mode,
                    &paths.to_string(),
                ])
                .output()
                .expect("run go client");
            assert!(
                out.status.success(),
                "Go {mode} client failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "OK");
        });
    }
    while let Some(result) = clients.join_next().await {
        result.unwrap();
    }
    srv_task.abort();
}

#[tokio::test]
#[ignore = "requires AEROBOX_TSUBASA_PEER"]
async fn rust_client_vs_go_server_plain_pq() {
    run_rust_client_vs_go_server(false, ObfsMode::Plain, LookMode::None, false).await;
}

#[tokio::test]
#[ignore = "requires AEROBOX_TSUBASA_PEER"]
async fn rust_client_vs_go_server_obfs_tls_fec_pq() {
    run_rust_client_vs_go_server(true, ObfsMode::Tls, LookMode::None, true).await;
}

#[tokio::test]
#[ignore = "requires AEROBOX_TSUBASA_PEER"]
async fn rust_client_vs_go_server_quic_look() {
    run_rust_client_vs_go_server(false, ObfsMode::Tls, LookMode::Quic, false).await;
}

#[tokio::test]
#[ignore = "requires AEROBOX_TSUBASA_PEER"]
async fn go_client_vs_rust_server_plain_pq() {
    run_go_clients(&[("bare", false, 1)]).await;
}

#[tokio::test]
#[ignore = "requires AEROBOX_TSUBASA_PEER"]
async fn go_client_vs_rust_server_obfs_tls_fec_multipath_pq() {
    run_go_clients(&[("tls", true, 2)]).await;
}

#[tokio::test]
#[ignore = "requires AEROBOX_TSUBASA_PEER"]
async fn go_client_vs_rust_server_quic_look() {
    run_go_clients(&[("quic", false, 1)]).await;
}

#[tokio::test]
async fn rust_quic_look_end_to_end_tcp_udp_and_probe_fallback() {
    let password = "quic-look-rust-e2e-password";
    let psk = derive_psk(password.as_bytes());

    let (tcp_addr, udp_addr, _echo) = echo_pair().await;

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
            credentials: vec![ServerCredential::Psk(psk)],
            look_site: Some(site_addr.to_string()),
            fec: false,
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
            ports: Vec::new(),
            psk,
            obfs: false,
            obfs_mode: ObfsMode::Tls,
            look: LookMode::Quic,
            sni: "www.bing.com".into(),
            fec: false,
            paths: 2,
            pq: true,
            hop_secs: 0,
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
    site_task.abort();
}

#[tokio::test]
#[ignore = "requires AEROBOX_TSUBASA_PEER"]
async fn single_rust_server_serves_all_go_clients_simultaneously() {
    run_go_clients(&[
        ("bare", false, 1),
        ("plain", false, 1),
        ("tls", true, 2),
        ("quic", false, 1),
    ])
    .await;
}
