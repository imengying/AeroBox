use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use aerobox_tsubasa::{
    ClientConfig, DefaultOutboundDialer, DefaultUdpSocketFactory, LookMode, ObfsMode, ServerConfig,
    ServerUser, TsubasaClient, TsubasaServer,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

async fn run_e2e_case(
    obfs: bool,
    obfs_mode: ObfsMode,
    look: LookMode,
    fec: bool,
    pq: bool,
    paths: u8,
) {
    // 1. Start a local TCP echo server.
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

    // 2. Start a local UDP echo server.
    let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_addr = udp_sock.local_addr().unwrap();
    let udp_task = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, peer)) = udp_sock.recv_from(&mut buf).await {
            let _ = udp_sock.send_to(&buf[..n], peer).await;
        }
    });

    // 3. Start TsubasaServer (multi-port when paths > 1).
    let listen_addrs: Vec<SocketAddr> = if paths > 1 {
        vec![
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
        ]
    } else {
        vec!["127.0.0.1:0".parse().unwrap()]
    };
    let psk = [0x5Au8; 32]; // Skip 64MiB Argon2id in fast test cases (Argon2id tested separately)
    let srv = TsubasaServer::bind(
        ServerConfig {
            listen_addrs,
            users: vec![ServerUser {
                name: "test".into(),
                password: String::new(),
                psk: Some(psk),
            }],
            obfs,
            obfs_mode,
            look,
            look_site: None,
            fec,
            pq,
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

    // 4. Connect TsubasaClient.
    let (client, driver) = TsubasaClient::connect(
        ClientConfig {
            server_addr: srv_addr,
            password: String::new(),
            psk: Some(psk),
            obfs,
            obfs_mode,
            look,
            sni: "www.cloudflare.com".into(),
            fec,
            paths,
            pq,
            hop_secs: 0,
            max_rate: 0,
            max_wire: 0,
        },
        Arc::new(DefaultUdpSocketFactory),
    )
    .await
    .unwrap();
    let cli_task = tokio::spawn(driver.run());

    // 5. Verify TCP stream echo (multi-chunk payload > MTU to exercise stream framing + flow control).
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

    // 6. Verify UDP datagram echo.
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
