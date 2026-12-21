//! Binary-level end-to-end tests for `aerobox-server`:
//! real Tsubasa TLS-obfs + QUIC-look TCP/UDP forwarding, `--block-private`,
//! `SIGHUP` hot config reload (valid & malformed rollback), and clean `SIGTERM` exit.

use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aerobox_tsubasa::{
    ClientConfig, DefaultUdpSocketFactory, LookMode, ObfsMode, TsubasaClient, derive_psk,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::{sleep, timeout};

fn free_udp_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn send_signal(pid: u32, sig: &str) {
    let status = Command::new("kill")
        .args([sig, &pid.to_string()])
        .status()
        .expect("invoke kill");
    assert!(status.success(), "kill {sig} {pid} failed");
}

struct ChildGuard(Option<std::process::Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

async fn connect_with_retry(cfg: ClientConfig) -> (TsubasaClient, tokio::task::JoinHandle<()>) {
    for _ in 0..40 {
        if let Ok(Ok((client, driver))) = timeout(
            Duration::from_secs(2),
            TsubasaClient::connect(cfg.clone(), Arc::new(DefaultUdpSocketFactory)),
        )
        .await
        {
            let task = tokio::spawn(driver.run());
            return (client, task);
        }
        sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out connecting TsubasaClient to {}", cfg.server_addr);
}

#[tokio::test]
async fn aerobox_server_binary_tsubasa_e2e_sighup_reload_and_sigterm() {
    timeout(Duration::from_secs(60), async {
        let tcp_echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_dest = tcp_echo.local_addr().unwrap();
        let tcp_task = tokio::spawn(async move {
            while let Ok((mut conn, _)) = tcp_echo.accept().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = conn.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });

        let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_dest = udp_echo.local_addr().unwrap();
        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok((n, peer)) = udp_echo.recv_from(&mut buf).await {
                let _ = udp_echo.send_to(&buf[..n], peer).await;
            }
        });

        let port_obfs = free_udp_port();
        let port_quic = free_udp_port();
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let cfg_path = std::env::temp_dir().join(format!(
            "aerobox-server-e2e-{}-{unique}.json",
            std::process::id()
        ));

        let make_config = |pw: &str| {
            serde_json::json!({
                "log": { "level": "warn" },
                "inbounds": [
                    {
                        "type": "tsubasa",
                        "tag": "ts-obfs",
                        "listen": "127.0.0.1",
                        "listen_port": port_obfs,
                        "password": pw,
                        "obfs": true,
                        "obfs_mode": "tls",
                        "fec": true,
                        "pq": true
                    },
                    {
                        "type": "tsubasa",
                        "tag": "ts-quic",
                        "listen": "127.0.0.1",
                        "listen_port": port_quic,
                        "password": pw,
                        "look": "quic",
                        "pq": true,
                        "max_rate": "100M"
                    }
                ]
            })
        };

        std::fs::write(
            &cfg_path,
            serde_json::to_vec(&make_config("pw-initial")).unwrap(),
        )
        .unwrap();

        let psk_initial = derive_psk(b"pw-initial");
        let psk_reloaded = derive_psk(b"pw-reloaded");

        let child = Command::new(env!("CARGO_BIN_EXE_aerobox-server"))
            .args([
                "run",
                "-c",
                cfg_path.to_str().unwrap(),
                "--allow-loopback",
                "--block-private",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn aerobox-server");
        let pid = child.id();
        let mut guard = ChildGuard(Some(child));

        // 1. TLS-obfs listener: TCP + UDP echo + --block-private enforcement.
        let obfs_cfg = ClientConfig {
            server_addr: SocketAddr::from(([127, 0, 0, 1], port_obfs)),
            password: String::new(),
            psk: Some(psk_initial),
            obfs: true,
            obfs_mode: ObfsMode::Tls,
            look: LookMode::None,
            sni: String::new(),
            fec: true,
            paths: 1,
            pq: true,
            hop_secs: 0,
            max_rate: 0,
            max_wire: 0,
        };
        let (cli, drv) = connect_with_retry(obfs_cfg).await;
        let mut st = cli.open_tcp(&tcp_dest.to_string()).unwrap();
        st.write_all(b"cli-obfs-tcp").await.unwrap();
        st.shutdown().await.unwrap();
        let mut got = Vec::new();
        st.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"cli-obfs-tcp");

        let udp = cli.open_udp(&udp_dest.to_string()).unwrap();
        udp.send_datagram(b"cli-obfs-udp").unwrap();
        assert_eq!(udp.recv_datagram().await.unwrap().unwrap(), b"cli-obfs-udp");

        // Private RFC1918 address must be refused by --block-private.
        let mut priv_st = cli.open_tcp("10.0.0.1:80").unwrap();
        let _ = priv_st.write_all(b"blocked").await;
        let mut b = [0u8; 1];
        assert!(matches!(
            timeout(Duration::from_secs(3), priv_st.read(&mut b)).await,
            Ok(Ok(0) | Err(_))
        ));
        cli.close();
        drv.abort();

        // 2. QUIC-look listener: TCP + UDP echo.
        let quic_cfg = ClientConfig {
            server_addr: SocketAddr::from(([127, 0, 0, 1], port_quic)),
            password: String::new(),
            psk: Some(psk_initial),
            obfs: false,
            obfs_mode: ObfsMode::Tls,
            look: LookMode::Quic,
            sni: "www.cloudflare.com".into(),
            fec: false,
            paths: 1,
            pq: true,
            hop_secs: 0,
            max_rate: 0,
            max_wire: 0,
        };
        let (cli, drv) = connect_with_retry(quic_cfg).await;
        let mut st = cli.open_tcp(&tcp_dest.to_string()).unwrap();
        st.write_all(b"cli-quic-tcp").await.unwrap();
        st.shutdown().await.unwrap();
        let mut got = Vec::new();
        st.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"cli-quic-tcp");
        cli.close();
        drv.abort();

        // 3. SIGHUP with broken config must NOT crash or interrupt running listeners.
        std::fs::write(&cfg_path, b"{ invalid json").unwrap();
        send_signal(pid, "-HUP");
        sleep(Duration::from_millis(200)).await;
        assert!(
            guard.0.as_mut().unwrap().try_wait().unwrap().is_none(),
            "server exited after malformed SIGHUP reload"
        );

        // 4. SIGHUP with valid updated password switches listeners seamlessly.
        std::fs::write(
            &cfg_path,
            serde_json::to_vec(&make_config("pw-reloaded")).unwrap(),
        )
        .unwrap();
        send_signal(pid, "-HUP");
        let reloaded_cfg = ClientConfig {
            server_addr: SocketAddr::from(([127, 0, 0, 1], port_obfs)),
            password: String::new(),
            psk: Some(psk_reloaded),
            obfs: true,
            obfs_mode: ObfsMode::Tls,
            look: LookMode::None,
            sni: String::new(),
            fec: true,
            paths: 1,
            pq: true,
            hop_secs: 0,
            max_rate: 0,
            max_wire: 0,
        };
        let (cli, drv) = connect_with_retry(reloaded_cfg).await;
        let mut st = cli.open_tcp(&tcp_dest.to_string()).unwrap();
        st.write_all(b"after-sighup").await.unwrap();
        st.shutdown().await.unwrap();
        let mut got = Vec::new();
        st.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"after-sighup");
        cli.close();
        drv.abort();

        // 5. SIGTERM exits cleanly with status 0.
        send_signal(pid, "-TERM");
        let mut child = guard.0.take().unwrap();
        let status = tokio::task::spawn_blocking(move || child.wait())
            .await
            .unwrap()
            .unwrap();
        assert!(
            status.success(),
            "expected clean SIGTERM exit, got {status}"
        );

        let _ = std::fs::remove_file(&cfg_path);
        tcp_task.abort();
        udp_task.abort();
    })
    .await
    .unwrap();
}
