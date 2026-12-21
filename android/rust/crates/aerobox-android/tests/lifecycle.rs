use shoes::embedding::{EmbeddedCore, Platform};
use std::{
    io,
    net::SocketAddr,
    os::{fd::AsRawFd, unix::net::UnixDatagram},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

static LIFECYCLE_GATE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct MultiNetworkPlatform {
    snapshot: std::sync::Mutex<shoes::embedding::PhysicalNetworkSnapshot>,
    bindings: std::sync::Mutex<Vec<(u64, u64)>>,
}
impl MultiNetworkPlatform {
    fn new() -> Self {
        use shoes::embedding::{PhysicalNetwork, PhysicalNetworkKind, PhysicalNetworkSnapshot};
        Self {
            snapshot: std::sync::Mutex::new(PhysicalNetworkSnapshot {
                generation: 1,
                default_handle: Some(1),
                networks: vec![
                    PhysicalNetwork {
                        handle: 1,
                        kind: PhysicalNetworkKind::Wifi,
                        interface: "wlan0".into(),
                        dns: vec![],
                    },
                    PhysicalNetwork {
                        handle: 2,
                        kind: PhysicalNetworkKind::Cellular,
                        interface: "rmnet0".into(),
                        dns: vec![],
                    },
                ],
            }),
            bindings: Default::default(),
        }
    }
}
impl Platform for MultiNetworkPlatform {
    fn protect(&self, _: i32) -> io::Result<()> {
        Ok(())
    }
    fn dns_servers(&self) -> io::Result<Vec<SocketAddr>> {
        Ok(vec!["127.0.0.1:9".parse().unwrap()])
    }
    fn physical_networks(&self) -> io::Result<shoes::embedding::PhysicalNetworkSnapshot> {
        Ok(self.snapshot.lock().unwrap().clone())
    }
    fn protect_on_network(&self, _: i32, generation: u64, handle: u64) -> io::Result<()> {
        self.bindings.lock().unwrap().push((generation, handle));
        let snapshot = self.snapshot.lock().unwrap();
        if generation != snapshot.generation
            || !snapshot
                .networks
                .iter()
                .any(|network| network.handle == handle)
        {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "expired physical network",
            ));
        }
        if handle == 1 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Wi-Fi bind failed",
            ));
        }
        Ok(())
    }
}

#[tokio::test(flavor = "current_thread")]
async fn physical_network_switch_and_service_restart_replace_bindings_and_pooled_flows() {
    let _gate = LIFECYCLE_GATE.lock().await;
    tokio::time::timeout(Duration::from_secs(15), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut tasks = tokio::task::JoinSet::new();
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                tasks.spawn(async move {
                    let (mut read, mut write) = stream.split();
                    let _ = tokio::io::copy(&mut read, &mut write).await;
                });
            }
        });
        let proxy = vacant_address();
        let document = serde_json::json!({
            "outbounds":[{"type":"direct","tag":"direct","network_strategy":"fallback"}],
            "route":{"final":"direct","auto_detect_interface":true}
        });
        let config = native_socks_fixture(document, proxy);
        let platform = Arc::new(MultiNetworkPlatform::new());
        EmbeddedCore::check_json(&config).await.unwrap();
        let core = EmbeddedCore::start_json(&config, Some(platform.clone()))
            .await
            .unwrap();
        let mut old = socks(proxy, target).await;
        echo(&mut old).await;
        assert_eq!(*platform.bindings.lock().unwrap(), [(1, 1), (1, 2)]);
        {
            let mut snapshot = platform.snapshot.lock().unwrap();
            snapshot.generation = 2;
            snapshot.default_handle = Some(2);
            snapshot.networks.retain(|network| network.handle == 2);
        }
        core.network_changed().await.unwrap();
        closed(&mut old).await;
        let mut fresh = socks(proxy, target).await;
        echo(&mut fresh).await;
        assert_eq!(platform.bindings.lock().unwrap().last(), Some(&(2, 2)));
        core.shutdown().await.unwrap();
        closed(&mut fresh).await;
        let old_count = platform.bindings.lock().unwrap().len();
        let replacement = Arc::new(MultiNetworkPlatform::new());
        let core = EmbeddedCore::start_json(&config, Some(replacement.clone()))
            .await
            .unwrap();
        let mut restarted = socks(proxy, target).await;
        echo(&mut restarted).await;
        assert_eq!(*replacement.bindings.lock().unwrap(), [(1, 1), (1, 2)]);
        assert_eq!(platform.bindings.lock().unwrap().len(), old_count);
        core.shutdown().await.unwrap();
        closed(&mut restarted).await;
        echo_task.abort();
        let _ = echo_task.await;
    })
    .await
    .unwrap();
}

struct TestPlatform(AtomicUsize);
impl Platform for TestPlatform {
    fn protect(&self, _: i32) -> io::Result<()> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    fn dns_servers(&self) -> io::Result<Vec<SocketAddr>> {
        Ok(vec!["127.0.0.1:9".parse().unwrap()])
    }
}

fn config(address: SocketAddr) -> String {
    serde_json::json!([{ "address": address.to_string(), "protocol": {"type": "socks"}, "name": "local-socks" }]).to_string()
}

fn tun_document() -> serde_json::Value {
    serde_json::json!({
        "outbounds":[{"type":"direct","tag":"direct"}],
        "route":{"final":"direct"},
        "inbounds":[{"type":"tun","tag":"tun-in","address":["172.19.0.1/28"],"stack":"mixed","mtu":9000}]
    })
}

// VpnService lends an IP-packet descriptor. A datagram pair exercises that
// production boundary on the host without a privileged kernel TUN device.
struct TunFixture {
    device: UnixDatagram,
    wire: UnixDatagram,
}

impl TunFixture {
    fn new() -> Self {
        let (wire, device) = UnixDatagram::pair().unwrap();
        wire.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        Self { device, wire }
    }

    fn config(&self) -> String {
        let mut document = tun_document();
        document["inbounds"][0]["device_fd"] = self.device.as_raw_fd().into();
        document.to_string()
    }

    fn echo(&self, payload: &[u8]) {
        self.echo_from(12000, payload);
    }

    fn echo_from(&self, port: u16, payload: &[u8]) {
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut packet = vec![0; 28 + payload.len()];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&((28 + payload.len()) as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[172, 19, 0, 1]);
        packet[16..20].copy_from_slice(&[127, 0, 0, 1]);
        let mut checksum: u32 = packet[..20]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_be_bytes(*pair) as u32)
            .sum();
        while checksum > u16::MAX as u32 {
            checksum = (checksum & 0xffff) + (checksum >> 16);
        }
        packet[10..12].copy_from_slice(&(!(checksum as u16)).to_be_bytes());
        packet[20..22].copy_from_slice(&port.to_be_bytes());
        packet[22..24].copy_from_slice(&peer.local_addr().unwrap().port().to_be_bytes());
        packet[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        packet[28..].copy_from_slice(payload);
        // An IPv4 UDP checksum of zero is valid.
        self.wire.send(&packet).unwrap();
        let mut received = [0; 2048];
        let (len, address) = peer.recv_from(&mut received).unwrap();
        assert_eq!(&received[..len], payload);
        peer.send_to(&received[..len], address).unwrap();
        let len = self.wire.recv(&mut received).unwrap();
        assert_eq!(len, 28 + payload.len());
        assert_eq!(&received[12..20], &[127, 0, 0, 1, 172, 19, 0, 1]);
        assert_eq!(
            &received[20..22],
            &peer.local_addr().unwrap().port().to_be_bytes()
        );
        assert_eq!(&received[22..24], &port.to_be_bytes());
        assert_eq!(&received[28..len], payload);
    }
}

// Protocol interoperability fixtures inject a native SOCKS listener only after
// converting the App's TUN policy. SOCKS is not an Android document capability.
fn native_socks_fixture(mut document: serde_json::Value, address: SocketAddr) -> String {
    document["inbounds"] = tun_document()["inbounds"].clone();
    let mut output = aerobox_config::normalize_value(document, Some(0)).unwrap();
    let listener = output
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|entry| entry.get("device_fd").is_some())
        .unwrap();
    let listener = listener.as_object_mut().unwrap();
    listener.remove("device_fd");
    listener.remove("addresses");
    listener.remove("mtu");
    listener.remove("auto_route");
    listener.insert("address".into(), address.to_string().into());
    listener.insert("protocol".into(), serde_json::json!({"type":"socks"}));
    output.to_string()
}

fn vacant_address() -> SocketAddr {
    let reserved = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    reserved.local_addr().unwrap()
}

async fn socks(proxy: SocketAddr, target: SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut response = [0; 2];
    stream.read_exact(&mut response).await.unwrap();
    assert_eq!(response, [5, 0]);
    let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
    request.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&request).await.unwrap();
    let mut response = [0; 4];
    stream.read_exact(&mut response).await.unwrap();
    assert_eq!(response[1], 0);
    let length = if response[3] == 1 { 6 } else { 18 };
    stream.read_exact(&mut vec![0; length]).await.unwrap();
    stream
}

async fn echo(stream: &mut TcpStream) {
    stream.write_all(b"lifecycle-bytes").await.unwrap();
    let mut response = [0; 15];
    stream.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"lifecycle-bytes");
}

async fn closed(stream: &mut TcpStream) {
    match tokio::time::timeout(Duration::from_secs(3), stream.read(&mut [0; 1]))
        .await
        .unwrap()
    {
        Ok(0) => {}
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
            ) => {}
        other => panic!("connection did not close: {other:?}"),
    }
}

#[tokio::test(flavor = "current_thread")]
async fn app_connections_report_actual_outbounds_rules_and_close_independently() {
    let _gate = LIFECYCLE_GATE.lock().await;
    tokio::time::timeout(Duration::from_secs(10), async {
        let direct = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let direct_address = direct.local_addr().unwrap();
        let remote = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let remote_address = remote.local_addr().unwrap();
        let direct_task = tokio::spawn(async move {
            let (mut stream, _) = direct.accept().await.unwrap();
            let (mut read, mut write) = stream.split();
            tokio::io::copy(&mut read, &mut write).await.unwrap();
        });
        let proxy_task = tokio::spawn(async move {
            let (mut stream, _) = remote.accept().await.unwrap();
            let mut header = Vec::new();
            while !header.ends_with(b"\r\n\r\n") {
                assert!(header.len() < 8192);
                header.push(stream.read_u8().await.unwrap());
            }
            assert!(header.starts_with(b"CONNECT 127.0.0.1:18080 HTTP/1.1\r\n"));
            stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await.unwrap();
            let (mut read, mut write) = stream.split();
            tokio::io::copy(&mut read, &mut write).await.unwrap();
        });
        let inbound = vacant_address();
        let document = serde_json::json!({
            "outbounds":[
                {"type":"http","tag":"proxy","server":"127.0.0.1","server_port":remote_address.port()},
                {"type":"direct","tag":"direct"}
            ],
            "route":{"final":"proxy","rules":[{"port":[direct_address.port()],"outbound":"direct"}]}
        });
        let config = native_socks_fixture(document, inbound);
        let core = EmbeddedCore::start_json(&config, None).await.unwrap();
        let mut direct = socks(inbound, direct_address).await;
        echo(&mut direct).await;
        let mut proxy = socks(inbound, "127.0.0.1:18080".parse().unwrap()).await;
        echo(&mut proxy).await;
        let snapshot = core.connections().await.unwrap();
        let rows: Vec<aerobox::TrackedConnection> = snapshot.connections.into_iter().map(Into::into).collect();
        assert_eq!(rows.len(), 2);
        let proxy_row = rows.iter().find(|row| row.destination == "127.0.0.1:18080").unwrap();
        let direct_row = rows.iter().find(|row| row.id != proxy_row.id).unwrap();
        assert_eq!(proxy_row.outbound, "proxy");
        assert_eq!(direct_row.outbound, "direct");
        assert_eq!(direct_row.destination, direct_address.to_string());
        assert!(proxy_row.rule.contains("any_destination"));
        let rule = &direct_row.rule;
        assert!(rule.contains("destination_port") && rule.contains(&direct_address.port().to_string()), "{rule}");
        assert_eq!(rows[0].id, proxy_row.id, "newest connection first");
        assert!(rows.iter().all(|row| row.network == "tcp" && row.upload >= 15 && row.download >= 15));
        let totals = core.stats().await.unwrap();
        assert_eq!(totals.active_connections, 2);
        assert!(totals.upload_total >= 30 && totals.download_total >= 30);
        core.close_connection(proxy_row.id.clone()).await.unwrap();
        closed(&mut proxy).await;
        echo(&mut direct).await;
        core.shutdown().await.unwrap();
        closed(&mut direct).await;
        direct_task.await.unwrap();
        proxy_task.await.unwrap();
    }).await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn lifecycle_reload_recovery_and_shutdown_release_connections() {
    let _gate = LIFECYCLE_GATE.lock().await;
    tokio::time::timeout(Duration::from_secs(30), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut tasks = tokio::task::JoinSet::new();
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                tasks.spawn(async move { let (mut reader, mut writer) = stream.split(); let _ = tokio::io::copy(&mut reader, &mut writer).await; });
            }
        });
        let proxy = vacant_address();
        let platform = Arc::new(TestPlatform(AtomicUsize::new(0)));
        EmbeddedCore::check_json(&config(proxy)).await.unwrap();
        let core = EmbeddedCore::start_json(&config(proxy), Some(platform.clone())).await.unwrap();
        assert!(core.is_running());
        assert!(matches!(EmbeddedCore::start_json(&config(vacant_address()), None).await, Err(error) if error.kind() == io::ErrorKind::AlreadyExists));
        let mut stream = socks(proxy, target).await;
        echo(&mut stream).await;
        let stats = core.stats().await.unwrap();
        assert_eq!(stats.active_connections, 1);
        assert!(stats.upload_total >= 15 && stats.download_total >= 15);
        assert!(platform.0.load(Ordering::Relaxed) > 0);
        let snapshot = core.connections().await.unwrap();
        let id = snapshot.connections[0].id.clone();
        core.close_connection(id).await.unwrap();
        closed(&mut stream).await;

        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        assert!(core.reload_json(&config(occupied.local_addr().unwrap())).await.is_err());
        let mut old = socks(proxy, target).await;
        echo(&mut old).await;
        let replacement = vacant_address();
        core.reload_json(&config(replacement)).await.unwrap();
        // Graceful config reload retains established streams; network reset
        // cancels both current-generation and draining connections.
        echo(&mut old).await;
        let mut current = socks(replacement, target).await;
        echo(&mut current).await;
        core.network_changed().await.unwrap();
        closed(&mut old).await;
        closed(&mut current).await;
        let mut final_stream = socks(replacement, target).await;
        echo(&mut final_stream).await;
        core.shutdown().await.unwrap();
        assert!(!core.is_running());
        closed(&mut final_stream).await;
        assert!(TcpListener::bind(replacement).await.is_ok());
        let second = EmbeddedCore::start_json(&config(proxy), None).await.unwrap();
        second.shutdown().await.unwrap();
        echo_task.abort();
        let _ = echo_task.await;
    }).await.expect("embedded lifecycle timed out");
}

#[test]
fn synchronous_facade_validates_without_starting_service() {
    let runtime = aerobox::AndroidRuntime::new().unwrap();
    assert!(runtime.check("{}").is_err());
    assert!(
        runtime
            .check(&config("127.0.0.1:19080".parse().unwrap()))
            .is_err()
    );
    runtime.check(&tun_document().to_string()).unwrap();
    for kind in ["socks", "http", "mixed"] {
        let mut unsupported = tun_document();
        unsupported["inbounds"] = serde_json::json!([{ "type": kind, "listen_port": 2080 }]);
        let source = unsupported.to_string();
        assert!(runtime.check(&source).is_err(), "{kind}");
        assert!(runtime.start(&source, None, None).is_err(), "{kind}");
    }
    for stack in ["system", "gvisor"] {
        let mut unsupported = tun_document();
        unsupported["inbounds"][0]["stack"] = stack.into();
        assert!(runtime.check(&unsupported.to_string()).is_err(), "{stack}");
    }
    let mut unsupported = tun_document();
    unsupported["dns"] = serde_json::json!({"servers":[{"type":"fakeip","tag":"fake","inet4_range":"198.18.0.0/15"}],"final":"fake"});
    assert!(runtime.check(&unsupported.to_string()).is_err());
    assert!(!runtime.is_running());
    assert_eq!(runtime.traffic_counters().unwrap(), None);
    runtime.stop().unwrap();
}

#[test]
fn close_all_includes_connections_beyond_the_visible_snapshot() {
    let _gate = LIFECYCLE_GATE.blocking_lock();
    let runtime = aerobox::AndroidRuntime::new().unwrap();
    let tun = TunFixture::new();
    runtime.start(&tun.config(), None, None).unwrap();
    for port in 12000..=12500 {
        tun.echo_from(port, b"tracked");
    }
    assert_eq!(runtime.connections().unwrap().len(), 500);
    runtime.close_all_connections().unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while !runtime.connections().unwrap().is_empty() {
        assert!(std::time::Instant::now() < deadline, "flows did not close");
        std::thread::sleep(Duration::from_millis(1));
    }
    tun.echo_from(12501, b"fresh");
    assert_eq!(runtime.connections().unwrap().len(), 1);
    runtime.stop().unwrap();
}

#[test]
fn traffic_samples_preserve_closed_flow_bytes_and_reset_after_restart() {
    let _gate = LIFECYCLE_GATE.blocking_lock();
    let runtime = aerobox::AndroidRuntime::new().unwrap();
    let tun = TunFixture::new();
    let document = tun.config();
    assert_eq!(runtime.traffic_counters().unwrap(), None);
    runtime.start(&document, None, None).unwrap();
    assert_eq!(runtime.traffic_counters().unwrap(), Some([0, 0]));

    tun.echo(b"lifecycle-bytes");
    let connections = runtime.connections().unwrap();
    assert_eq!(connections.len(), 1);
    runtime.close_connection(&connections[0].id).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while !runtime.connections().unwrap().is_empty() {
        assert!(std::time::Instant::now() < deadline, "flow did not close");
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(runtime.traffic_counters().unwrap(), Some([15, 15]));

    // Poll concurrently with shutdown: normal lifecycle changes must not be
    // reported as failed statistics queries or publish the previous session.
    let (ready, started) = std::sync::mpsc::channel();
    let stopped = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|threads| {
        threads.spawn(|| {
            assert_eq!(runtime.traffic_counters().unwrap(), Some([15, 15]));
            ready.send(()).unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            while !stopped.load(Ordering::Acquire) {
                assert!(
                    std::time::Instant::now() < deadline,
                    "shutdown did not finish"
                );
                let sample = runtime.traffic_counters().unwrap();
                assert!(sample.is_none() || sample == Some([15, 15]));
                std::thread::yield_now();
            }
        });
        started.recv_timeout(Duration::from_secs(2)).unwrap();
        let result = runtime.stop();
        stopped.store(true, Ordering::Release);
        result.unwrap();
    });
    assert_eq!(runtime.traffic_counters().unwrap(), None);
    runtime.start(&document, None, None).unwrap();
    assert_eq!(runtime.traffic_counters().unwrap(), Some([0, 0]));
    runtime.stop().unwrap();
    assert_eq!(runtime.traffic_counters().unwrap(), None);
}

#[test]
fn app_handshake_deadlines_cancel_silent_tls_reality_and_quic_peers() {
    use std::io::Read;
    let _gate = LIFECYCLE_GATE.blocking_lock();
    let runtime = aerobox::AndroidRuntime::new().unwrap();
    for (kind, quic, version, early) in [
        ("http", false, 1, false),
        ("http", false, 2, false),
        ("anytls", false, 0, false),
        ("naive", false, 0, false),
        ("vless", false, 0, false),
        ("hysteria2", true, 0, false),
        ("tuic", true, 0, false),
        ("tuic", true, 0, true),
        ("naive", true, 0, false),
    ] {
        let tcp = (!quic).then(|| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
        let udp = quic.then(|| std::net::UdpSocket::bind("127.0.0.1:0").unwrap());
        let address = tcp
            .as_ref()
            .map(|s| s.local_addr().unwrap())
            .unwrap_or_else(|| udp.as_ref().unwrap().local_addr().unwrap());
        let mut outbound = serde_json::json!({
            "type":kind,"tag":"proxy","server":"127.0.0.1","server_port":address.port(),
            "tls":{"enabled":true,"insecure":true,"server_name":"localhost","handshake_timeout":"100ms"}
        });
        match kind {
            "http" => outbound["version"] = version.into(),
            "vless" => {
                outbound["uuid"] = "00112233-4455-6677-8899-aabbccddeeff".into();
                outbound["tls"].as_object_mut().unwrap().remove("insecure");
                outbound["tls"]["reality"] = serde_json::json!({"enabled":true,"public_key":"3luN1eJ4ivPl3XBS3iPq8zu8bqFQNJsj3MzhSFhJU24"});
            }
            "tuic" => {
                outbound["uuid"] = "00112233-4455-6677-8899-aabbccddeeff".into();
                outbound["password"] = "fixture".into();
                outbound["zero_rtt_handshake"] = early.into();
            }
            "naive" => {
                outbound["quic"] = quic.into();
            }
            _ => {
                outbound["password"] = "fixture".into();
            }
        }
        let document =
            serde_json::json!({"inbounds":[],"outbounds":[outbound],"route":{"final":"proxy"}})
                .to_string();
        runtime.check(&document).unwrap();
        let peer = tcp.map(|listener| {
            std::thread::spawn(move || {
                listener.set_nonblocking(true).unwrap();
                let deadline = std::time::Instant::now() + Duration::from_secs(3);
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(error)
                            if error.kind() == io::ErrorKind::WouldBlock
                                && std::time::Instant::now() < deadline =>
                        {
                            std::thread::sleep(Duration::from_millis(2))
                        }
                        error => panic!("silent peer did not accept: {error:?}"),
                    }
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut first = [0];
                stream.read_exact(&mut first).unwrap();
                assert_eq!(first[0], 22, "a real TLS ClientHello must reach the peer");
                let mut bytes = Vec::new();
                // Timeout must drop the transport, so the peer observes EOF.
                stream.read_to_end(&mut bytes).unwrap();
            })
        });
        let started = std::time::Instant::now();
        let result = runtime.urltest_config(
            runtime.begin_probe().unwrap(),
            &document,
            "proxy",
            "http://192.0.2.22:18080/",
            4000,
            None,
        );
        let elapsed = started.elapsed();
        assert!(result.is_err(), "{kind}/{quic}/{early}");
        assert!(
            elapsed >= Duration::from_millis(50) && elapsed < Duration::from_secs(2),
            "configured handshake deadline was not used for {kind}/{quic}/{early}: {elapsed:?}, {result:?}"
        );
        if let Some(peer) = peer {
            peer.join().unwrap();
        }
        if let Some(udp) = udp {
            udp.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
            assert!(udp.recv_from(&mut [0; 2048]).unwrap().0 > 0);
        }
        assert!(!runtime.is_running());
    }
}

#[test]
fn synchronous_android_lifecycle_fits_a_one_megabyte_caller_stack() {
    const CHILD: &str = "AEROBOX_ANDROID_SMALL_STACK_TEST";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "synchronous_android_lifecycle_fits_a_one_megabyte_caller_stack",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "small-stack Android lifecycle failed: {}\n{}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    std::thread::Builder::new()
        .stack_size(1024 * 1024)
        .spawn(|| {
            eprintln!("small-stack lifecycle: construct");
            let runtime = aerobox::AndroidRuntime::new().unwrap();
            let tun = TunFixture::new();
            let source = tun.config();
            eprintln!("small-stack lifecycle: check");
            runtime.check(&source).unwrap();
            eprintln!("small-stack lifecycle: start");
            runtime
                .start(
                    &source,
                    None,
                    Some(Arc::new(TestPlatform(AtomicUsize::new(0)))),
                )
                .unwrap();
            assert!(runtime.is_running());
            eprintln!("small-stack lifecycle: network_changed");
            runtime.network_changed().unwrap();
            eprintln!("small-stack lifecycle: stop");
            runtime.stop().unwrap();
            assert!(!runtime.is_running());
        })
        .unwrap()
        .join()
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn a_pending_url_test_does_not_block_stats_or_shutdown() {
    let _gate = LIFECYCLE_GATE.lock().await;
    tokio::time::timeout(Duration::from_secs(10), async {
        let stalled_proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let json = serde_json::json!([
            {"client_group":"probe", "type":"selector", "client_chains":[{
                "name":"stall", "address":stalled_proxy.local_addr().unwrap().to_string(),
                "protocol":{"type":"socks"}
            }]},
            {"address":vacant_address().to_string(), "protocol":{"type":"socks"}}
        ])
        .to_string();
        let core = Arc::new(EmbeddedCore::start_json(&json, None).await.unwrap());
        let probe_core = core.clone();
        let probe = tokio::spawn(async move {
            probe_core
                .urltest("stall".into(), "http://192.0.2.1/".into(), 30_000)
                .await
        });
        let (mut stream, _) = stalled_proxy.accept().await.unwrap();
        // Wait for the actual SOCKS handshake to enter I/O, then keep it stalled.
        let mut byte = [0];
        stream.read_exact(&mut byte).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), core.stats())
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), core.shutdown())
            .await
            .unwrap()
            .unwrap();
        assert!(probe.await.unwrap().is_err());
        assert!(!core.is_running());
    })
    .await
    .expect("pending probe prevented shutdown");
}

#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn failed_tun_start_keeps_the_callers_descriptor_open() {
    let _gate = LIFECYCLE_GATE.lock().await;
    use std::os::fd::{AsFd, AsRawFd};
    let file = std::fs::File::open("/dev/null").unwrap();
    let json = serde_json::json!([{ "device_fd": file.as_raw_fd(), "dns": {"servers": "udp://127.0.0.1:9"} }]).to_string();
    // A regular character device cannot start a TUN stack. Even this failure
    // must close only the runtime-owned duplicate.
    let result = EmbeddedCore::start_json(&json, None).await;
    if let Ok(core) = result {
        core.shutdown().await.unwrap();
    }
    assert!(file.as_fd().try_clone_to_owned().is_ok());
}

#[test]
fn application_check_reports_deferred_rules_and_tun_without_opening_them() {
    let runtime = aerobox::AndroidRuntime::new().unwrap();
    let config = serde_json::json!({
        "outbounds":[{"type":"direct","tag":"direct"}],
        "inbounds":[{"type":"tun","tag":"tun-in","address":["172.19.0.1/28"],"stack":"mixed","mtu":9000}],
        "dns":{"servers":[{"type":"udp","tag":"dns-direct","server":"192.0.2.53"}],"final":"dns-direct"},
        "route":{"final":"direct","rule_set":[{"type":"remote","tag":"cn","format":"binary","url":"https://rules.invalid/cn.srs","download_detour":"direct"}],"rules":[{"rule_set":["cn"],"outbound":"direct"}]}
    });
    let report = runtime.check_details(&config.to_string()).unwrap();
    assert_eq!(report["requiresTunDescriptor"], true);
    assert_eq!(report["deferredRemoteRules"].as_array().unwrap().len(), 1);
    assert!(!runtime.is_running());
    let mut invalid = config.clone();
    invalid["outbounds"][0]["unknown_option"] = true.into();
    assert!(runtime.check_details(&invalid.to_string()).is_err());
    invalid = config;
    invalid["route"]["rules"][0]["outbound"] = "missing".into();
    assert!(runtime.check_details(&invalid.to_string()).is_err());
}

#[test]
fn stop_cancels_first_download_while_start_is_blocked() {
    let _gate = LIFECYCLE_GATE.blocking_lock();
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (ready, started) = std::sync::mpsc::channel();
    let fixture = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut buffer = [0; 4096];
        let _ = socket.read(&mut buffer).unwrap();
        ready.send(()).unwrap();
        // Keep the HTTP response pending until cancellation closes the socket.
        assert_eq!(socket.read(&mut buffer).unwrap(), 0);
        let _ = socket.write_all(b"closed");
    });
    let runtime = aerobox::AndroidRuntime::new().unwrap();
    let tun = TunFixture::new();
    let mut document: serde_json::Value = serde_json::from_str(&tun.config()).unwrap();
    document["route"] = serde_json::json!({"final":"direct","rule_set":[{"type":"remote","tag":"remote","url":format!("http://{address}/rules.json"),"format":"source","download_detour":"direct"}],"rules":[{"rule_set":["remote"],"action":"reject"}]});
    let document = document.to_string();
    std::thread::scope(|threads| {
        let startup = threads.spawn(|| runtime.start(&document, None, None));
        started.recv_timeout(Duration::from_secs(5)).unwrap();
        let stopped = std::time::Instant::now();
        runtime.stop().unwrap();
        assert!(stopped.elapsed() < Duration::from_secs(3));
        assert!(startup.join().unwrap().is_err());
    });
    fixture.join().unwrap();
    assert!(!runtime.is_running());
    runtime.start(&tun.config(), None, None).unwrap();
    runtime.stop().unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn temporary_outbound_probe_uses_its_document_during_active_service() {
    let _gate = LIFECYCLE_GATE.lock().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let fixture = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut greeting = [0; 3];
        stream.read_exact(&mut greeting).await.unwrap();
        stream.write_all(&[5, 0]).await.unwrap();
        let mut request = [0; 10];
        stream.read_exact(&mut request).await.unwrap();
        assert_eq!(&request[4..8], &[192, 0, 2, 22]);
        stream
            .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            header.push(stream.read_u8().await.unwrap());
        }
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
    });
    let core = EmbeddedCore::start_json(&config(vacant_address()), None)
        .await
        .unwrap();
    let temporary = serde_json::from_value(serde_json::json!([
        {"client_group":"temporary","client_chain":{"address":address.to_string(),"protocol":{"type":"socks"}}}
    ])).unwrap();
    let delay = core
        .probe_document(
            temporary,
            "temporary".into(),
            "http://192.0.2.22/".into(),
            3000,
        )
        .await
        .unwrap();
    assert!(delay <= 3000);
    assert!(core.is_running());
    fixture.await.unwrap();
    core.shutdown().await.unwrap();
}

#[test]
fn app_document_can_probe_proxy_and_direct_with_and_without_active_service() {
    use std::io::{Read, Write};
    let _gate = LIFECYCLE_GATE.blocking_lock();
    let proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_address = proxy.local_addr().unwrap();
    // Direct probes reject literal loopback destinations. Discover this host's
    // routed local address without sending a datagram, then serve the fixture
    // there; all HTTP requests still terminate on this test process.
    let route = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    route.connect("192.0.2.1:9").unwrap();
    let direct = std::net::TcpListener::bind((route.local_addr().unwrap().ip(), 0)).unwrap();
    let direct_address = direct.local_addr().unwrap();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let calls = Arc::new(AtomicUsize::new(0));
    let mut fixtures = Vec::new();
    for (listener, is_proxy) in [(proxy, true), (direct, false)] {
        listener.set_nonblocking(true).unwrap();
        let stop = stop.clone();
        let calls = calls.clone();
        fixtures.push(std::thread::spawn(move || {
            let header = |stream: &mut std::net::TcpStream| {
                let mut bytes = Vec::new();
                while !bytes.ends_with(b"\r\n\r\n") {
                    assert!(bytes.len() < 8192);
                    let mut byte = [0];
                    stream.read_exact(&mut byte).unwrap();
                    bytes.push(byte[0]);
                }
                bytes
            };
            while !stop.load(Ordering::SeqCst) {
                let (mut stream, _) = match listener.accept() {
                    Ok(accepted) => accepted,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                        continue;
                    }
                    Err(error) => panic!("fixture accept: {error}"),
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                if is_proxy {
                    assert!(
                        header(&mut stream).starts_with(b"CONNECT 192.0.2.22:18080 HTTP/1.1\r\n")
                    );
                    stream
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .unwrap();
                }
                let request = header(&mut stream);
                assert!(
                    request.starts_with(b"HEAD / HTTP/1.1\r\n"),
                    "unexpected probe request: {}",
                    String::from_utf8_lossy(&request)
                );
                calls.fetch_add(1, Ordering::SeqCst);
                stream
                    .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                    .unwrap();
            }
        }));
    }
    let runtime = aerobox::AndroidRuntime::new().unwrap();
    let tun = TunFixture::new();
    // Match ConfigGenerator.generateUrlTestConfig's Android document, including
    // its proxy/direct tags. Handwritten native groups miss adapter collisions.
    let document = serde_json::json!({
        "log":{"level":"error","timestamp":false},
        "dns":{"servers":[
            {"type":"udp","tag":"dns-direct","server":"127.0.0.1","server_port":9,
             "domain_resolver":{"server":"dns-local","strategy":"prefer_ipv4"}},
            {"type":"local","tag":"dns-local"}
        ],"final":"dns-direct","strategy":"prefer_ipv4"},
        "inbounds":[],
        "outbounds":[
            {"type":"http","tag":"proxy","server":"127.0.0.1","server_port":proxy_address.port()},
            {"type":"direct","tag":"direct"}
        ],
        "route":{"auto_detect_interface":true,"final":"proxy"}
    })
    .to_string();
    let mut policy: serde_json::Value = serde_json::from_str(&document).unwrap();
    for outbound in policy["outbounds"].as_array_mut().unwrap() {
        outbound["network_strategy"] = "fallback".into();
        outbound["network_type"] = serde_json::json!(["wifi"]);
        outbound["fallback_network_type"] = serde_json::json!(["cellular"]);
        outbound["fallback_delay"] = "1ms".into();
    }
    let policy = policy.to_string();
    let result = (|| -> io::Result<()> {
        runtime.check(&document)?;
        // Editor validation is offline, even when network policies are present.
        runtime.check(&policy)?;
        for document in [&document, &policy] {
            for running in [false, true] {
                let platform = Arc::new(MultiNetworkPlatform::new());
                if running {
                    runtime.start(&tun.config(), None, Some(platform.clone()))?;
                }
                runtime.urltest_config(
                    runtime.begin_probe()?,
                    document,
                    "proxy",
                    "http://192.0.2.22:18080/",
                    3000,
                    Some(platform.clone()),
                )?;
                runtime.urltest_config(
                    runtime.begin_probe()?,
                    document,
                    "direct",
                    &format!("http://{direct_address}/"),
                    3000,
                    Some(platform.clone()),
                )?;
                if document == &policy {
                    // This fixture rejects the Wi-Fi bind, so each successful
                    // HEAD must use the requested cellular fallback.
                    assert_eq!(
                        *platform.bindings.lock().unwrap(),
                        [(1, 1), (1, 2), (1, 1), (1, 2)]
                    );
                }
                assert_eq!(runtime.is_running(), running);
                if running {
                    runtime.stop()?;
                }
            }
        }
        Ok(())
    })();
    runtime.stop().unwrap();
    stop.store(true, Ordering::SeqCst);
    for fixture in fixtures {
        fixture.join().unwrap();
    }
    result.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 8);
}

#[test]
fn cancelling_one_host_probe_closes_its_socket_without_stopping_the_vpn_or_other_probes() {
    use std::io::Read;
    let _gate = LIFECYCLE_GATE.blocking_lock();
    for running in [false, true] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (ready, received) = std::sync::mpsc::channel();
        let (closed, closed_rx) = std::sync::mpsc::channel();
        let fixture = std::thread::spawn(move || {
            let mut sockets = Vec::new();
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut greeting = [0; 3];
                stream.read_exact(&mut greeting).unwrap();
                ready.send(()).unwrap();
                sockets.push(stream);
            }
            for mut stream in sockets {
                assert_eq!(stream.read(&mut [0; 1]).unwrap(), 0);
                closed.send(()).unwrap();
            }
        });
        let runtime = aerobox::AndroidRuntime::new().unwrap();
        let tun = TunFixture::new();
        if running {
            runtime.start(&tun.config(), None, None).unwrap();
        }
        let document = serde_json::json!({
            "outbounds":[{"type":"socks","tag":"probe","server":"127.0.0.1","server_port":address.port()}],
            "route":{"final":"probe"},"inbounds":[]
        }).to_string();
        let first_id = runtime.begin_probe().unwrap();
        let second_id = runtime.begin_probe().unwrap();
        std::thread::scope(|threads| {
            let runtime = &runtime;
            let document = &document;
            let (done, done_rx) = std::sync::mpsc::channel();
            let first_done = done.clone();
            let first = threads.spawn(move || {
                let result = runtime.urltest_config(
                    first_id,
                    document,
                    "probe",
                    "http://192.0.2.22/",
                    30_000,
                    None,
                );
                first_done.send(first_id).unwrap();
                result
            });
            received.recv_timeout(Duration::from_secs(3)).unwrap();
            let second = threads.spawn(move || {
                let result = runtime.urltest_config(
                    second_id,
                    document,
                    "probe",
                    "http://192.0.2.22/",
                    30_000,
                    None,
                );
                done.send(second_id).unwrap();
                result
            });
            received.recv_timeout(Duration::from_secs(3)).unwrap();
            runtime.cancel_probe(first_id).unwrap();
            assert_eq!(
                done_rx.recv_timeout(Duration::from_secs(3)).unwrap(),
                first_id
            );
            closed_rx.recv_timeout(Duration::from_secs(3)).unwrap();
            assert!(done_rx.recv_timeout(Duration::from_millis(100)).is_err());
            assert_eq!(runtime.is_running(), running);
            runtime.cancel_probe(second_id).unwrap();
            assert_eq!(
                done_rx.recv_timeout(Duration::from_secs(3)).unwrap(),
                second_id
            );
            closed_rx.recv_timeout(Duration::from_secs(3)).unwrap();
            assert_eq!(
                first.join().unwrap().unwrap_err().kind(),
                io::ErrorKind::Interrupted
            );
            assert_eq!(
                second.join().unwrap().unwrap_err().kind(),
                io::ErrorKind::Interrupted
            );
        });
        fixture.join().unwrap();
        if !running {
            runtime.start(&tun.config(), None, None).unwrap();
        }
        // The active VPN and a fresh start both remain usable after probe cleanup.
        tun.echo(b"after-cancellation");
        runtime.stop().unwrap();
    }
}

#[test]
fn host_probe_cancellation_before_dispatch_does_not_leak_or_reuse_requests() {
    let _gate = LIFECYCLE_GATE.blocking_lock();
    let runtime = aerobox::AndroidRuntime::new().unwrap();
    let mut previous = 0;
    for _ in 0..32 {
        let id = runtime.begin_probe().unwrap();
        assert!(id > previous);
        previous = id;
        runtime.cancel_probe(id).unwrap();
        runtime.cancel_probe(id).unwrap();
        // No document parsing or socket work should run for a cancelled ID.
        assert_eq!(
            runtime
                .urltest_config(id, "invalid", "probe", "invalid", 30_000, None)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Interrupted
        );
    }
    let id = runtime.begin_probe().unwrap();
    runtime.cancel_probe(previous).unwrap();
    assert_ne!(
        runtime
            .urltest_config(id, "invalid", "probe", "invalid", 30_000, None)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Interrupted
    );
}

#[test]
fn concurrent_standalone_probes_share_context_and_start_cancels_them() {
    use std::io::Read;
    let _gate = LIFECYCLE_GATE.blocking_lock();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (ready, received) = std::sync::mpsc::channel();
    let fixture = std::thread::spawn(move || {
        let mut sockets = Vec::new();
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut greeting = [0; 3];
            stream.read_exact(&mut greeting).unwrap();
            ready.send(()).unwrap();
            sockets.push(stream);
        }
        for mut stream in sockets {
            assert_eq!(stream.read(&mut [0; 1]).unwrap(), 0);
        }
    });
    let runtime = aerobox::AndroidRuntime::new().unwrap();
    let tun = TunFixture::new();
    let document = serde_json::json!({
        "outbounds":[{"type":"socks","tag":"probe","server":"127.0.0.1","server_port":address.port()}],
        "route":{"final":"probe"},"inbounds":[]
    }).to_string();
    std::thread::scope(|threads| {
        let first = threads.spawn(|| {
            runtime.urltest_config(
                runtime.begin_probe().unwrap(),
                &document,
                "probe",
                "http://192.0.2.22/",
                30000,
                None,
            )
        });
        let second = threads.spawn(|| {
            runtime.urltest_config(
                runtime.begin_probe().unwrap(),
                &document,
                "probe",
                "http://192.0.2.22/",
                30000,
                None,
            )
        });
        received.recv_timeout(Duration::from_secs(5)).unwrap();
        received.recv_timeout(Duration::from_secs(5)).unwrap();
        let began = std::time::Instant::now();
        runtime.start(&tun.config(), None, None).unwrap();
        assert!(began.elapsed() < Duration::from_secs(3));
        assert!(first.join().unwrap().is_err());
        assert!(second.join().unwrap().is_err());
        let stop1 = threads.spawn(|| runtime.stop());
        let stop2 = threads.spawn(|| runtime.stop());
        stop1.join().unwrap().unwrap();
        stop2.join().unwrap().unwrap();
    });
    fixture.join().unwrap();
    assert!(!runtime.is_running());
    runtime.start(&tun.config(), None, None).unwrap();
    runtime.stop().unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn app_vless_encryption_and_vision_cross_tcp_and_websocket() {
    let _gate = LIFECYCLE_GATE.lock().await;
    tokio::time::timeout(Duration::from_secs(25), async {
        const UUID: &str = "00112233-4455-4677-8899-aabbccddeeff";
        // Deterministic test-only X25519 key (32 bytes of 0x01).
        const PUBLIC: &str = "pOCSkrZRwni5dyxWn1-puxPZBrRqtoyd-dwrRAn4ogk";
        const PRIVATE: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut tasks = tokio::task::JoinSet::new();
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                tasks.spawn(async move {
                    let (mut read, mut write) = socket.split();
                    let _ = tokio::io::copy(&mut read, &mut write).await;
                });
            }
        });
        for mode in ["native", "xorpub", "random"] {
            for vision in [false, true] {
                for websocket in [false, true] {
                    let server = vacant_address();
                    let local = vacant_address();
                    let mut outbound = serde_json::json!({
                        "type":"vless", "tag":"proxy", "server":"127.0.0.1",
                        "server_port":server.port(), "uuid":UUID,
                        "encryption":format!("mlkem768x25519plus.{mode}.0rtt.100-35-35.{PUBLIC}"),
                        "flow":if vision {"xtls-rprx-vision"} else {""}
                    });
                    let mut protocol = serde_json::json!({"type":"vless","user_id":UUID,
                        "decryption":format!("mlkem768x25519plus.{mode}.600s.100-35-35.{PRIVATE}"),
                        "vision":vision});
                    if websocket {
                        outbound["transport"] =
                            serde_json::json!({"type":"ws","path":"/encrypted"});
                        protocol = serde_json::json!({"type":"websocket","targets":[
                            {"matching_path":"/encrypted","protocol":protocol}]});
                    }
                    let app = serde_json::json!({
                        "outbounds":[outbound], "route":{"final":"proxy"}
                    });
                    let normalized = native_socks_fixture(app, local);
                    let mut configs: serde_json::Value = serde_json::from_str(&normalized).unwrap();
                    configs.as_array_mut().unwrap().push(serde_json::json!({
                        "address":server.to_string(),"protocol":protocol}));
                    let core = EmbeddedCore::start_json(&configs.to_string(), None)
                        .await
                        .unwrap();
                    // A second connection also exercises encrypted session tickets.
                    for _ in 0..2 {
                        let mut stream = socks(local, target).await;
                        echo(&mut stream).await;
                    }
                    core.shutdown().await.unwrap();
                }
            }
        }
        echo_task.abort();
        let _ = echo_task.await;
    })
    .await
    .unwrap();
}

// Exercise the real config -> VLESS -> mux pool path. Count TCP carriers at a
// local relay, so field defaults cannot pass by only matching a conversion table.
#[tokio::test(flavor = "current_thread")]
async fn multiplex_fields_control_real_carrier_counts_and_reject_conflicts() {
    let _gate = LIFECYCLE_GATE.lock().await;
    tokio::time::timeout(Duration::from_secs(20), async {
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = echo_listener.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut jobs = tokio::task::JoinSet::new();
            loop {
                let (mut socket, _) = echo_listener.accept().await.unwrap();
                jobs.spawn(async move {
                    let (mut read, mut write) = socket.split();
                    let _ = tokio::io::copy(&mut read, &mut write).await;
                });
            }
        });
        for (settings, expected) in [
            (serde_json::json!({}), 4),
            (serde_json::json!({"max_streams":8}), 4),
            (
                serde_json::json!({"max_connections":0,"min_streams":0,"max_streams":8}),
                4,
            ),
            (serde_json::json!({"min_streams":2}), 13),
            (serde_json::json!({"max_connections":4}), 4),
            (serde_json::json!({"max_connections":2,"min_streams":2}), 2),
        ] {
            let proxy = vacant_address();
            let backend = vacant_address();
            let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let front = relay.local_addr().unwrap();
            let carriers = Arc::new(AtomicUsize::new(0));
            let count = carriers.clone();
            let relay_task = tokio::spawn(async move {
                let mut jobs = tokio::task::JoinSet::new();
                loop {
                    let (mut incoming, _) = relay.accept().await.unwrap();
                    count.fetch_add(1, Ordering::SeqCst);
                    jobs.spawn(async move {
                        let mut outgoing = TcpStream::connect(backend).await.unwrap();
                        let _ = tokio::io::copy_bidirectional(&mut incoming, &mut outgoing).await;
                    });
                }
            });
            let mut document = serde_json::json!([
                {"address":proxy.to_string(),"protocol":{"type":"socks"},"rules":[{
                    "masks":"0.0.0.0/0","action":"allow","client_chain":{
                        "address":front.to_string(),"protocol":{"type":"vless",
                            "user_id":"11111111-2222-4333-8444-555555555555","h2mux":settings}
                    }
                }]},
                {"address":backend.to_string(),"protocol":{"type":"vless",
                    "user_id":"11111111-2222-4333-8444-555555555555"}}
            ]);
            let core = EmbeddedCore::start_json(&document.to_string(), None)
                .await
                .unwrap();
            let mut streams = Vec::new();
            for _ in 0..25 {
                let mut stream = socks(proxy, target).await;
                echo(&mut stream).await;
                streams.push(stream);
            }
            assert_eq!(
                carriers.load(Ordering::SeqCst),
                expected,
                "settings={settings}"
            );
            core.shutdown().await.unwrap();
            drop(streams);
            relay_task.abort();
            let _ = relay_task.await;
            for invalid in [
                serde_json::json!({"max_streams":8,"max_connections":2}),
                serde_json::json!({"max_streams":8,"min_streams":2}),
                serde_json::json!({"min_streams":129}),
            ] {
                document[0]["rules"][0]["client_chain"]["protocol"]["h2mux"] = invalid.clone();
                assert!(
                    EmbeddedCore::check_json(&document.to_string())
                        .await
                        .is_err(),
                    "{invalid}"
                );
            }
        }
        echo_task.abort();
        let _ = echo_task.await;
    })
    .await
    .unwrap();
}
