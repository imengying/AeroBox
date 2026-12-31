use super::*;
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TEST: &str =
    "platform::desktop::linux::tests::dns_linklocal::scoped_dns_capture_preserves_replies_and_lan";
const CHILD: &str = "AEROBOX_LINKLOCAL_DNS_PARENT";

#[test]
#[ignore = "creates disposable user/network/mount namespaces; requires unshare, ip and nft"]
fn scoped_dns_capture_preserves_replies_and_lan() -> io::Result<()> {
    let namespace = std::fs::read_link("/proc/self/ns/net")?;
    if let Some(parent) = std::env::var_os(CHILD) {
        assert_ne!(
            namespace.as_os_str(),
            parent,
            "refusing to alter host networking"
        );
        let links: serde_json::Value = serde_json::from_str(&run("ip", &["-j", "link"])?)?;
        assert_eq!(links.as_array().unwrap().len(), 1);
        run("mount", &["-t", "tmpfs", "-o", "size=16m", "tmpfs", "/run"])?;
        // Host root is unmapped here. Give the trusted system nft executable
        // namespace-local ownership through a private, temporary bind mount.
        let nft = ["/usr/sbin/nft", "/usr/bin/nft", "/sbin/nft", "/bin/nft"]
            .iter()
            .find_map(|path| std::fs::canonicalize(path).ok())
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "system nft"))?;
        std::fs::copy(&nft, "/run/nft")?;
        run("mount", &["--bind", "/run/nft", nft.to_str().unwrap()])?;
        run("ip", &["link", "set", "lo", "up"])?;
        run("ip", &["netns", "add", "peer"])?;
        run(
            "ip",
            &[
                "link", "add", "native0", "type", "veth", "peer", "name", "remote0",
            ],
        )?;
        run("ip", &["link", "set", "remote0", "netns", "peer"])?;
        run("ip", &["link", "set", "native0", "up"])?;
        run("ip", &["addr", "add", "192.0.2.1/24", "dev", "native0"])?;
        run(
            "ip",
            &["-6", "addr", "add", "fe80::2/64", "dev", "native0", "nodad"],
        )?;
        run("ip", &["route", "add", "default", "via", "192.0.2.2"])?;
        run(
            "ip",
            &[
                "-6", "route", "add", "default", "via", "fe80::1", "dev", "native0",
            ],
        )?;
        for args in [
            vec!["link", "set", "lo", "up"],
            vec!["link", "set", "remote0", "up"],
            vec!["addr", "add", "192.0.2.2/24", "dev", "remote0"],
            vec!["-6", "addr", "add", "fe80::1/64", "dev", "remote0", "nodad"],
        ] {
            let mut arguments = vec!["-n", "peer"];
            arguments.extend(args);
            run("ip", &arguments)?;
        }
        return tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                preparation_window().await?;
                for ipv6 in [true, false] {
                    tokio::time::timeout(Duration::from_secs(30), exercise(ipv6)).await??;
                }
                Ok(())
            });
    }
    let output = std::process::Command::new("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--net",
            "--mount",
            "--pid",
            "--fork",
            "--mount-proc",
            "--propagation",
            "private",
            "--",
        ])
        .arg(std::env::current_exe()?)
        .args([
            "--exact",
            TEST,
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD, namespace)
        .output()?;
    shoes_test_support::isolated::assert_one_test_passed(&output);
    Ok(())
}

async fn preparation_window() -> io::Result<()> {
    use hickory_resolver::proto::{
        op::{Message, Query},
        rr::{Name, RecordType},
    };
    let ingress = super::super::dns_ingress::DnsIngress::new()?;
    let target = address("::1", ingress.port()?, 0);
    let udp = tokio::net::UdpSocket::bind("[::1]:0").await?;
    let mut query = Message::query();
    query.metadata.id = 7;
    query.add_query(Query::query(
        Name::from_ascii("preparation.test.").unwrap(),
        RecordType::TXT,
    ));
    let request = query.to_vec().map_err(io::Error::other)?;
    udp.send_to(&request, target).await?;
    assert!(
        tokio::time::timeout(
            Duration::from_millis(100),
            tokio::net::TcpStream::connect(target)
        )
        .await
        .is_err(),
        "TCP admitted before the guard could be installed"
    );
    // This isolated test opens the gate directly to observe whether any packet
    // from the preparation window survived. Production installs nft first.
    let mut workers = ingress.start(Arc::new(Answer))?;
    let mut buffer = [0; 4096];
    assert!(
        tokio::time::timeout(Duration::from_millis(100), udp.recv_from(&mut buffer))
            .await
            .is_err(),
        "UDP from the preparation window was queued"
    );
    for round in 0..2 {
        udp.send_to(&request, target).await?;
        tokio::time::timeout(Duration::from_secs(2), udp.recv_from(&mut buffer)).await??;
        let mut tcp = tokio::net::TcpStream::connect(target).await?;
        tcp.write_u16(request.len() as u16).await?;
        tcp.write_all(&request).await?;
        let length = tokio::time::timeout(Duration::from_secs(2), tcp.read_u16()).await??;
        tcp.read_exact(&mut buffer[..usize::from(length)]).await?;
        for worker in workers.drain(..) {
            worker.abort();
            let _ = worker.await;
        }
        if round == 0 {
            workers = ingress.start(Arc::new(Answer))?;
        }
    }
    Ok(())
}

fn index(name: &str) -> u32 {
    let name = std::ffi::CString::new(name).unwrap();
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    assert_ne!(index, 0);
    index
}

fn address(ip: &str, port: u16, scope: u32) -> SocketAddr {
    SocketAddrV6::new(ip.parse::<Ipv6Addr>().unwrap(), port, 0, scope).into()
}

#[derive(Debug)]
struct Answer;
impl crate::network::resolver::Resolver for Answer {
    fn resolve_location(
        &self,
        _: &crate::address::NetLocation,
    ) -> crate::network::resolver::ResolveFuture {
        Box::pin(async { Err(io::ErrorKind::Unsupported.into()) })
    }
    fn exchange(&self, bytes: Vec<u8>) -> crate::network::resolver::DnsExchangeFuture {
        Box::pin(async move {
            use hickory_resolver::proto::{
                op::Message,
                rr::{RData, Record, rdata},
            };
            let mut response = Message::from_vec(&bytes)
                .map_err(io::Error::other)?
                .into_response();
            response.add_answer(Record::from_rdata(
                response.queries[0].name().clone(),
                0,
                RData::TXT(rdata::TXT::new(vec!["captured".into()])),
            ));
            response.to_vec().map_err(io::Error::other)
        })
    }
}

async fn exercise(ipv6: bool) -> io::Result<()> {
    use hickory_resolver::proto::{
        op::{Message, Query},
        rr::{Name, RData, RecordType, rdata},
    };
    let (native_dns, lan_udp, lan_tcp) = in_peer(|| {
        let scope = index("remote0");
        let native_dns = std::net::UdpSocket::bind(address("fe80::1", 53, scope))?;
        let lan_udp = std::net::UdpSocket::bind(address("fe80::1", 0, scope))?;
        let lan_tcp = std::net::TcpListener::bind(address("fe80::1", 0, scope))?;
        native_dns.set_nonblocking(true)?;
        lan_udp.set_nonblocking(true)?;
        lan_tcp.set_nonblocking(true)?;
        Ok((native_dns, lan_udp, lan_tcp))
    })?;
    let native_dns = tokio::net::UdpSocket::from_std(native_dns)?;
    let lan_udp = tokio::net::UdpSocket::from_std(lan_udp)?;
    let lan_tcp = tokio::net::TcpListener::from_std(lan_tcp)?;
    let scope = index("native0");
    let dns = address("fe80::1", 53, scope);
    let mut config = configuration(false);
    config.dns_hijack = Some(true);
    if !ipv6 {
        config.addresses.retain(|address| address.is_ipv4());
        config.route_address = vec!["0.0.0.0/0".parse().unwrap()];
    }
    let (config, spec) = validated_configuration(config)?;
    let mut session = Session::prepare(spec).await?;
    session.prepare_network().await?;
    let mut tasks = Vec::new();
    session
        .ingress()
        .unwrap()
        .start(
            &config,
            Arc::new(Answer),
            Ingress::tcp_admission(&config),
            &mut tasks,
        )
        .await?;
    session.activate().await?;
    let mut query = Message::query();
    query.metadata.id = 0x1234;
    query.add_query(Query::query(
        Name::from_ascii("scoped.test.").unwrap(),
        RecordType::TXT,
    ));
    let request = query.to_vec().map_err(io::Error::other)?;
    for bound in [false, true] {
        for tcp in [false, true] {
            let reply = tokio::time::timeout(Duration::from_secs(3), async {
                if tcp {
                    let socket = tokio::net::TcpSocket::new_v6()?;
                    if bound {
                        socket2::SockRef::from(&socket).bind_device(Some(b"native0"))?;
                    }
                    let mut stream = socket.connect(dns).await?;
                    assert_eq!(stream.peer_addr()?, dns);
                    stream.write_u16(request.len() as u16).await?;
                    stream.write_all(&request).await?;
                    let length = stream.read_u16().await?;
                    let mut reply = vec![0; usize::from(length)];
                    stream.read_exact(&mut reply).await?;
                    Ok::<_, io::Error>(reply)
                } else {
                    let socket = tokio::net::UdpSocket::bind("[::]:0").await?;
                    if bound {
                        socket2::SockRef::from(&socket).bind_device(Some(b"native0"))?;
                    }
                    socket.send_to(&request, dns).await?;
                    let mut bytes = [0; 4096];
                    let (length, peer) = socket.recv_from(&mut bytes).await?;
                    assert_eq!(peer, dns);
                    Ok(bytes[..length].to_vec())
                }
            })
            .await
            .map_err(|error| {
                eprintln!("{}", run("nft", &["list", "ruleset"]).unwrap_or_default());
                eprintln!(
                    "native DNS received: {:?}",
                    native_dns.try_recv_from(&mut [0; 4096])
                );
                io::Error::other(format!("scoped DNS bound={bound} tcp={tcp}: {error}"))
            })??;
            let reply = Message::from_vec(&reply).map_err(io::Error::other)?;
            assert_eq!(reply.metadata.id, query.metadata.id);
            assert_eq!(reply.queries, query.queries);
            assert_eq!(
                reply.answers[0].data,
                RData::TXT(rdata::TXT::new(vec!["captured".into()]))
            );
        }
        let socket = tokio::net::UdpSocket::bind("[::]:0").await?;
        if bound {
            socket2::SockRef::from(&socket).bind_device(Some(b"native0"))?;
        }
        let target = address("fe80::1", lan_udp.local_addr()?.port(), scope);
        socket.send_to(b"lan", target).await?;
        let mut bytes = [0; 32];
        let (length, peer) = lan_udp.recv_from(&mut bytes).await?;
        assert_eq!(&bytes[..length], b"lan");
        lan_udp.send_to(&bytes[..length], peer).await?;
        let (length, peer) = socket.recv_from(&mut bytes).await?;
        assert_eq!(peer, target);
        assert_eq!(&bytes[..length], b"lan");
        let socket = tokio::net::TcpSocket::new_v6()?;
        if bound {
            socket2::SockRef::from(&socket).bind_device(Some(b"native0"))?;
        }
        let target = address("fe80::1", lan_tcp.local_addr()?.port(), scope);
        let mut client = socket.connect(target).await?;
        let (mut server, _) = lan_tcp.accept().await?;
        server.write_all(b"lan").await?;
        client.read_exact(&mut bytes[..3]).await?;
        assert_eq!(&bytes[..3], b"lan");
    }
    assert!(
        native_dns.try_recv_from(&mut [0; 4096]).is_err(),
        "DNS escaped to the physical peer"
    );
    // Direct access to the wildcard ingress is forbidden, including from LAN.
    let port = session.dns_port.unwrap();
    let local = tokio::net::UdpSocket::bind("[::]:0").await?;
    local
        .send_to(&request, address("fe80::2", port, scope))
        .await?;
    assert!(
        tokio::time::timeout(Duration::from_millis(100), local.recv_from(&mut [0; 4096]))
            .await
            .is_err()
    );
    let (peer_udp, peer_tcp, peer_scope) = in_peer(|| {
        let scope = index("remote0");
        let udp = std::net::UdpSocket::bind(address("fe80::1", 0, scope))?;
        udp.set_nonblocking(true)?;
        let tcp = socket2::Socket::new(
            socket2::Domain::IPV6,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )?;
        tcp.set_nonblocking(true)?;
        tcp.bind(&address("fe80::1", 0, scope).into())?;
        Ok((udp, tcp, scope))
    })?;
    let peer_udp = tokio::net::UdpSocket::from_std(peer_udp)?;
    let forbidden = address("fe80::2", port, peer_scope);
    peer_udp.send_to(&request, forbidden).await?;
    assert!(
        tokio::time::timeout(
            Duration::from_millis(100),
            peer_udp.recv_from(&mut [0; 4096])
        )
        .await
        .is_err()
    );
    let peer_tcp = tokio::net::TcpSocket::from_std_stream(peer_tcp.into());
    assert!(
        tokio::time::timeout(Duration::from_millis(100), peer_tcp.connect(forbidden))
            .await
            .is_err()
    );
    let persistent_dns = tokio::net::UdpSocket::bind("[::]:0").await?;
    persistent_dns.send_to(&request, dns).await?;
    let mut response = [0; 4096];
    let (length, peer) = tokio::time::timeout(
        Duration::from_secs(3),
        persistent_dns.recv_from(&mut response),
    )
    .await??;
    assert_eq!(peer, dns);
    assert!(
        !Message::from_vec(&response[..length])
            .map_err(io::Error::other)?
            .answers
            .is_empty()
    );
    session.deactivate().await?;
    // Listeners are deliberately still alive: deactivation itself must close
    // their admission before the caller cancels worker tasks.
    local
        .send_to(&request, address("fe80::2", port, scope))
        .await?;
    assert!(
        tokio::time::timeout(Duration::from_millis(100), local.recv_from(&mut [0; 4096]))
            .await
            .is_err()
    );
    peer_udp.send_to(&request, forbidden).await?;
    assert!(
        tokio::time::timeout(
            Duration::from_millis(100),
            peer_udp.recv_from(&mut [0; 4096])
        )
        .await
        .is_err()
    );
    for task in tasks {
        task.abort();
        let _ = task.await;
    }
    session.close().await?;
    // A reused client UDP socket must reach its real DNS server immediately
    // after stopping; no stale DNAT may point at the closed ingress port.
    persistent_dns.send_to(&request, dns).await?;
    let (length, peer) =
        tokio::time::timeout(Duration::from_secs(3), native_dns.recv_from(&mut response)).await??;
    assert_eq!(&response[..length], request.as_slice());
    native_dns.send_to(b"native-after-stop", peer).await?;
    let (length, peer) = tokio::time::timeout(
        Duration::from_secs(3),
        persistent_dns.recv_from(&mut response),
    )
    .await??;
    assert_eq!(peer, dns);
    assert_eq!(&response[..length], b"native-after-stop");
    Ok(())
}
