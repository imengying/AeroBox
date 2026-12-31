use super::*;
use crate::network::routing::udp_relay::UdpRelay;

#[cfg(test)]
mod lifecycle_tests {
    use super::*;

    #[tokio::test]
    async fn udp_session_keeps_first_reply_mode_and_releases_real_tasks() {
        timeout(Duration::from_secs(10), async {
            for initial_stream_mode in [false, true] {
                let (server, client) = crate::transport::quic_endpoint::test_endpoints_with_config(|config| {
                    configure_transport(config, crate::config::GlobalLimits::default());
                });
                let (peer, connection) = tokio::join!(
                    client
                        .connect(server.local_addr().unwrap(), "localhost")
                        .unwrap(),
                    async { server.accept().await.unwrap().await },
                );
                let peer = peer.unwrap();
                let connection = connection.unwrap();
                let resolver: Arc<dyn Resolver> = Arc::new(crate::network::resolver::NativeResolver::new());
                let selector = Arc::new(
                    crate::transport::tcp::tcp_client_handler_factory::create_test_selector(
                        vec![crate::config::ResolvedRuleConfig::default()],
                        resolver.clone(),
                    )
                    .unwrap(),
                );
                let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let target = socket.local_addr().unwrap();
                let destination = NetLocation::from_ip_addr(target.ip(), target.port());
                let map = Arc::new(UdpState::new());
                let parent = CancellationToken::new();
                for generation in 0..2 {
                    let first_mode = initial_stream_mode ^ (generation != 0);
                    for (index, receive_mode) in [first_mode, !first_mode].into_iter().enumerate() {
                        let payload = [generation, index as u8, 42];
                        process_udp_packet(
                            &connection,
                            &selector,
                            &resolver,
                            &map,
                            UdpPacket {
                                assoc_id: 7,
                                packet_id: index as u16,
                                frag_total: 1,
                                frag_id: 0,
                                remote_location: Some(destination.clone()),
                                payload_fragment: &payload,
                            },
                            receive_mode,
                            &parent,
                        )
                        .await
                        .unwrap();
                        let mut request = [0; 64];
                        let (length, source) = socket.recv_from(&mut request).await.unwrap();
                        assert_eq!(&request[..length], &payload);
                        socket.send_to(&payload, source).await.unwrap();
                        let (stream_mode, wire) = tokio::select! {
                            stream = peer.accept_uni() => (true, stream.unwrap().read_to_end(1024).await.unwrap()),
                            data = peer.read_datagram() => (false, data.unwrap().to_vec()),
                        };
                        assert_eq!(stream_mode, first_mode);
                        let reply = parse_udp_packet(&wire).unwrap();
                        assert_eq!(reply.assoc_id, 7);
                        assert_eq!(reply.remote_location, Some(destination.clone()));
                        assert_eq!(reply.payload_fragment, payload);
                        assert_eq!(map.sessions.len(), 1);
                        assert_eq!(map.slots.snapshot().active, 1);
                    }
                    let (relay, task, child) = {
                        let entry = map.sessions.get(&7).unwrap();
                        (
                            Arc::downgrade(&entry.send_socket),
                            entry.task.clone().unwrap(),
                            entry.cancel_token.clone(),
                        )
                    };
                    if generation == 1 {
                        parent.cancel();
                        while !task.is_finished() {
                            tokio::task::yield_now().await;
                        }
                    }
                    map.sessions.remove(&7);
                    while relay.upgrade().is_some() || !task.is_finished() {
                        tokio::task::yield_now().await;
                    }
                    assert!(child.is_cancelled());
                    assert_eq!(map.slots.snapshot().active, 0);
                }
                connection.close(0u32.into(), b"done");
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn fake_dns_adapter_contract() {
        use crate::transport::tcp::ingress::tests::FakeTcpCase;
        use tokio::io::AsyncReadExt;
        timeout(Duration::from_secs(10), async {
            for case in [
                FakeTcpCase::Dns,
                FakeTcpCase::Tls,
                FakeTcpCase::Http,
                FakeTcpCase::Plain,
                FakeTcpCase::Unknown,
            ] {
                let mut tasks = JoinSet::new();
                let (selector, resolver, target, payload) = case.fixture(&mut tasks).await;
                let split = payload.len().min(5);
                let prefix = payload[..split].to_vec();
                let (server, mut peer) = tokio::io::duplex(8192);
                tasks.spawn(async move {
                    let result =
                        relay_tcp_stream(Box::new(server), target, prefix, selector, resolver)
                            .await;
                    assert_eq!(result.is_err(), case == FakeTcpCase::Unknown);
                });
                peer.write_all(&payload[split..]).await.unwrap();
                peer.shutdown().await.unwrap();
                let mut reply = Vec::new();
                peer.read_to_end(&mut reply).await.unwrap();
                if case == FakeTcpCase::Unknown {
                    assert!(reply.is_empty());
                } else {
                    case.assert_reply(&reply);
                }
                while let Some(result) = tasks.join_next().await {
                    result.unwrap();
                }
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn sniff_replays_header_tail_without_an_ack_frame() {
        use tokio::io::AsyncReadExt;
        timeout(Duration::from_secs(5), async {
            let mut tasks = JoinSet::new();
            let hello = crate::network::sniff::tests::hello(&rustls::version::TLS13, true);
            let (selector, resolver) =
                crate::transport::tcp::ingress::tests::socks_target(hello.clone(), &mut tasks)
                    .await;
            let target =
                NetLocation::from_str(crate::transport::tcp::ingress::tests::TARGET, None).unwrap();
            let (server, mut peer) = tokio::io::duplex(8192);
            let prefix = hello[..5].to_vec();
            tasks.spawn(async move {
                relay_tcp_stream(Box::new(server), target, prefix, selector, resolver)
                    .await
                    .unwrap();
            });
            peer.write_all(&hello[5..]).await.unwrap();
            peer.shutdown().await.unwrap();
            let mut response = Vec::new();
            peer.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, b"greetinglater");
            while let Some(result) = tasks.join_next().await {
                result.unwrap();
            }
        })
        .await
        .unwrap();
    }

    #[test]
    fn truncated_payload_with_absent_address_is_rejected() {
        assert!(parse_udp_packet(&[5, 2, 0, 1, 0, 1, 2, 1, 0, 1, 0xff]).is_err());
        let mut packet = vec![5, 2, 0, 1, 0, 1, 1, 0, 0, 3, 1, 127, 0, 0, 1, 0, 53];
        packet.extend_from_slice(b"dns");
        assert_eq!(parse_udp_packet(&packet).unwrap().payload_fragment, b"dns");
        for len in 0..packet.len() {
            assert!(parse_udp_packet(&packet[..len]).is_err());
        }
        for count in [0, 1, 2, 255] {
            for id in 0..=255 {
                packet[6] = count;
                packet[7] = id;
                assert_eq!(parse_udp_packet(&packet).is_ok(), count != 0 && id < count);
            }
        }
    }

    #[tokio::test]
    async fn map_removal_releases_reply_task() {
        let socket = Arc::new(
            UdpRelay::new(
                Arc::new(ClientProxySelector::new(Vec::new())),
                Arc::new(crate::network::resolver::NativeResolver::new()),
                None,
            )
            .unwrap(),
        );
        let weak = Arc::downgrade(&socket);
        let token = CancellationToken::new();
        let task_socket = socket.clone();
        let task = tokio::spawn(async move {
            let _socket = task_socket;
            std::future::pending::<()>().await;
        });
        let session = Arc::new(UdpSession {
            send_socket: socket,
            cancel_token: token.clone(),
            task: Some(task.abort_handle()),
            _permit: None,
        });
        let map: UdpSessionMap = Arc::new(UdpState::new());
        map.sessions.insert(1, session);
        let snapshot = map
            .sessions
            .get(&1)
            .map(|entry| entry.value().clone())
            .unwrap();
        map.sessions.remove(&1);
        assert!(!token.is_cancelled());
        drop(snapshot);
        assert!(token.is_cancelled());
        let _ = task.await;
        assert!(weak.upgrade().is_none());
    }
}

#[cfg(test)]
mod auth_tests {
    use super::*;
    use crate::transport::tcp::tcp_client_handler_factory::create_test_selector;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const UUID: [u8; 16] = [0x55; 16];
    const PASSWORD: &str = "tuic-password";

    struct Peer {
        connection: quinn::Connection,
        server: tokio::task::JoinHandle<std::io::Result<()>>,
        _endpoints: (quinn::Endpoint, quinn::Endpoint),
    }

    async fn connect(selector: Arc<ClientProxySelector>) -> Peer {
        connect_with_resolver(
            selector,
            Arc::new(crate::network::resolver::NativeResolver::new()),
        )
        .await
    }

    async fn connect_with_resolver(
        selector: Arc<ClientProxySelector>,
        resolver: Arc<dyn Resolver>,
    ) -> Peer {
        connect_with_limits(selector, resolver, crate::runtime::resources::limits()).await
    }

    async fn connect_with_limits(
        selector: Arc<ClientProxySelector>,
        resolver: Arc<dyn Resolver>,
        limits: crate::config::GlobalLimits,
    ) -> Peer {
        let mut settings = pre_auth::Settings::new(limits);
        let (server, client) =
            crate::transport::quic_endpoint::test_endpoints_with_config(|config| {
                settings = configure_transport(config, limits).1;
            });
        let address = server.local_addr().unwrap();
        let accepting = server.clone();
        let server_task = tokio::spawn(async move {
            let incoming = accepting.accept().await.unwrap();
            process_connection(
                selector,
                resolver,
                Arc::from(UUID.as_slice()),
                PASSWORD.into(),
                incoming.accept().unwrap(),
                false,
                settings,
            )
            .await
        });
        let connection = client.connect(address, "localhost").unwrap().await.unwrap();
        Peer {
            connection,
            server: server_task,
            _endpoints: (server, client),
        }
    }

    async fn send_uni(connection: &quinn::Connection, bytes: &[u8]) {
        let mut stream = connection.open_uni().await.unwrap();
        stream.write_all(bytes).await.unwrap();
        stream.finish().unwrap();
    }

    fn authenticate_command(connection: &quinn::Connection, password: &str) -> Vec<u8> {
        let mut token = [0; 32];
        connection
            .export_keying_material(&mut token, &UUID, password.as_bytes())
            .unwrap();
        let mut command = vec![5, COMMAND_TYPE_AUTHENTICATE];
        command.extend_from_slice(&UUID);
        command.extend_from_slice(&token);
        command
    }

    fn packet(target: SocketAddr, payload: &[u8]) -> Vec<u8> {
        let mut bytes = vec![5, COMMAND_TYPE_PACKET, 0, 1, 0, 1, 1, 0];
        bytes.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&serialize_address(&NetLocation::from_ip_addr(
            target.ip(),
            target.port(),
        )));
        bytes.extend_from_slice(payload);
        bytes
    }

    async fn direct_peer(limits: crate::config::GlobalLimits) -> Peer {
        direct_peer_with_fragmentation(limits, false).await
    }

    async fn direct_peer_with_fragmentation(
        limits: crate::config::GlobalLimits,
        fragment: bool,
    ) -> Peer {
        let resolver: Arc<dyn Resolver> = Arc::new(crate::network::resolver::NativeResolver::new());
        let rule = crate::config::ResolvedRuleConfig {
            action: crate::config::ResolvedRuleActionConfig::Allow {
                override_address: None,
                client_chains: crate::option_util::NoneOrSome::One(
                    crate::config::ResolvedClientChain {
                        hops: crate::option_util::OneOrSome::One(
                            crate::config::ResolvedClientHop::Single(
                                crate::config::ResolvedClientConfig {
                                    dial_options: crate::network::dial_options::DialOptions {
                                        udp_fragment: Some(fragment),
                                        ..Default::default()
                                    },
                                    ..Default::default()
                                },
                            ),
                        ),
                    },
                ),
            },
            ..Default::default()
        };
        let selector = Arc::new(create_test_selector(vec![rule], resolver.clone()).unwrap());
        connect_with_limits(selector, resolver, limits).await
    }

    async fn tcp_roundtrip(peer: &Peer) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (mut send, mut recv) = peer.connection.open_bi().await.unwrap();
        let mut request = vec![5, COMMAND_TYPE_CONNECT];
        let address = listener.local_addr().unwrap();
        request.extend_from_slice(&serialize_address(&NetLocation::from_ip_addr(
            address.ip(),
            address.port(),
        )));
        request.extend_from_slice(b"hello");
        send.write_all(&request).await.unwrap();
        send.finish().unwrap();
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut data = Vec::new();
        socket.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"hello");
        socket.write_all(&data).await.unwrap();
        socket.shutdown().await.unwrap();
        assert_eq!(recv.read_to_end(1024).await.unwrap(), b"hello");
    }

    #[tokio::test]
    async fn largest_early_packets_release_receive_credit_without_fin() {
        timeout(Duration::from_secs(20), async {
            for stream_window in [16384, 65536] {
                for limit in [Some(1), Some(4), None] {
                    for bind in ["127.0.0.1:0", "[::1]:0"] {
                        let socket = tokio::net::UdpSocket::bind(bind).await.unwrap();
                        // IPv6 headers put a 65507-byte payload above even
                        // loopback's 65536 MTU. This tests QUIC receive credit;
                        // explicitly permit IP fragmentation on its UDP exit.
                        let peer = direct_peer_with_fragmentation(
                            crate::config::GlobalLimits {
                                max_streams_per_connection: limit,
                                quic_receive_window: 65536,
                                quic_stream_window: stream_window,
                                ..Default::default()
                            },
                            true,
                        )
                        .await;
                        let payload = vec![0x71; 65507];
                        let command = packet(socket.local_addr().unwrap(), &payload);
                        let mut early = peer.connection.open_uni().await.unwrap();
                        early.write_all(&command).await.unwrap();
                        // Complete framed commands release credit without requiring a FIN.
                        assert_eq!(early.stopped().await.unwrap(), Some(0u32.into()));
                        let mut received = vec![0; 65535];
                        assert!(
                            timeout(Duration::from_millis(20), socket.recv(&mut received))
                                .await
                                .is_err()
                        );
                        let mut auth = peer.connection.open_uni().await.unwrap();
                        auth.write_all(&authenticate_command(&peer.connection, PASSWORD))
                            .await
                            .unwrap();
                        let len = socket.recv(&mut received).await.unwrap();
                        assert_eq!(&received[..len], &payload);
                        tcp_roundtrip(&peer).await;
                        peer.connection.close(0u32.into(), b"done");
                        let _ = peer.server.await;
                    }
                }
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn delayed_auth_is_not_evicted_by_higher_stream_ids() {
        timeout(Duration::from_secs(10), async {
            for limit in [1, 2] {
                for prefix_len in [0, 1] {
                    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                    let peer = direct_peer(crate::config::GlobalLimits {
                        max_streams_per_connection: Some(limit),
                        quic_receive_window: 65536,
                        quic_stream_window: 16384,
                        ..Default::default()
                    })
                    .await;
                    let command = authenticate_command(&peer.connection, PASSWORD);
                    let mut auth = peer.connection.open_uni().await.unwrap();
                    auth.write_all(&command[..prefix_len]).await.unwrap();
                    let mut partials = Vec::new();
                    for _ in 1..limit {
                        partials.push(peer.connection.open_uni().await.unwrap());
                    }
                    let mut data = peer.connection.open_uni().await.unwrap();
                    data.write_all(&packet(socket.local_addr().unwrap(), b"reordered"))
                        .await
                        .unwrap();
                    // A higher stream ID implicitly opens earlier streams before their bytes arrive.
                    assert_eq!(data.stopped().await.unwrap(), Some(0u32.into()));
                    auth.write_all(&command[prefix_len..]).await.unwrap();
                    let mut response = [0; 32];
                    let len = socket.recv(&mut response).await.unwrap();
                    assert_eq!(&response[..len], b"reordered");
                    tcp_roundtrip(&peer).await;
                    peer.connection.close(0u32.into(), b"done");
                    let _ = peer.server.await;
                }
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn stalled_headers_and_split_auth_keep_a_control_slot() {
        timeout(Duration::from_secs(15), async {
            for limit in [1, 4] {
                for auth_first in [false, true] {
                    let peer = direct_peer(crate::config::GlobalLimits {
                        max_streams_per_connection: Some(limit),
                        quic_receive_window: 65536,
                        quic_stream_window: 16384,
                        ..Default::default()
                    })
                    .await;
                    let mut auth = if auth_first {
                        let mut auth = peer.connection.open_uni().await.unwrap();
                        auth.write_all(&[5, COMMAND_TYPE_AUTHENTICATE])
                            .await
                            .unwrap();
                        Some(auth)
                    } else {
                        None
                    };
                    let mut stalled = if !auth_first || limit > 1 {
                        let mut stream = peer.connection.open_uni().await.unwrap();
                        stream.write_all(&[5]).await.unwrap();
                        Some(stream)
                    } else {
                        None
                    };
                    if auth_first {
                        for id in 0..8 {
                            send_uni(&peer.connection, &[5, COMMAND_TYPE_DISSOCIATE, 0, id]).await;
                        }
                        auth.as_mut()
                            .unwrap()
                            .write_all(&authenticate_command(&peer.connection, PASSWORD)[2..])
                            .await
                            .unwrap();
                    } else {
                        send_uni(
                            &peer.connection,
                            &authenticate_command(&peer.connection, PASSWORD),
                        )
                        .await;
                    }
                    tcp_roundtrip(&peer).await;
                    if let Some(stream) = &mut stalled {
                        let _ = stream.reset(0u32.into());
                    }
                    peer.connection.close(0u32.into(), b"done");
                    let _ = peer.server.await;
                }
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn early_tcp_returns_credit_and_rejects_whole_streams_on_overflow() {
        timeout(Duration::from_secs(15), async {
            for (overflow, finish_early) in [(false, false), (false, true), (true, false)] {
                let peer = direct_peer(crate::config::GlobalLimits {
                    max_streams_per_connection: Some(1),
                    quic_receive_window: 65536,
                    quic_stream_window: 16384,
                    ..Default::default()
                })
                .await;
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let target = listener.local_addr().unwrap();
                let (mut send, mut recv) = peer.connection.open_bi().await.unwrap();
                let payload = vec![42; if overflow { 100000 } else { 65536 }];
                let mut request = vec![5, COMMAND_TYPE_CONNECT];
                request.extend_from_slice(&serialize_address(&NetLocation::from_ip_addr(
                    target.ip(),
                    target.port(),
                )));
                request.extend_from_slice(&payload);
                let write = send.write_all(&request).await;
                if overflow {
                    let _ = write;
                    assert_eq!(send.stopped().await.unwrap(), Some(0u32.into()));
                } else {
                    write.unwrap();
                    if finish_early {
                        send.finish().unwrap();
                    }
                }
                assert!(
                    timeout(Duration::from_millis(20), listener.accept())
                        .await
                        .is_err()
                );
                send_uni(
                    &peer.connection,
                    &authenticate_command(&peer.connection, PASSWORD),
                )
                .await;
                if overflow {
                    assert!(
                        timeout(Duration::from_secs(1), recv.read_to_end(100))
                            .await
                            .expect("overflow stream must reset")
                            .is_err()
                    );
                    assert!(
                        timeout(Duration::from_millis(20), listener.accept())
                            .await
                            .is_err()
                    );
                } else {
                    let (mut socket, _) = listener.accept().await.unwrap();
                    if !finish_early {
                        send.finish().unwrap();
                    }
                    let echo = tokio::spawn(async move {
                        let mut data = Vec::new();
                        socket.read_to_end(&mut data).await.unwrap();
                        assert_eq!(data, payload);
                        socket.write_all(&data).await.unwrap();
                        socket.shutdown().await.unwrap();
                    });
                    assert_eq!(recv.read_to_end(100000).await.unwrap(), vec![42; 65536]);
                    echo.await.unwrap();
                }
                // STOP_SENDING returns data credit; the sender must reset to release its slot.
                drop(send);
                timeout(Duration::from_secs(2), tcp_roundtrip(&peer))
                    .await
                    .expect("subsequent TCP stream must work");
                peer.connection.close(0u32.into(), b"done");
                let _ = peer.server.await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn early_udp_streams_wait_for_auth_and_keep_each_destination() {
        #[derive(Debug)]
        struct LocalResolver;
        impl Resolver for LocalResolver {
            fn resolve_location(
                &self,
                location: &NetLocation,
            ) -> crate::network::resolver::ResolveFuture {
                let port = location.port();
                Box::pin(async move { Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))]) })
            }
        }
        tokio::time::timeout(Duration::from_secs(10), async {
            for stream_mode in [true, false] {
                let first = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let second = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let resolver: Arc<dyn Resolver> = Arc::new(LocalResolver);
                let peer = connect_with_resolver(
                    Arc::new(
                        create_test_selector(
                            vec![crate::config::ResolvedRuleConfig::default()],
                            resolver.clone(),
                        )
                        .unwrap(),
                    ),
                    resolver,
                )
                .await;
                let packet = |target: &NetLocation, id: u16| {
                    let mut bytes = vec![5, COMMAND_TYPE_PACKET, 0, 1];
                    bytes.extend_from_slice(&id.to_be_bytes());
                    bytes.extend_from_slice(&[1, 0, 0, 5]);
                    bytes.extend_from_slice(&serialize_address(target));
                    bytes.extend_from_slice(b"hello");
                    bytes
                };
                let first_target = NetLocation::new(
                    Address::Hostname("localhost".into()),
                    first.local_addr().unwrap().port(),
                );
                let bytes = packet(&first_target, 1);
                if stream_mode {
                    send_uni(&peer.connection, &bytes).await;
                } else {
                    peer.connection.send_datagram(bytes.into()).unwrap();
                }
                let mut buf = [0; 32];
                assert!(
                    timeout(Duration::from_millis(50), first.recv_from(&mut buf))
                        .await
                        .is_err()
                );
                send_uni(
                    &peer.connection,
                    &authenticate_command(&peer.connection, PASSWORD),
                )
                .await;
                for (index, socket) in [&first, &second].into_iter().enumerate() {
                    if index == 1 {
                        let target = NetLocation::from_ip_addr(
                            socket.local_addr().unwrap().ip(),
                            socket.local_addr().unwrap().port(),
                        );
                        let bytes = packet(&target, 2);
                        if stream_mode {
                            send_uni(&peer.connection, &bytes).await;
                        } else {
                            peer.connection.send_datagram(bytes.into()).unwrap();
                        }
                    }
                    let (count, from) = socket.recv_from(&mut buf).await.unwrap();
                    assert_eq!(&buf[..count], b"hello");
                    socket.send_to(b"reply", from).await.unwrap();
                    let response = if stream_mode {
                        peer.connection
                            .accept_uni()
                            .await
                            .unwrap()
                            .read_to_end(1024)
                            .await
                            .unwrap()
                    } else {
                        loop {
                            let data = peer.connection.read_datagram().await.unwrap();
                            if data.get(1) == Some(&COMMAND_TYPE_PACKET) {
                                break data.to_vec();
                            }
                        }
                    };
                    let parsed = parse_udp_packet(&response).unwrap();
                    assert_eq!(parsed.payload_fragment, b"reply");
                    assert_eq!(
                        parsed.remote_location.unwrap().port(),
                        socket.local_addr().unwrap().port()
                    );
                }
                peer.connection.close(0u32.into(), b"done");
                let _ = peer.server.await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn authenticated_clients_can_connect_after_earlier_commands() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = echo.local_addr().unwrap().port();
            let echo_task = tokio::spawn(async move {
                let (mut socket, _) = echo.accept().await.unwrap();
                let mut request = [0; 5];
                socket.read_exact(&mut request).await.unwrap();
                socket.write_all(&request).await.unwrap();
                socket.shutdown().await.unwrap();
            });
            let resolver: Arc<dyn Resolver> =
                Arc::new(crate::network::resolver::NativeResolver::new());
            let peer = connect(Arc::new(
                create_test_selector(vec![crate::config::ResolvedRuleConfig::default()], resolver)
                    .unwrap(),
            ))
            .await;

            // Commands may precede authentication and are dispatched only after it succeeds.
            let mut partial = peer.connection.open_uni().await.unwrap();
            partial.write_all(&[5]).await.unwrap();
            send_uni(&peer.connection, &[5, COMMAND_TYPE_DISSOCIATE, 0, 1]).await;
            send_uni(
                &peer.connection,
                &authenticate_command(&peer.connection, PASSWORD),
            )
            .await;

            let (mut send, mut recv) = peer.connection.open_bi().await.unwrap();
            let mut connect = vec![5, COMMAND_TYPE_CONNECT, 0x01, 127, 0, 0, 1];
            connect.extend_from_slice(&port.to_be_bytes());
            connect.extend_from_slice(b"hello");
            send.write_all(&connect).await.unwrap();
            send.finish().unwrap();
            assert_eq!(recv.read_to_end(1024).await.unwrap(), b"hello");
            partial
                .write_all(&[COMMAND_TYPE_DISSOCIATE, 0, 2])
                .await
                .unwrap();
            partial.finish().unwrap();
            echo_task.await.unwrap();
            assert!(!peer.server.is_finished());
            peer.connection.close(0u32.into(), b"done");
            let _ = peer.server.await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn packet_before_auth_is_retained_without_pre_auth_dispatch() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let echo = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
            let target = NetLocation::from_str(
                &format!("127.0.0.1:{}", echo.local_addr().unwrap().port()),
                None,
            )
            .unwrap();
            let resolver: Arc<dyn Resolver> =
                Arc::new(crate::network::resolver::NativeResolver::new());
            let peer = connect(Arc::new(
                create_test_selector(vec![crate::config::ResolvedRuleConfig::default()], resolver)
                    .unwrap(),
            ))
            .await;
            let mut packet = vec![5, COMMAND_TYPE_PACKET, 0, 7, 0, 9, 1, 0, 0, 5];
            packet.extend_from_slice(&serialize_address(&target));
            packet.extend_from_slice(b"first");
            send_uni(&peer.connection, &packet).await;
            let mut buffer = [0; 64];
            assert!(
                tokio::time::timeout(Duration::from_millis(50), echo.recv_from(&mut buffer))
                    .await
                    .is_err()
            );
            send_uni(
                &peer.connection,
                &authenticate_command(&peer.connection, PASSWORD),
            )
            .await;
            let (length, remote) = echo.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..length], b"first");
            echo.send_to(b"reply", remote).await.unwrap();
            let mut receive = peer.connection.accept_uni().await.unwrap();
            let response = receive.read_to_end(1024).await.unwrap();
            assert!(response.ends_with(b"reply"));
            peer.connection.close(0u32.into(), b"done");
            let _ = peer.server.await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn rejected_authentication_closes_the_connection() {
        tokio::time::timeout(Duration::from_secs(10), async {
            for (case, version, uuid, password) in [
                ("wrong uuid", 5, [0x66; 16], PASSWORD),
                ("wrong password", 5, UUID, "wrong-password"),
                ("unsupported version", 4, UUID, PASSWORD),
            ] {
                let peer = connect(Arc::new(ClientProxySelector::new(Vec::new()))).await;
                // The token always binds UUID, so a wrong UUID is sent with a valid token.
                let mut command = authenticate_command(&peer.connection, password);
                command[0] = version;
                command[2..18].copy_from_slice(&uuid);
                send_uni(&peer.connection, &command).await;
                match peer.connection.closed().await {
                    quinn::ConnectionError::ApplicationClosed(close) => {
                        assert_eq!(&close.reason[..], b"auth failed", "{case}");
                    }
                    other => panic!("{case}: unexpected close {other:?}"),
                }
                assert!(peer.server.await.unwrap().is_err(), "{case}");
            }
        })
        .await
        .unwrap();
    }

    #[test]
    fn pre_auth_pressure_and_cleanup_release_stream_permits() {
        if std::env::var_os("SHOES_TUIC_PRESSURE_CHILD").is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "protocol::tuic_server::tests::auth_tests::pre_auth_pressure_and_cleanup_release_stream_permits",
                    "--quiet",
                ])
                .env("SHOES_TUIC_PRESSURE_CHILD", "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("test result: ok. 1 passed;"));
            return;
        }
        crate::runtime::resources::configure(crate::config::GlobalLimits {
            max_streams: Some(3),
            max_streams_per_connection: Some(4),
            ..Default::default()
        })
        .unwrap();
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                timeout(Duration::from_secs(15), async {
                    let configured = crate::runtime::resources::limits();
                    crate::runtime::resources::configure(crate::config::GlobalLimits {
                        max_streams: Some(1),
                        ..configured
                    })
                    .unwrap();
                    let unauthenticated = direct_peer(crate::runtime::resources::limits()).await;
                    send_uni(
                        &unauthenticated.connection,
                        &[5, COMMAND_TYPE_DISSOCIATE, 0, 1],
                    )
                    .await;
                    while crate::runtime::resources::snapshot()
                        .quic_buffer_bytes
                        .active
                        == 0
                    {
                        tokio::task::yield_now().await;
                    }
                    assert_eq!(crate::runtime::resources::snapshot().streams.active, 0);
                    let authenticated = direct_peer(crate::runtime::resources::limits()).await;
                    send_uni(
                        &authenticated.connection,
                        &authenticate_command(&authenticated.connection, PASSWORD),
                    )
                    .await;
                    tcp_roundtrip(&authenticated).await;
                    authenticated.connection.close(0u32.into(), b"done");
                    let _ = authenticated.server.await;
                    unauthenticated.server.abort();
                    let _ = unauthenticated.server.await;
                    assert_eq!(
                        crate::runtime::resources::snapshot()
                            .quic_buffer_bytes
                            .active,
                        0
                    );
                    crate::runtime::resources::configure(configured).unwrap();

                    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                    let peer = direct_peer(crate::config::GlobalLimits {
                        quic_receive_window: 131072,
                        ..configured
                    })
                    .await;
                    crate::runtime::resources::configure(crate::config::GlobalLimits {
                        quic_receive_window: 65536,
                        ..configured
                    })
                    .unwrap();
                    let payload = vec![42; 40000];
                    for _ in 0..2 {
                        let mut stream = peer.connection.open_uni().await.unwrap();
                        stream
                            .write_all(&packet(socket.local_addr().unwrap(), &payload))
                            .await
                            .unwrap();
                        assert_eq!(stream.stopped().await.unwrap(), Some(0u32.into()));
                    }
                    // Existing listeners retain their staging allowance across a window reload.
                    assert_eq!(
                        crate::runtime::resources::snapshot()
                            .quic_buffer_bytes
                            .active,
                        80034
                    );
                    send_uni(
                        &peer.connection,
                        &authenticate_command(&peer.connection, PASSWORD),
                    )
                    .await;
                    let mut response = vec![0; 65535];
                    for _ in 0..2 {
                        let len = socket.recv(&mut response).await.unwrap();
                        assert_eq!(&response[..len], &payload);
                    }
                    peer.connection.close(0u32.into(), b"done");
                    let _ = peer.server.await;
                    assert_eq!(
                        crate::runtime::resources::snapshot()
                            .quic_buffer_bytes
                            .active,
                        0
                    );

                    let peer = direct_peer(configured).await;
                    let rejected = crate::runtime::resources::snapshot()
                        .quic_buffer_bytes
                        .rejected;
                    crate::runtime::resources::configure(crate::config::GlobalLimits {
                        quic_memory_bytes: Some(1),
                        ..configured
                    })
                    .unwrap();
                    let mut early = peer.connection.open_uni().await.unwrap();
                    early
                        .write_all(&packet(socket.local_addr().unwrap(), b"denied"))
                        .await
                        .unwrap();
                    assert_eq!(early.stopped().await.unwrap(), Some(0u32.into()));
                    assert!(
                        crate::runtime::resources::snapshot()
                            .quic_buffer_bytes
                            .rejected
                            > rejected
                    );
                    assert_eq!(
                        crate::runtime::resources::snapshot()
                            .quic_buffer_bytes
                            .active,
                        0
                    );
                    send_uni(
                        &peer.connection,
                        &authenticate_command(&peer.connection, PASSWORD),
                    )
                    .await;
                    tcp_roundtrip(&peer).await;
                    assert!(
                        timeout(Duration::from_millis(20), socket.recv(&mut response))
                            .await
                            .is_err()
                    );
                    peer.connection.close(0u32.into(), b"done");
                    let _ = peer.server.await;
                    crate::runtime::resources::configure(configured).unwrap();

                    for case in [
                        "success",
                        "invalid",
                        "timeout",
                        "cancel",
                        "truncated",
                        "peer_close",
                    ] {
                        let peer = direct_peer(crate::runtime::resources::limits()).await;
                        let mut stalled = peer.connection.open_uni().await.unwrap();
                        stalled.write_all(&[5]).await.unwrap();
                        for id in 0..8 {
                            send_uni(&peer.connection, &[5, COMMAND_TYPE_DISSOCIATE, 0, id]).await;
                        }
                        timeout(Duration::from_secs(1), async {
                            while crate::runtime::resources::snapshot()
                                .quic_buffer_bytes
                                .active
                                == 0
                            {
                                tokio::task::yield_now().await;
                            }
                        })
                        .await
                        .unwrap();
                        let mut bodies = None;
                        if case != "success" {
                            let mut partial = peer.connection.open_uni().await.unwrap();
                            partial
                                .write_all(&[5, 2, 0, 1, 0, 1, 1, 0, 255, 255, 0xff])
                                .await
                                .unwrap();
                            let (mut send, recv) = peer.connection.open_bi().await.unwrap();
                            send.write_all(&[5, COMMAND_TYPE_CONNECT]).await.unwrap();
                            while crate::runtime::resources::snapshot()
                                .quic_buffer_bytes
                                .active
                                < 65546 + 4096
                            {
                                tokio::task::yield_now().await;
                            }
                            bodies = Some((partial, send, recv));
                        }
                        assert_eq!(crate::runtime::resources::snapshot().streams.active, 0);
                        match case {
                            "success" | "invalid" => {
                                let password = if case == "success" { PASSWORD } else { "wrong" };
                                send_uni(
                                    &peer.connection,
                                    &authenticate_command(&peer.connection, password),
                                )
                                .await;
                            }
                            "cancel" => peer.server.abort(),
                            "truncated" => send_uni(&peer.connection, &[5]).await,
                            "peer_close" => peer.connection.close(0u32.into(), b"done"),
                            _ => {}
                        }
                        if case == "success" {
                            tcp_roundtrip(&peer).await;
                            timeout(Duration::from_secs(1), async {
                                while crate::runtime::resources::snapshot().streams.active != 0 {
                                    tokio::task::yield_now().await;
                                }
                            })
                            .await
                            .unwrap();
                            assert!(!peer.server.is_finished());
                            peer.connection.close(0u32.into(), b"done");
                        }
                        let _ = peer.server.await;
                        drop(bodies);
                        assert_eq!(
                            crate::runtime::resources::snapshot().streams.active,
                            0,
                            "{case}"
                        );
                        assert_eq!(
                            crate::runtime::resources::snapshot()
                                .quic_buffer_bytes
                                .active,
                            0,
                            "{case}"
                        );
                        assert!(
                            crate::runtime::resources::snapshot().streams.peak <= 3,
                            "{case}"
                        );
                        assert!(crate::runtime::resources::try_stream().is_some());
                    }
                })
                .await
                .unwrap();
            });
    }
}
