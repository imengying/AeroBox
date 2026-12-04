use super::*;
use crate::net::session::{NetworkState, Session};
use std::cell::RefCell;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn configs(address: std::net::SocketAddr, members: &[&str]) -> Vec<Config> {
    serde_json::from_value(serde_json::json!([
        {"client_group":"chosen", "type":"selector", "client_chains": members.iter().map(|member| {
            serde_json::json!({"chain":[{"name":member,"protocol":{"type":"direct"}}]})
        }).collect::<Vec<_>>()},
        {"address":address.to_string(),"protocol":{"type":"socks"}}
    ]))
    .unwrap()
}

async fn socks(address: std::net::SocketAddr) -> tokio::net::TcpStream {
    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut reply = [0; 2];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [5, 0]);
    stream
}

#[tokio::test]
async fn offline_reload_rejects_bad_replacements_and_selects_pending_members_without_waiting() {
    use futures::StreamExt;

    const NAME: &str = "net::process::session_tests::offline_reload_rejects_bad_replacements_and_selects_pending_members_without_waiting";
    const CHILD: &str = "AEROBOX_OFFLINE_SELECTION_TEST";
    if std::env::var_os(CHILD).is_none() {
        aerobox_test_support::isolated::run_isolated(NAME, CHILD, "1");
        return;
    }
    tokio::time::timeout(Duration::from_secs(10), async {
        let reserved = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = reserved.local_addr().unwrap();
        drop(reserved);
        let (events, receiver) = mpsc::channel(8);
        let (ack, _reconciled) = mpsc::channel(8);
        let network = crate::net::desktop::NetworkSession::with_test_events(receiver, ack);
        let control =
            crate::net::control::runtime::ControlService::new(Default::default()).unwrap();
        let runtime = control.runtime.clone();
        let session = TEST_CONTROL
            .scope(
                RefCell::new(Some(control)),
                crate::net::desktop::TEST_NETWORK.scope(
                    RefCell::new(Some(network)),
                    Session::start(configs(address, &["first", "second"])),
                ),
            )
            .await
            .unwrap();
        let old = runtime.generation().unwrap();
        let mut state = session.subscribe_network_state();
        let mut live = socks(address).await;
        events.send(Some(false)).await.unwrap();
        state
            .wait_for(|state| *state == NetworkState::WaitingForNetwork)
            .await
            .unwrap();
        assert_eq!(live.read(&mut [0]).await.unwrap(), 0);
        tokio::time::timeout(
            Duration::from_secs(1),
            session.select("chosen".into(), "second".into()),
        )
        .await
        .expect("offline selection waited for recovery")
        .unwrap();
        assert_eq!(old.catalog.selection.snapshot()["chosen"], "second");

        let accepted = configs(address, &["first", "third"]);
        session.reload(accepted.clone()).await.unwrap();
        let mut rejected = accepted;
        let Config::ClientConfigGroup(group) = &mut rejected[0] else {
            unreachable!()
        };
        group.default = Some("missing".into());
        assert!(session.reload(rejected).await.is_err());
        tokio::time::timeout(
            Duration::from_secs(1),
            session.select("chosen".into(), "third".into()),
        )
        .await
        .expect("pending selection waited for recovery")
        .unwrap();
        assert!(
            session
                .select("chosen".into(), "second".into())
                .await
                .is_err()
        );
        assert_eq!(session.network_state(), NetworkState::WaitingForNetwork);
        assert!(
            std::sync::Arc::ptr_eq(&old, &runtime.generation().unwrap()),
            "an offline candidate was published before recovery"
        );
        // Keep mutations arriving while connectivity returns. These selections
        // remain valid before and after recovery, but must not postpone it.
        let mut selections = futures::stream::FuturesUnordered::new();
        for _ in 0..16 {
            selections.push(session.select("chosen".into(), "third".into()));
        }
        assert!(futures::poll!(selections.next()).is_pending());
        events.send(Some(true)).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                tokio::select! {
                    biased;
                    result = state.wait_for(|state| *state == NetworkState::Running) => {
                        result.unwrap();
                        break;
                    }
                    result = selections.next() => {
                        result.unwrap().unwrap();
                        selections.push(session.select("chosen".into(), "third".into()));
                    }
                }
            }
        })
        .await
        .expect("queued selections starved physical network recovery");
        drop(selections);
        let active = runtime.generation().unwrap();
        assert_ne!(old.id, active.id);
        assert_eq!(active.catalog.selection.snapshot()["chosen"], "third");
        let _live = socks(address).await;
        session.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn session_entry_futures_keep_protocol_construction_off_the_callers_stack() {
    let cancelled = crate::net::session::CancellationToken::new();
    let (state, _) = tokio::sync::watch::channel(NetworkState::Reconnecting);
    let entry = Session::start(Vec::new());
    let cancellable = Session::start_cancellable(Vec::new(), cancelled.clone());
    let source = Session::start_with_source(Vec::new(), cancelled.clone(), ConfigSource::default());
    let process = NetworkProcess::start(Vec::new(), &cancelled, state, ConfigSource::default());
    for (name, size) in [
        ("Session::start", std::mem::size_of_val(&entry)),
        (
            "Session::start_cancellable",
            std::mem::size_of_val(&cancellable),
        ),
        ("Session::start_with_source", std::mem::size_of_val(&source)),
        ("NetworkProcess::start", std::mem::size_of_val(&process)),
    ] {
        eprintln!("{name} inline future bytes={size}");
        assert!(
            size <= 32 * 1024,
            "{name} embeds {size} bytes in its caller's stack"
        );
    }
}

#[tokio::test]
async fn accepted_offline_reload_stays_pending_until_its_listeners_can_activate() {
    const NAME: &str = "net::process::session_tests::accepted_offline_reload_stays_pending_until_its_listeners_can_activate";
    const CHILD: &str = "AEROBOX_OFFLINE_ACTIVATION_RETRY_TEST";
    if std::env::var_os(CHILD).is_none() {
        aerobox_test_support::isolated::run_isolated(NAME, CHILD, "1");
        return;
    }
    tokio::time::timeout(Duration::from_secs(15), async {
        let reserved = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = reserved.local_addr().unwrap();
        drop(reserved);
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let candidate_address = occupied.local_addr().unwrap();
        let (events, receiver) = mpsc::channel(8);
        let (ack, _reconciled) = mpsc::channel(8);
        let network = crate::net::desktop::NetworkSession::with_test_events(receiver, ack);
        let control =
            crate::net::control::runtime::ControlService::new(Default::default()).unwrap();
        let runtime = control.runtime.clone();
        let session = TEST_CONTROL
            .scope(
                RefCell::new(Some(control)),
                crate::net::desktop::TEST_NETWORK.scope(
                    RefCell::new(Some(network)),
                    Session::start(configs(address, &["first", "second"])),
                ),
            )
            .await
            .unwrap();
        let old = runtime.generation().unwrap();
        let mut state = session.subscribe_network_state();
        events.send(Some(false)).await.unwrap();
        state
            .wait_for(|state| *state == NetworkState::WaitingForNetwork)
            .await
            .unwrap();
        let mut candidate = configs(address, &["first", "third"]);
        candidate.push(
            serde_json::from_value(serde_json::json!({
                "address":candidate_address.to_string(), "protocol":{"type":"socks"}
            }))
            .unwrap(),
        );
        session.reload(candidate).await.unwrap();
        events.send(Some(true)).await.unwrap();
        state
            .wait_for(|state| *state == NetworkState::Reconnecting)
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(
                Duration::from_millis(2500),
                state.wait_for(|state| *state == NetworkState::Running)
            )
            .await
            .is_err(),
            "failed accepted candidate was replaced by the old config"
        );
        tokio::time::timeout(
            Duration::from_secs(1),
            session.select("chosen".into(), "third".into()),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(std::sync::Arc::ptr_eq(&old, &runtime.generation().unwrap()));
        drop(occupied);
        state
            .wait_for(|state| *state == NetworkState::Running)
            .await
            .unwrap();
        assert_eq!(
            runtime.generation().unwrap().catalog.selection.snapshot()["chosen"],
            "third"
        );
        let _first = socks(address).await;
        let _second = socks(candidate_address).await;
        session.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[cfg(unix)]
fn remote_configs(
    address: std::net::SocketAddr,
    members: &[&str],
    origin: std::net::SocketAddr,
    name: &str,
) -> Vec<Config> {
    serde_json::from_value(serde_json::json!([
        {"client_group":"chosen", "type":"selector", "client_chains": members.iter().map(|member| {
            serde_json::json!({"chain":[{"name":member,"protocol":{"type":"direct"}}]})
        }).collect::<Vec<_>>()},
        {"address":address.to_string(), "protocol":{"type":"socks"}, "rules":[
            {"url":format!("http://{origin}/{name}"), "update_interval":"7d",
                "download":{"client_chain":"direct", "bootstrap_url":"system"}, "action":"block"},
            {"masks":{"any_destination":true}, "action":"allow"}
        ]}
    ]))
    .unwrap()
}

#[cfg(unix)]
async fn pending_rules(listener: &tokio::net::TcpListener) -> tokio::net::TcpStream {
    let (mut stream, _) = listener.accept().await.unwrap();
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        request.push(stream.read_u8().await.unwrap());
        assert!(request.len() <= 16 * 1024);
    }
    stream
}

#[cfg(unix)]
async fn release_rules(mut stream: tokio::net::TcpStream) {
    let body = br#"{"version":1,"rules":[{"domain":["blocked.invalid"]}]}"#;
    stream
        .write_all(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    stream.write_all(body).await.unwrap();
}

#[cfg(unix)]
async fn responsive_queries(session: &Session) {
    tokio::time::timeout(Duration::from_secs(1), async {
        session.stats().await.unwrap();
        session.connections().await.unwrap();
    })
    .await
    .expect("a slow network transaction blocked session queries");
}

#[cfg(unix)]
#[tokio::test]
async fn slow_reload_keeps_queries_responsive_and_orders_mutations_after_rollback() {
    const NAME: &str = "net::process::session_tests::slow_reload_keeps_queries_responsive_and_orders_mutations_after_rollback";
    const CHILD: &str = "AEROBOX_RELOAD_QUERY_ORDER_TEST";
    if std::env::var_os(CHILD).is_none() {
        aerobox_test_support::isolated::run_isolated(NAME, CHILD, "1");
        return;
    }
    tokio::time::timeout(Duration::from_secs(15), async {
        let reserved = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = reserved.local_addr().unwrap();
        drop(reserved);
        let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let api: crate::net::config::ClashApiConfig = serde_json::from_value(serde_json::json!({
            "clash_api_address":"127.0.0.1:0", "secret":"test"
        })).unwrap();
        let configured = |mut configs: Vec<Config>| {
            configs.push(Config::ClashApi(api.clone()));
            configs
        };
        let control = crate::net::control::runtime::ControlService::new(
            crate::net::config::ControlConfig { listeners: vec![api.clone()], ..Default::default() }
        ).unwrap();
        let runtime = control.runtime.clone();
        let session = TEST_CONTROL
            .scope(RefCell::new(Some(control)), Session::start(configured(configs(address, &["first", "second"]))))
            .await.unwrap();
        let old = runtime.generation().unwrap();
        let echo = aerobox_test_support::test_servers::start_tcp_stream_echo_server("127.0.0.1", 0)
            .await.unwrap();
        let mut live = socks(address).await;
        let mut connect = vec![5, 1, 0, 1, 127, 0, 0, 1];
        connect.extend_from_slice(&echo.local_addr().port().to_be_bytes());
        live.write_all(&connect).await.unwrap();
        let mut connected = [0; 10];
        live.read_exact(&mut connected).await.unwrap();
        assert_eq!(&connected[..4], &[5, 0, 0, 1]);
        live.write_all(b"live").await.unwrap();
        let mut echoed = [0; 4];
        live.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"live");
        let mut rejected = configured(remote_configs(address, &["first", "candidate"], origin.local_addr().unwrap(), "rejected"));
        rejected.push(serde_json::from_value(serde_json::json!({
            "address":occupied.local_addr().unwrap(), "protocol":{"type":"socks"}
        })).unwrap());
        let mut reload = Box::pin(session.reload(rejected));
        let response = tokio::select! {
            result = &mut reload => panic!("reload completed before remote rules arrived: {result:?}"),
            response = pending_rules(&origin) => response,
        };
        responsive_queries(&session).await;
        assert!(std::sync::Arc::ptr_eq(&old, &runtime.generation().unwrap()));
        assert_eq!(session.stats().await.unwrap().active_connections, 1);
        assert_eq!(session.connections().await.unwrap().connections.len(), 1);

        let mut select_old = Box::pin(session.select("chosen".into(), "second".into()));
        assert!(futures::poll!(&mut select_old).is_pending());
        responsive_queries(&session).await;
        let mut accepted = Box::pin(session.reload(configured(configs(address, &["first", "third"]))));
        assert!(futures::poll!(&mut accepted).is_pending());
        responsive_queries(&session).await;
        let mut select_new = Box::pin(session.select("chosen".into(), "third".into()));
        assert!(futures::poll!(&mut select_new).is_pending());
        responsive_queries(&session).await;

        session.close_all().await.unwrap();
        assert_eq!(live.read(&mut [0]).await.unwrap(), 0);
        release_rules(response).await;
        assert!(reload.await.is_err(), "occupied listener was accepted");
        select_old.await.expect("queued selection ran against the replacement generation");
        accepted.await.unwrap();
        select_new.await.expect("queued selection ran before its configuration");
        assert_eq!(runtime.generation().unwrap().catalog.selection.snapshot()["chosen"], "third");
        let _live = socks(address).await;
        session.shutdown().await.unwrap();
    }).await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn slow_reload_discards_cancelled_queue_entries_and_shutdown_cancels_preparation() {
    const NAME: &str = "net::process::session_tests::slow_reload_discards_cancelled_queue_entries_and_shutdown_cancels_preparation";
    const CHILD: &str = "AEROBOX_RELOAD_QUEUE_CANCEL_TEST";
    if std::env::var_os(CHILD).is_none() {
        aerobox_test_support::isolated::run_isolated(NAME, CHILD, "1");
        return;
    }
    tokio::time::timeout(Duration::from_secs(15), async {
        let reserved = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = reserved.local_addr().unwrap();
        drop(reserved);
        let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let session = Session::start(configs(address, &["first", "second"])).await.unwrap();
        let mut reload = Box::pin(session.reload(remote_configs(address, &["first", "second"], origin.local_addr().unwrap(), "blocked")));
        let mut response = tokio::select! {
            result = &mut reload => panic!("reload completed before remote rules arrived: {result:?}"),
            response = pending_rules(&origin) => response,
        };
        let mut queued = Vec::new();
        loop {
            let mut request = Box::pin(session.select("chosen".into(), "second".into()));
            assert!(futures::poll!(&mut request).is_pending());
            responsive_queries(&session).await;
            if let std::task::Poll::Ready(result) = futures::poll!(&mut request) {
                let error = result.expect_err("queued mutation completed during blocked preparation");
                assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
                assert!(error.to_string().contains("operation queue is full"));
                break;
            }
            queued.push(request);
            assert!(queued.len() <= 128, "operation queue was not bounded");
        }
        assert!(!queued.is_empty());
        drop(queued.remove(0));
        let mut replacement = Box::pin(session.select("chosen".into(), "first".into()));
        assert!(futures::poll!(&mut replacement).is_pending());
        responsive_queries(&session).await;
        assert!(futures::poll!(&mut replacement).is_pending(), "cancelled queue slot was not reclaimed");
        tokio::time::timeout(Duration::from_secs(1), session.shutdown()).await
            .expect("shutdown waited for remote rules").unwrap();
        assert!(reload.await.is_err());
        assert!(replacement.await.is_err());
        for pending in queued { assert!(pending.await.is_err()); }
        tokio::time::timeout(Duration::from_secs(1), async {
            match response.read(&mut [0]).await {
                Ok(0) => {},
                Err(error) if matches!(error.kind(), io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted) => {},
                other => panic!("cancelled preparation kept its HTTP connection: {other:?}"),
            }
        }).await.unwrap();
        assert!(std::net::TcpListener::bind(address).is_ok());
    }).await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn slow_recovery_answers_queries_and_shutdown_cancels_activation() {
    const NAME: &str = "net::process::session_tests::slow_recovery_answers_queries_and_shutdown_cancels_activation";
    const CHILD: &str = "AEROBOX_RECOVERY_QUERY_CANCEL_TEST";
    if std::env::var_os(CHILD).is_none() {
        aerobox_test_support::isolated::run_isolated(NAME, CHILD, "1");
        return;
    }
    tokio::time::timeout(Duration::from_secs(10), async {
        let reserved = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = reserved.local_addr().unwrap();
        drop(reserved);
        let ntp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (events, receiver) = mpsc::channel(8);
        let (ack, _reconciled) = mpsc::channel(8);
        let network = crate::net::desktop::NetworkSession::with_test_events(receiver, ack);
        let session = crate::net::desktop::TEST_NETWORK.scope(
            RefCell::new(Some(network)), Session::start(configs(address, &["first", "second"]))
        ).await.unwrap();
        let mut state = session.subscribe_network_state();
        events.send(Some(false)).await.unwrap();
        state.wait_for(|state| *state == NetworkState::WaitingForNetwork).await.unwrap();
        let mut candidate = configs(address, &["first", "third"]);
        candidate.push(serde_json::from_value(serde_json::json!({
            "global_settings":{"ntp":{"server":ntp.local_addr().unwrap().to_string(), "timeout_secs":20}}
        })).unwrap());
        session.reload(candidate).await.unwrap();
        events.send(Some(true)).await.unwrap();
        ntp.recv_from(&mut [0; 48]).await.unwrap();
        assert_eq!(session.network_state(), NetworkState::Reconnecting);
        responsive_queries(&session).await;
        let mut selected = Box::pin(session.select("chosen".into(), "third".into()));
        assert!(futures::poll!(&mut selected).is_pending());
        responsive_queries(&session).await;
        assert!(futures::poll!(&mut selected).is_pending());
        tokio::time::timeout(Duration::from_secs(1), session.shutdown()).await
            .expect("shutdown waited for recovery NTP").unwrap();
        assert!(selected.await.is_err());
        assert!(std::net::TcpListener::bind(address).is_ok());
    }).await.unwrap();
}

#[tokio::test]
async fn dropped_urltest_cancels_the_inflight_request() {
    const NAME: &str = "net::process::session_tests::dropped_urltest_cancels_the_inflight_request";
    const CHILD: &str = "AEROBOX_SESSION_PROBE_CANCEL_TEST";
    if std::env::var_os(CHILD).is_none() {
        aerobox_test_support::isolated::run_isolated(NAME, CHILD, "1");
        return;
    }
    tokio::time::timeout(Duration::from_secs(10), async {
        let reserved = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = reserved.local_addr().unwrap();
        drop(reserved);
        let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let session = Session::start(serde_json::from_value(serde_json::json!([
            {"client_group":"chosen", "type":"selector", "client_chains":[
                {"chain":[{"name":"first", "address":origin.local_addr().unwrap(), "protocol":{"type":"socks"}}]}
            ]},
            {"address":address, "protocol":{"type":"socks"}}
        ])).unwrap())
            .await
            .unwrap();
        let mut probe = Box::pin(session.urltest(
            "first".into(),
            "http://1.1.1.1/probe".into(),
            20_000,
        ));
        let mut response = tokio::select! {
            result = &mut probe => panic!("probe completed without an HTTP response: {result:?}"),
            response = origin.accept() => response.unwrap().0,
        };
        let mut greeting = [0; 3];
        response.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 1, 0]);
        response.write_all(&[5, 0]).await.unwrap();
        let mut connect = [0; 10];
        response.read_exact(&mut connect).await.unwrap();
        assert_eq!(connect, [5, 1, 0, 1, 1, 1, 1, 1, 0, 80]);
        response.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(response.read_u8().await.unwrap());
            assert!(request.len() <= 16 * 1024);
        }
        drop(probe);
        tokio::time::timeout(Duration::from_secs(1), async {
            match response.read(&mut [0]).await {
                Ok(0) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
                    ) => {}
                other => panic!("dropped URL test kept its HTTP connection: {other:?}"),
            }
        })
        .await
        .unwrap();
        session.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}
