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
        events.send(Some(true)).await.unwrap();
        state
            .wait_for(|state| *state == NetworkState::Running)
            .await
            .unwrap();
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
