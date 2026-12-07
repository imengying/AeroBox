mod support;

use aerobox_for_linux::{
    engine::Service,
    model::{self, RuleSet, Settings, Store, Subscription},
};
use serde_json::json;
use std::{
    fs,
    io::{Read, Write},
    net::TcpListener,
    process::Command,
    sync::{Arc, atomic::Ordering, mpsc},
    thread,
    time::Duration,
};
use support::{App, BlockStateWrite, Server, request, runtime_lock, socks_node};

fn service() -> (tempfile::TempDir, Arc<Service>) {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::open(Some(dir.path().into())).unwrap();
    store
        .update(|state| {
            state.settings.system_proxy = false;
            state.settings.bypass_lan = false;
            state.settings.sniff = false;
            state.rulesets.clear();
            Ok(())
        })
        .unwrap();
    (dir, support::service(store))
}

#[test]
fn service_notifications_survive_rapid_restart_and_do_not_keep_the_app_alive() {
    let _guard = runtime_lock();
    let app = App::new();
    let proxy = support::socks_forward();
    let mut changes = app.service.subscribe_changes();
    app.import("events", vec![socks_node("node", proxy.address)]);
    assert!(changes.has_changed().unwrap());
    changes.borrow_and_update();
    for _ in 0..3 {
        app.service.start().unwrap();
        assert!(changes.has_changed().unwrap());
        changes.borrow_and_update();
        app.service.stop().unwrap();
        assert!(changes.has_changed().unwrap());
        changes.borrow_and_update();
    }
    app.service.start().unwrap();
    let generation = app.service.status().generation;
    thread::sleep(Duration::from_millis(100));
    assert!(app.service.status().running);
    assert_eq!(app.service.status().generation, generation);
    let weak = Arc::downgrade(&app.service);
    drop(app);
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while weak.upgrade().is_some() && std::time::Instant::now() < deadline {
        thread::yield_now();
    }
    assert!(
        weak.upgrade().is_none(),
        "lifecycle observer retained the service"
    );
}

#[test]
fn failed_subscription_downloads_do_not_expose_url_credentials_in_errors_or_logs() {
    let (_dir, service) = service();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let sub = Subscription {
        source: format!("http://user:private-password@{address}/subscription?token=private-token"),
        ..Subscription::default()
    };
    let id = sub.id.clone();
    service
        .update(|state| {
            state.subscriptions.push(sub);
            Ok(())
        })
        .unwrap();
    let error = format!("{:#}", service.update_subscription(&id).unwrap_err());
    for output in [error, service.logs()] {
        assert!(!output.contains("private-token"));
        assert!(!output.contains("private-password"));
    }
}

#[test]
fn subscription_updates_preserve_all_original_node_names() {
    let (_d, s) = service();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let worker = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0; 4096];
        let _ = stream.read(&mut buf);
        let body = r#"{"outbounds":[{"type":"socks","tag":"keep","server":"localhost","server_port":1080},{"type":"socks","tag":"drop","server":"localhost","server_port":1080}]}"#;
        write!(stream,"HTTP/1.1 200 OK\r\nContent-Length: {}\r\nSubscription-Userinfo: upload=10;download=20;total=100\r\nConnection: close\r\n\r\n{}",body.len(),body).unwrap()
    });
    let sub = Subscription {
        source: format!("http://{address}"),
        expires: 123,
        ..Subscription::default()
    };
    let id = sub.id.clone();
    s.update(|state| {
        state.subscriptions.push(sub);
        Ok(())
    })
    .unwrap();
    s.update_subscription(&id).unwrap();
    worker.join().unwrap();
    let sub = s.snapshot().subscriptions[0].clone();
    assert_eq!(sub.nodes.len(), 2);
    assert_eq!(sub.nodes[0]["tag"], "keep");
    assert_eq!(sub.nodes[1]["tag"], "drop");
    assert_eq!(sub.total, 100);
    assert_eq!(sub.expires, 0, "missing expiration must clear the old date");
}

#[test]
fn update_all_subscriptions_skips_local_content_and_updates_remote_sources() {
    let (_dir, service) = service();
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let remote = Subscription {
        source: format!("http://{}", server.local_addr().unwrap()),
        upload: 1,
        download: 2,
        total: 3,
        expires: 4,
        ..Subscription::default()
    };
    let local = Subscription {
        source: "  ".into(),
        nodes: vec![json!({"type":"socks","tag":"local","server":"127.0.0.1","server_port":1080})],
        ..Subscription::default()
    };
    let local_id = local.id.clone();
    let worker = thread::spawn(move || {
        let (mut stream, _) = server.accept().unwrap();
        let mut request = [0; 4096];
        assert!(stream.read(&mut request).unwrap() > 0);
        let body = r#"{"outbounds":[{"type":"socks","tag":"downloaded","server":"127.0.0.1","server_port":1080}]}"#;
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
    });
    service
        .update(|state| {
            state.subscriptions = vec![local, remote];
            Ok(())
        })
        .unwrap();
    assert_eq!(service.update_all_subscriptions().unwrap(), 1);
    worker.join().unwrap();
    let state = service.snapshot();
    assert_eq!(state.subscriptions[0].nodes[0]["tag"], "local");
    assert_eq!(state.subscriptions[0].updated, 0);
    assert_eq!(state.subscriptions[1].nodes[0]["tag"], "downloaded");
    let remote = &state.subscriptions[1];
    assert_eq!(
        (remote.upload, remote.download, remote.total, remote.expires),
        (0, 0, 0, 0),
        "missing metadata must not retain the previous response"
    );
    assert!(service.update_subscription(&local_id).is_err());
}

#[test]
fn subscription_import_commits_only_valid_nodes_and_uses_optional_server_defaults() {
    let (_dir, service) = service();
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let source = format!("http://{}", server.local_addr().unwrap());
    let worker = thread::spawn(move || {
        let (mut stream, _) = server.accept().unwrap();
        let mut request = [0; 4096];
        assert!(stream.read(&mut request).unwrap() > 0);
        let body = r#"{"outbounds":[{"type":"socks","tag":"one","server":"127.0.0.1","server_port":1080}]}"#;
        write!(stream,"HTTP/1.1 200 OK\r\nContent-Length: {}\r\nProfile-Title: base64:RXhhbXBsZQ==\r\nProfile-Update-Interval: 12\r\nConnection: close\r\n\r\n{body}",body.len()).unwrap();
    });
    service
        .import_subscription(Subscription {
            source: source.clone(),
            ..Subscription::default()
        })
        .unwrap();
    worker.join().unwrap();
    let state = service.snapshot();
    assert_eq!(state.subscriptions.len(), 1);
    assert_eq!(state.subscriptions[0].name, "Example");
    assert_eq!(state.subscriptions[0].update_interval_minutes, 720);
    assert!(
        state.settings.active_subscription.is_empty(),
        "首次导入不应自动选用订阅"
    );
    assert_eq!(state.subscriptions[0].selected_node.as_deref(), Some("one"));
    assert!(
        service
            .import_subscription(Subscription {
                source,
                ..Subscription::default()
            })
            .unwrap_err()
            .to_string()
            .contains("已导入")
    );
    assert!(
        service
            .import_subscription(Subscription {
                source: "/not/a/subscription".into(),
                ..Subscription::default()
            })
            .is_err()
    );
    assert!(
        service
            .import_subscription(Subscription::default())
            .is_err()
    );
    assert_eq!(service.snapshot().subscriptions.len(), 1);
}

#[test]
fn importing_a_subscription_preserves_the_current_subscription_and_node() {
    let (_dir, service) = service();
    let current = Subscription {
        name: "当前订阅".into(),
        nodes: vec![
            json!({"type":"socks","tag":"节点 A","server":"127.0.0.1","server_port":1080}),
            json!({"type":"socks","tag":"节点 B","server":"127.0.0.1","server_port":1081}),
        ],
        selected_node: Some("节点 B".into()),
        ..Subscription::default()
    };
    let current_id = current.id.clone();
    service.import_subscription(current).unwrap();
    service.select_subscription(&current_id).unwrap();
    let before = service.snapshot();
    service
        .import_subscription(Subscription {
            name: "仅导入".into(),
            nodes: vec![
                json!({"type":"socks","tag":"新节点","server":"127.0.0.1","server_port":1082}),
            ],
            ..Subscription::default()
        })
        .unwrap();
    let after = service.snapshot();
    assert_eq!(after.settings.active_subscription, current_id);
    assert_eq!(
        after
            .subscriptions
            .iter()
            .find(|sub| sub.id == current_id)
            .unwrap()
            .selected_node,
        before.subscriptions[0].selected_node
    );
    assert_eq!(
        after.subscriptions[1].selected_node.as_deref(),
        Some("新节点"),
        "新订阅仍应初始化自己的可用默认节点"
    );
    assert_eq!(service.snapshot().subscriptions.len(), 2);
}

#[test]
fn offline_settings_are_saved_without_starting_networking() {
    let (_dir, s) = service();
    let settings = Settings {
        theme: "dark".into(),
        tun_enabled: true,
        ..s.snapshot().settings
    };
    s.apply_settings(settings).unwrap();
    assert_eq!(s.snapshot().settings.theme, "dark");
    assert!(s.snapshot().settings.tun_enabled);
    assert!(!s.status().running);
    let mut invalid = s.snapshot().settings;
    for url in [
        "file:///tmp/not-a-network-test",
        "http://user@:80",
        "not a URL",
    ] {
        invalid.test_url = url.into();
        assert!(s.apply_settings(invalid.clone()).is_err(), "accepted {url}");
    }
    invalid.test_url = "https://www.gstatic.com/generate_204".into();
    for timeout in [0, 499, 60_001] {
        invalid.test_timeout = timeout;
        assert!(
            s.apply_settings(invalid.clone()).is_err(),
            "accepted {timeout}"
        );
    }
    invalid.test_timeout = 60_000;
    s.apply_settings(invalid).unwrap();
    assert_eq!(s.snapshot().settings.test_timeout, 60_000);
}

#[test]
fn subscription_form_preserves_live_download_data_and_rejects_stale_edits() {
    let (_dir, service) = service();
    let sub = Subscription {
        name: "原始名称".into(),
        source: "original.json".into(),
        nodes: vec![json!({"type":"socks","tag":"old","server":"127.0.0.1","server_port":1080})],
        selected_node: Some("old".into()),
        updated: 10,
        ..Subscription::default()
    };
    let id = sub.id.clone();
    service
        .update(|state| {
            state.subscriptions.push(sub);
            Ok(())
        })
        .unwrap();
    let original = service.snapshot().subscriptions[0].clone();
    service
        .update(|state| {
            let current = &mut state.subscriptions[0];
            current.nodes =
                vec![json!({"type":"socks","tag":"fresh","server":"127.0.0.1","server_port":1081})];
            current.selected_node = Some("fresh".into());
            current.updated = 20;
            current.upload = 1;
            current.download = 2;
            current.total = 3;
            current.expires = 4;
            current.import_issues = vec!["fresh import issue".into()];
            Ok(())
        })
        .unwrap();
    let mut form = original.clone();
    form.name = "新名称".into();
    form.source = "new.json".into();
    form.auto_update = false;
    form.update_interval_minutes = 720;
    form.nodes.clear();
    form.selected_node = None;
    form.updated = 0;
    form.upload = 0;
    form.download = 0;
    form.total = 0;
    form.expires = 0;
    service.save_subscription(&original, form).unwrap();
    let saved = &service.snapshot().subscriptions[0];
    assert_eq!(saved.name, "新名称");
    assert_eq!(saved.source, "new.json");
    assert!(!saved.auto_update);
    assert_eq!(saved.update_interval_minutes, 720);
    assert_eq!(saved.nodes[0]["tag"], "fresh");
    assert_eq!(saved.import_issues, ["fresh import issue"]);
    assert_eq!(saved.selected_node.as_deref(), Some("fresh"));
    assert_eq!(saved.updated, 0, "a changed source must be refreshed");
    assert_eq!(
        (saved.upload, saved.download, saved.total, saved.expires),
        (1, 2, 3, 4)
    );
    let mut stale = original.clone();
    stale.name = "过期表单".into();
    assert!(
        service
            .save_subscription(&original, stale)
            .unwrap_err()
            .to_string()
            .contains("重新打开编辑器")
    );
    service.delete_resource("subscriptions", &id).unwrap();
    assert!(
        service
            .save_subscription(&original, original.clone())
            .unwrap_err()
            .to_string()
            .contains("已被删除")
    );
}

#[test]
fn stale_subscription_source_edits_cannot_replace_a_newer_download() {
    let (_dir, service) = service();
    let sub = Subscription {
        nodes: vec![json!({"type":"socks","tag":"one","server":"127.0.0.1","server_port":1080})],
        selected_node: Some("one".into()),
        updated: 10,
        ..Subscription::default()
    };
    service
        .update(|state| {
            state.subscriptions.push(sub);
            Ok(())
        })
        .unwrap();
    let original = service.snapshot().subscriptions[0].clone();
    service
        .update(|state| {
            let sub = &mut state.subscriptions[0];
            sub.nodes =
                vec![json!({"type":"socks","tag":"two","server":"127.0.0.1","server_port":1081})];
            sub.selected_node = Some("two".into());
            sub.updated = 20;
            Ok(())
        })
        .unwrap();
    let before = service.snapshot();
    assert!(
        service
            .save_subscription_nodes(
                &original,
                vec![json!({"type":"socks","tag":"stale","server":"127.0.0.1","server_port":1082})]
            )
            .is_err()
    );
    assert_eq!(
        serde_json::to_value(service.snapshot()).unwrap(),
        serde_json::to_value(before).unwrap()
    );
}

#[test]
fn failed_rule_commit_restores_the_previous_cached_file() {
    let (_dir, service) = service();
    let source = service.dir().join("source.json");
    fs::write(
        &source,
        r#"{"version":3,"rules":[{"domain":"new.example"}]}"#,
    )
    .unwrap();
    let rule = RuleSet {
        name: "回滚规则".into(),
        source: source.to_string_lossy().into_owned(),
        content: json!({"version":3,"rules":[{"domain":"old.example"}]}),
        enabled: false,
        ..RuleSet::default()
    };
    let id = rule.id.clone();
    service
        .update(|state| {
            state.rulesets.push(rule);
            Ok(())
        })
        .unwrap();
    let cache = service.dir().join("rules").join(format!("{id}.json"));
    fs::create_dir_all(cache.parent().unwrap()).unwrap();
    fs::write(&cache, b"original cache").unwrap();
    let before = service.snapshot();
    let blocked = BlockStateWrite::new(&service.dir());
    let result = service.update_ruleset(&id);
    drop(blocked);
    assert!(result.is_err());
    assert_eq!(fs::read(&cache).unwrap(), b"original cache");
    assert_eq!(
        serde_json::to_value(service.snapshot()).unwrap(),
        serde_json::to_value(before).unwrap()
    );
}

#[test]
fn stopped_system_proxy_preference_is_saved_without_changing_the_desktop() {
    let (_dir, service) = service();
    service.set_system_proxy_enabled(true).unwrap();
    assert!(service.snapshot().settings.system_proxy);
    assert!(!service.status().proxy);
    service.set_system_proxy_enabled(false).unwrap();
    assert!(!service.snapshot().settings.system_proxy);
    assert!(!service.status().proxy);
}

#[test]
fn automatic_updates_obey_intervals_preserve_failed_nodes_and_back_off() {
    let (dir, service) = service();
    let source = dir.path().join("subscription.json");
    fs::write(
        &source,
        r#"{"outbounds":[{"type":"socks","tag":"new","server":"127.0.0.1","server_port":1080}]}"#,
    )
    .unwrap();
    let old_nodes =
        vec![json!({"type":"socks","tag":"old","server":"127.0.0.1","server_port":1080})];
    let due = Subscription {
        source: source.to_string_lossy().into_owned(),
        nodes: old_nodes.clone(),
        updated: model::now() - 3601,
        update_interval_minutes: 60,
        ..Subscription::default()
    };
    let id = due.id.clone();
    let disabled = Subscription {
        auto_update: false,
        ..due.clone()
    };
    let fresh = Subscription {
        updated: model::now(),
        ..due.clone()
    };
    service
        .update(|state| {
            state.subscriptions = vec![
                due,
                Subscription {
                    id: model::id(),
                    ..disabled
                },
                Subscription {
                    id: model::id(),
                    ..fresh
                },
            ];
            Ok(())
        })
        .unwrap();
    assert_eq!(service.update_due_subscriptions().unwrap(), 1);
    assert_eq!(service.subscription_revision(), 1);
    assert_eq!(service.snapshot().subscriptions[0].nodes[0]["tag"], "new");
    assert_eq!(service.snapshot().subscriptions[1].nodes, old_nodes);
    assert_eq!(service.snapshot().subscriptions[2].nodes, old_nodes);
    service
        .update(|state| {
            state.subscriptions[0].updated = 0;
            Ok(())
        })
        .unwrap();
    fs::write(&source, "invalid content").unwrap();
    assert_eq!(service.update_due_subscriptions().unwrap(), 0);
    assert_eq!(service.subscription_revision(), 1);
    assert_eq!(service.snapshot().subscriptions[0].nodes[0]["tag"], "new");
    let failed_logs = service.logs();
    assert!(failed_logs.contains("更新失败"));
    fs::write(
        &source,
        r#"{"outbounds":[{"type":"socks","tag":"retry","server":"127.0.0.1","server_port":1080}]}"#,
    )
    .unwrap();
    assert_eq!(service.update_due_subscriptions().unwrap(), 0);
    assert_eq!(
        service.logs(),
        failed_logs,
        "backoff should not produce another request or log"
    );
    service.update_subscription(&id).unwrap();
    assert_eq!(service.snapshot().subscriptions[0].nodes[0]["tag"], "retry");
    assert_eq!(service.subscription_revision(), 2);
}

#[test]
fn concurrent_manual_and_automatic_updates_do_not_override_an_edit() {
    let (_dir, service) = service();
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = server.local_addr().unwrap();
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let server_worker = thread::spawn(move || {
        let (mut stream, _) = server.accept().unwrap();
        let mut request = [0; 4096];
        assert!(stream.read(&mut request).unwrap() > 0);
        entered_tx.send(()).unwrap();
        release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let body = r#"{"outbounds":[{"type":"socks","tag":"stale","server":"127.0.0.1","server_port":1080}]}"#;
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
    });
    let sub = Subscription {
        source: format!("http://{address}"),
        ..Subscription::default()
    };
    let id = sub.id.clone();
    service
        .update(|state| {
            state.subscriptions.push(sub);
            Ok(())
        })
        .unwrap();
    let worker_service = service.clone();
    let worker_id = id.clone();
    let update = thread::spawn(move || worker_service.update_subscription(&worker_id));
    entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(service.update_due_subscriptions().unwrap(), 0);
    assert!(
        service
            .update_subscription(&id)
            .unwrap_err()
            .to_string()
            .contains("正在更新")
    );
    service
        .update(|state| {
            state.subscriptions[0].source = "edited.json".into();
            Ok(())
        })
        .unwrap();
    release_tx.send(()).unwrap();
    assert!(update.join().unwrap().is_err());
    server_worker.join().unwrap();
    assert!(service.snapshot().subscriptions[0].nodes.is_empty());
    assert_eq!(service.snapshot().subscriptions[0].source, "edited.json");
}

#[test]
fn isolated_autostart_form_failure_helper() {
    use std::os::unix::fs::PermissionsExt;
    let Ok(directory) = std::env::var("AEROBOX_TEST_AUTOSTART_DIRECTORY") else {
        return;
    };
    let service = support::service(Store::open(Some(directory.clone().into())).unwrap());
    let previous = service.snapshot().settings;
    let mut next = previous.clone();
    next.font_size = 15;
    service.save_form(previous.clone(), next, true).unwrap_err();
    assert!(!aerobox_for_linux::platform::autostart_enabled());
    assert_eq!(service.snapshot().settings, previous);
    fs::remove_file(
        std::path::PathBuf::from(std::env::var_os("XDG_CONFIG_HOME").unwrap()).join("autostart"),
    )
    .unwrap();
    let startup = model::config_home()
        .unwrap()
        .join("autostart")
        .join(format!("{}.desktop", aerobox_for_linux::platform::APP_ID));
    let backup = service.dir().join("rollback-backup.json");
    service.export_backup(&backup).unwrap();
    let saved_state = fs::read(service.dir().join("state.json")).unwrap();
    for form in ["save", "reset", "restore"] {
        for login in [false, true] {
            // Enabling starts with no entry. Disabling must restore the exact
            // existing launcher, rather than generating a replacement.
            if login {
                let _ = fs::remove_file(&startup);
            } else {
                fs::create_dir_all(startup.parent().unwrap()).unwrap();
                fs::write(&startup, b"[Desktop Entry]\nName=custom launcher\n").unwrap();
                fs::set_permissions(&startup, fs::Permissions::from_mode(0o640)).unwrap();
            }
            let original = fs::read(&startup).ok();
            let blocked = BlockStateWrite::new(&service.dir());
            let result = match form {
                "save" => service.save_form(previous.clone(), previous.clone(), login),
                "reset" => service.reset_form(previous.clone(), login),
                "restore" => service.restore_backup_form(&backup, login).map(|_| ()),
                _ => unreachable!(),
            };
            drop(blocked);
            let message = format!("{:#}", result.unwrap_err());
            assert!(
                message.contains("登录启动项已恢复"),
                "{form}/{login}: {message}"
            );
            assert_eq!(service.snapshot().settings, previous, "{form}/{login}");
            assert_eq!(
                fs::read(service.dir().join("state.json")).unwrap(),
                saved_state
            );
            assert_eq!(fs::read(&startup).ok(), original, "{form}/{login}");
            if !login {
                assert_eq!(
                    fs::metadata(&startup).unwrap().permissions().mode() & 0o777,
                    0o640
                );
            }
        }
    }
    let mut next = previous.clone();
    next.font_size = 15;
    service.save_form(previous, next.clone(), true).unwrap();
    assert_eq!(service.snapshot().settings, next);
    assert!(aerobox_for_linux::platform::autostart_enabled());
    service.reset_form(next, false).unwrap();
    assert!(!aerobox_for_linux::platform::autostart_enabled());
    service.restore_backup_form(&backup, true).unwrap();
    assert!(aerobox_for_linux::platform::autostart_enabled());
    println!("all form transactions restore startup files and application state on failure");
}

#[test]
fn autostart_form_failures_do_not_change_application_state() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let config = dir.path().join("config");
    fs::create_dir_all(&config).unwrap();
    fs::write(config.join("autostart"), b"not a directory").unwrap();
    let service = support::service(Store::open(Some(data.clone())).unwrap());
    service
        .update(|state| {
            state.settings.system_proxy = false;
            Ok(())
        })
        .unwrap();
    let status = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "isolated_autostart_form_failure_helper",
            "--nocapture",
        ])
        .env("AEROBOX_TEST_AUTOSTART_DIRECTORY", data)
        .env("XDG_CONFIG_HOME", config)
        .status()
        .unwrap();
    assert!(status.success());
}

#[test]
fn selected_nodes_subscriptions_and_modes_change_actual_traffic() {
    let _serial = runtime_lock();
    let app = App::new();
    let (node_a, hits_a) = support::socks_http(b"node A".to_vec());
    let (node_b, hits_b) = support::socks_http(b"node B".to_vec());
    let (node_c, _) = support::socks_http(b"node C".to_vec());
    let (origin, direct_hits) = support::http(b"direct".to_vec());
    let url = format!("http://{}/choice", origin.address);
    let first = app.import(
        "first",
        vec![
            socks_node("A", node_a.address),
            socks_node("B", node_b.address),
        ],
    );
    let second = app.import("second", vec![socks_node("C", node_c.address)]);
    app.service.select_subscription(&first).unwrap();
    app.service.start().unwrap();
    let generation = app.service.status().generation;
    assert!(generation.is_some());
    assert_eq!(request(&app.service, &url).unwrap(), "node A");
    assert_eq!(
        support::request_via(&app.service, &url, "socks5h").unwrap(),
        "node A"
    );
    app.service.select_subscription_node(&first, "B").unwrap();
    assert_eq!(request(&app.service, &url).unwrap(), "node B");
    assert_eq!(app.service.status().generation, generation);
    assert!(app.service.subscription_nodes(&first).unwrap()[1].selected);

    app.service.set_routing_mode("rule").unwrap();
    assert_eq!(request(&app.service, &url).unwrap(), "node B");
    let rule = RuleSet {
        name: "local destination".into(),
        action: "direct".into(),
        content: json!({"version":3,"rules":[{"ip_cidr":["127.0.0.1/32"]}]}),
        ..RuleSet::default()
    };
    let rule_id = rule.id.clone();
    app.service.save_ruleset(rule).unwrap();
    assert_eq!(request(&app.service, &url).unwrap(), "direct");
    app.service.apply_ruleset_enabled(&rule_id, false).unwrap();
    assert_eq!(request(&app.service, &url).unwrap(), "node B");
    app.service.apply_ruleset_enabled(&rule_id, true).unwrap();
    app.service.select_subscription_node(&first, "A").unwrap();
    assert_eq!(request(&app.service, &url).unwrap(), "direct");
    app.service.set_routing_mode("global").unwrap();
    assert_eq!(request(&app.service, &url).unwrap(), "node A");
    app.service.select_subscription(&second).unwrap();
    assert_eq!(request(&app.service, &url).unwrap(), "node C");
    assert!(
        app.service
            .subscription_nodes(&first)
            .unwrap()
            .iter()
            .all(|node| !node.selected)
    );
    assert!(app.service.subscription_nodes(&second).unwrap()[0].selected);
    assert!(hits_a.load(Ordering::Relaxed) >= 3);
    assert!(hits_b.load(Ordering::Relaxed) >= 3);
    assert_eq!(direct_hits.load(Ordering::Relaxed), 2);
    app.service.stop().unwrap();
    let reopened = support::service(Store::open(Some(app.dir.path().into())).unwrap());
    assert_eq!(reopened.snapshot().settings.active_subscription, second);
    assert_eq!(reopened.runtime_mode(), "global");
    reopened.start().unwrap();
    assert_eq!(request(&reopened, &url).unwrap(), "node C");
    reopened.shutdown().unwrap();
}

#[test]
fn desktop_preferences_reuse_live_rules_and_keep_node_switching_working() {
    let _serial = runtime_lock();
    let app = App::new();
    let (node_a, _) = support::socks_http(b"node A".to_vec());
    let (node_b, _) = support::socks_http(b"node B".to_vec());
    let (origin, _) = support::http(b"direct".to_vec());
    let url = format!("http://{}/preferences", origin.address);
    let subscription = app.import(
        "settings",
        vec![
            socks_node("A", node_a.address),
            socks_node("B", node_b.address),
        ],
    );
    app.service.set_routing_mode("rule").unwrap();
    let source = app.dir.path().join("imported.srs");
    fs::write(&source, include_bytes!("fixtures/dns-routing.srs")).unwrap();
    let rule = RuleSet {
        name: "local rules".into(),
        binary: true,
        source: source.to_str().unwrap().into(),
        ..RuleSet::default()
    };
    let cache = app
        .dir
        .path()
        .join("rules")
        .join(format!("{}.srs", rule.id));
    app.service.save_ruleset(rule).unwrap();
    app.service.start().unwrap();
    let generation = app.service.status().generation;
    assert_eq!(request(&app.service, &url).unwrap(), "node A");

    // The running session owns its immutable rule copy. Losing the import
    // source or download staging copy must not block unrelated desktop edits.
    fs::remove_file(&source).unwrap();
    fs::remove_file(cache).unwrap();
    let mut settings = app.service.settings();
    settings.theme = "dark".into();
    settings.font_size = 14;
    settings.log_level = "warn".into();
    settings.auto_detect_ip = false;
    settings.test_url = "https://example.test/probe".into();
    settings.test_timeout = 1234;
    app.service.apply_settings(settings.clone()).unwrap();
    assert_eq!(app.service.settings(), settings);
    assert_eq!(
        Store::open(Some(app.dir.path().into()))
            .unwrap()
            .state
            .settings,
        settings
    );
    assert_eq!(app.service.status().generation, generation);
    assert_eq!(request(&app.service, &url).unwrap(), "node A");

    // Reused configuration must carry the new preferences into the next
    // selection; otherwise it would spuriously rebuild and reopen the source.
    app.service
        .select_subscription_node(&subscription, "B")
        .unwrap();
    assert_eq!(request(&app.service, &url).unwrap(), "node B");
    assert_eq!(app.service.status().generation, generation);

    let mut network_edit = settings.clone();
    network_edit.sniff = !network_edit.sniff;
    assert!(app.service.apply_settings(network_edit).is_err());
    assert_eq!(app.service.settings(), settings);
    assert_eq!(request(&app.service, &url).unwrap(), "node B");
}

#[test]
fn failed_persistence_restores_runtime_selection_modes_and_settings() {
    let _serial = runtime_lock();
    let app = App::new();
    let (node_a, _) = support::socks_http(b"original".to_vec());
    let (node_b, _) = support::socks_http(b"changed".to_vec());
    let (origin, _) = support::http(b"direct".to_vec());
    let url = format!("http://{}/rollback", origin.address);
    let first = app.import(
        "first",
        vec![
            socks_node("A", node_a.address),
            socks_node("B", node_b.address),
        ],
    );
    let second = app.import("second", vec![socks_node("B", node_b.address)]);
    app.service.select_subscription(&first).unwrap();
    app.service.start().unwrap();
    let before = app.service.snapshot();
    let revision = app.service.subscription_revision();
    let saved = fs::read(app.dir.path().join("state.json")).unwrap();
    let blocked = BlockStateWrite::new(app.dir.path());
    let mut settings = before.settings.clone();
    settings.sniff = !before.settings.sniff;
    settings.routing_mode = "rule".into();
    for operation in 0..4 {
        let result = match operation {
            0 => app.service.select_subscription_node(&first, "B"),
            1 => app.service.set_routing_mode("rule"),
            2 => app.service.select_subscription(&second),
            _ => app.service.apply_settings(settings.clone()),
        };
        assert!(result.is_err());
        assert_eq!(
            serde_json::to_value(app.service.snapshot()).unwrap(),
            serde_json::to_value(&before).unwrap()
        );
        assert_eq!(app.service.runtime_mode(), "global");
        assert_eq!(app.service.subscription_revision(), revision);
        assert_eq!(request(&app.service, &url).unwrap(), "original");
    }
    drop(blocked);
    assert_eq!(fs::read(app.dir.path().join("state.json")).unwrap(), saved);
    app.service.select_subscription_node(&first, "B").unwrap();
    assert_eq!(request(&app.service, &url).unwrap(), "changed");
}

#[test]
fn rule_versions_are_reclaimed_only_after_a_successful_transaction() {
    let _serial = runtime_lock();
    let app = App::new();
    let (node, _) = support::socks_http(b"proxy".to_vec());
    let (origin, _) = support::http(b"direct".to_vec());
    let id = app.import(
        "rules",
        vec![socks_node("A", node.address), socks_node("B", node.address)],
    );
    app.service.set_routing_mode("rule").unwrap();
    let mut rule = RuleSet {
        name: "transactional rule".into(),
        content: json!({"version":3,"rules":[{"ip_cidr":["127.0.0.1/32"]}]}),
        ..Default::default()
    };
    app.service.save_ruleset(rule.clone()).unwrap();
    app.service.start().unwrap();
    let url = format!("http://{}/rules", origin.address);
    let runtime = app.dir.path().join("rules/runtime");
    let original = fs::read_dir(&runtime)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let blocked = BlockStateWrite::new(app.dir.path());
    rule.content = json!({"version":3,"rules":[{"ip_cidr":["192.0.2.0/24"]}]});
    assert!(app.service.save_ruleset(rule.clone()).is_err());
    assert!(original.exists());
    assert_eq!(request(&app.service, &url).unwrap(), "direct");
    drop(blocked);
    app.service.save_ruleset(rule).unwrap();
    assert!(!original.exists());
    assert_eq!(fs::read_dir(&runtime).unwrap().count(), 1);
    assert_eq!(request(&app.service, &url).unwrap(), "proxy");
    // Selection reuses the active rules. It does not reread or recompile an
    // unchanged rule file simply because the chosen proxy member changed.
    let current = fs::read_dir(&runtime)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    fs::remove_file(current).unwrap();
    app.service.select_subscription_node(&id, "B").unwrap();
    assert_eq!(request(&app.service, &url).unwrap(), "proxy");
}

#[test]
fn batch_measurements_report_fast_nodes_before_slow_nodes_and_reject_old_batches() {
    use aerobox_for_linux::model::NodeSelection;
    let _serial = runtime_lock();
    let app = App::new();
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let release = std::sync::Mutex::new(release_rx);
    let requests = std::sync::atomic::AtomicUsize::new(0);
    let slow = Server::spawn(move |mut stream| {
        if support::socks_handshake(&mut stream).is_err() || support::headers(&mut stream).is_err()
        {
            return;
        }
        if requests.fetch_add(1, Ordering::Relaxed) == 0 {
            let _ = entered_tx.send(());
            if release
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(10))
                .is_err()
            {
                return;
            }
        }
        let _ = support::respond(&mut stream, b"probe");
    });
    let (fast, _) = support::socks_http(b"probe".to_vec());
    let id = app.import(
        "batch",
        vec![
            socks_node("slow", slow.address),
            socks_node("fast", fast.address),
        ],
    );
    let mut settings = app.service.settings();
    settings.test_url = "http://1.1.1.1:12345/probe".into();
    settings.test_timeout = 8_000;
    app.service.apply_settings(settings).unwrap();
    let key = |tag: &str| NodeSelection {
        subscription_id: id.clone(),
        node_tag: tag.into(),
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut previous = app
        .service
        .test_subscription_nodes(vec![key("slow"), key("fast")]);
    entered_rx.recv_timeout(Duration::from_secs(4)).unwrap();
    let fast_result = runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(3), previous.next())
            .await
            .unwrap()
            .unwrap()
    });
    assert_eq!(fast_result.node.node_tag, "fast");
    fast_result.delay.unwrap();
    assert!(
        app.service
            .subscription_nodes(&id)
            .unwrap()
            .iter()
            .find(|node| node.node_tag == "slow")
            .unwrap()
            .delay_ms
            .is_none()
    );
    let mut replacement = app.service.test_subscription_nodes(vec![key("slow")]);
    let new_delay = runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(3), replacement.next())
            .await
            .unwrap()
            .unwrap()
            .delay
            .unwrap()
    });
    release_tx.send(()).unwrap();
    let stale = runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(3), previous.next())
            .await
            .unwrap()
            .unwrap()
    });
    assert_eq!(stale.node.node_tag, "slow");
    assert!(stale.delay.is_err());
    assert_eq!(
        app.service
            .subscription_nodes(&id)
            .unwrap()
            .iter()
            .find(|node| node.node_tag == "slow")
            .unwrap()
            .delay_ms,
        Some(new_delay)
    );
    assert!(
        !app.service.status().running,
        "a batch must not start the proxy listener"
    );
}

#[test]
fn cancelling_node_batches_closes_inflight_sockets_and_skips_queued_nodes() {
    use aerobox_for_linux::model::NodeSelection;
    let _serial = runtime_lock();
    let app = App::new();
    let (entered_tx, entered_rx) = mpsc::channel();
    let (closed_tx, closed_rx) = mpsc::channel();
    let requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let accepted = requests.clone();
    let node = Server::spawn(move |mut stream| {
        if support::socks_handshake(&mut stream).is_err() || support::headers(&mut stream).is_err()
        {
            return;
        }
        accepted.fetch_add(1, Ordering::Relaxed);
        let _ = entered_tx.send(());
        stream
            .set_read_timeout(Some(Duration::from_secs(8)))
            .unwrap();
        let mut byte = [0];
        let closed = match stream.read(&mut byte) {
            Ok(0) => true,
            Err(error) => error.kind() == std::io::ErrorKind::ConnectionReset,
            _ => false,
        };
        let _ = closed_tx.send(closed);
    });
    let id = app.import(
        "cancel",
        (0..7)
            .map(|index| socks_node(&format!("node-{index}"), node.address))
            .collect(),
    );
    let mut settings = app.service.settings();
    settings.test_url = "http://1.1.1.1:12345/probe".into();
    settings.test_timeout = 8_000;
    app.service.apply_settings(settings).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    for (cycle, action) in ["drop", "stop", "config", "active-drop"]
        .into_iter()
        .enumerate()
    {
        if action == "active-drop" {
            app.service.start().unwrap();
        }
        let mut batch = app.service.test_subscription_nodes(
            (0..7)
                .map(|index| NodeSelection {
                    subscription_id: id.clone(),
                    node_tag: format!("node-{index}"),
                })
                .collect(),
        );
        for _ in 0..4 {
            entered_rx.recv_timeout(Duration::from_secs(4)).unwrap();
        }
        let cancelled = batch.cancellation();
        match action {
            "drop" | "active-drop" => drop(batch),
            "stop" | "config" => {
                if action == "stop" {
                    app.service.stop().unwrap();
                } else {
                    let mut settings = app.service.settings();
                    settings.test_url.push_str("?updated");
                    app.service.apply_settings(settings).unwrap();
                }
                assert!(
                    runtime
                        .block_on(async {
                            tokio::time::timeout(Duration::from_secs(1), batch.next())
                                .await
                                .unwrap()
                        })
                        .is_none()
                );
            }
            _ => unreachable!(),
        }
        assert!(cancelled.is_cancelled(), "{action}");
        for _ in 0..4 {
            assert!(
                closed_rx.recv_timeout(Duration::from_secs(2)).unwrap(),
                "{action}: probe socket retained"
            );
        }
        assert_eq!(
            requests.load(Ordering::Relaxed),
            (cycle + 1) * 4,
            "{action}: queued nodes started after cancellation"
        );
        assert!(
            app.service
                .subscription_nodes(&id)
                .unwrap()
                .iter()
                .all(|node| node.delay_ms.is_none())
        );
    }
}

#[test]
fn stopping_a_speed_test_discards_its_result_and_restart_can_measure_again() {
    let _serial = runtime_lock();
    let app = App::new();
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let release = std::sync::Mutex::new(release_rx);
    let requests = std::sync::atomic::AtomicUsize::new(0);
    let node = Server::spawn(move |mut stream| {
        if support::socks_handshake(&mut stream).is_err() || support::headers(&mut stream).is_err()
        {
            return;
        }
        if requests.fetch_add(1, Ordering::Relaxed) == 0 {
            entered_tx.send(()).unwrap();
            release
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(5))
                .unwrap();
        }
        let _ = support::respond(&mut stream, b"probe");
    });
    let id = app.import("measured", vec![socks_node("slow", node.address)]);
    let mut settings = app.service.snapshot().settings;
    settings.test_url = "http://1.1.1.1:12345/probe".into();
    app.service.apply_settings(settings).unwrap();
    app.service.start().unwrap();
    let worker = app.service.clone();
    let measured_id = id.clone();
    let measurement = thread::spawn(move || worker.test_subscription_node(&measured_id, "slow"));
    if let Err(error) = entered_rx.recv_timeout(Duration::from_secs(4)) {
        let result = measurement.join().unwrap();
        panic!(
            "probe did not reach fixture: {error}; result: {result:?}\n{}",
            app.service.logs()
        );
    }
    app.service.stop().unwrap();
    release_tx.send(()).unwrap();
    assert!(measurement.join().unwrap().is_err());
    assert!(
        app.service.subscription_nodes(&id).unwrap()[0]
            .delay_ms
            .is_none()
    );
    app.service.start().unwrap();
    let delay = app.service.test_subscription_node(&id, "slow").unwrap();
    assert_eq!(
        app.service.subscription_nodes(&id).unwrap()[0].delay_ms,
        Some(delay)
    );
}

#[test]
fn closing_connections_and_stopping_releases_live_tunnels_and_the_proxy_port() {
    let _serial = runtime_lock();
    let app = App::new();
    app.import(
        "fixture",
        vec![socks_node("unused", "127.0.0.1:9".parse().unwrap())],
    );
    support::route_all_direct(&app);
    let origin = support::echo_server();
    let port = app.service.local_proxy_port();
    let mut previous_generation = None;
    for cycle in 0..3 {
        app.service.start().unwrap();
        assert_ne!(app.service.status().generation, previous_generation);
        previous_generation = app.service.status().generation;
        let mut stream = support::echo_tunnel(&app.service, origin.address);
        stream.write_all(b"hello").unwrap();
        let mut reply = [0; 5];
        stream.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"hello");
        support::wait_for(|| {
            let traffic = app.service.traffic().unwrap();
            traffic.upload >= 5 && traffic.download >= 5
        });
        support::wait_for(|| !app.service.connections().unwrap().is_empty());
        match cycle {
            0 => {
                let connections = app.service.connections().unwrap();
                let id = &connections[0].id;
                app.service.close_connection(id).unwrap();
            }
            1 => app.service.close_all_connections().unwrap(),
            _ => app.service.stop().unwrap(),
        }
        let closed = stream.read(&mut [0; 1]);
        assert!(
            matches!(closed, Ok(0))
                || closed.as_ref().is_err_and(|e| matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
                )),
            "connection survived close: {closed:?}"
        );
        app.service.stop().unwrap();
        app.service.stop().unwrap();
        assert!(!app.service.status().running);
        assert!(app.service.status().generation.is_none());
        let available = TcpListener::bind(("127.0.0.1", port)).unwrap();
        drop(available);
    }
}

#[test]
fn connection_rows_use_node_names_and_can_close_the_reported_connection_id() {
    let _serial = runtime_lock();
    let app = App::new();
    let node = support::socks_forward();
    app.import("shown", vec![socks_node("香港 · 日常", node.address)]);
    app.service.start().unwrap();
    let origin = support::echo_server();
    let mut tunnel = support::echo_tunnel(&app.service, origin.address);
    tunnel.write_all(b"x").unwrap();
    tunnel.read_exact(&mut [0; 1]).unwrap();
    support::wait_for(|| !app.service.connections().unwrap().is_empty());
    let connections = app.service.connections().unwrap();
    let row = &connections[0];
    let chains = &row.chains;
    assert!(
        chains.iter().any(|name| name == "香港 · 日常"),
        "connection did not show the selected node: {chains:?}"
    );
    assert!(chains.iter().all(|name| !name.starts_with("node-")));
    app.service.close_connection(&row.id).unwrap();
    let closed = tunnel.read(&mut [0; 1]);
    assert!(
        matches!(closed, Ok(0))
            || closed.as_ref().is_err_and(|error| matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
            )),
        "reported connection id did not close its stream: {closed:?}"
    );
}
