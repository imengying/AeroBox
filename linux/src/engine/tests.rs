mod state_tests {
    use super::super::*;

    #[test]
    fn concurrent_save_cannot_overwrite_a_newer_snapshot() {
        const CHILD: &str = "AEROBOX_SNAPSHOT_SAVE_TEST";
        if std::env::var_os(CHILD).is_none() {
            shoes_test_support::isolated::run_isolated(
                "engine::tests::state_tests::concurrent_save_cannot_overwrite_a_newer_snapshot",
                CHILD,
                "1",
            );
            return;
        }
        let directory = tempfile::tempdir().unwrap();
        let service = Service::new(Store::open(Some(directory.path().into())).unwrap());
        let original = service.snapshot();
        assert!(Arc::ptr_eq(&original, &service.snapshot()));
        service
            .update(|state| {
                state.settings.sniff = !state.settings.sniff;
                Ok(())
            })
            .unwrap();
        let saved = service.snapshot();
        assert_ne!(original.settings.sniff, saved.settings.sniff);
        assert!(
            service
                .commit_state(&original, (*original).clone())
                .is_err()
        );
        assert!(Arc::ptr_eq(&saved, &service.snapshot()));
        let reopened = Store::open(Some(directory.path().into())).unwrap();
        assert_eq!(saved, reopened.state);
    }
}

mod tun_activation_tests {
    use super::super::*;
    use std::process::Command;

    #[test]
    fn closing_cancels_and_reaps_pending_authorization() {
        const CHILD: &str = "AEROBOX_AUTHORIZATION_CLOSE_TEST";
        if std::env::var_os(CHILD).is_none() {
            shoes_test_support::isolated::run_isolated(
                "engine::tests::tun_activation_tests::closing_cancels_and_reaps_pending_authorization",
                CHILD,
                "1",
            );
            return;
        }
        let directory = tempfile::tempdir().unwrap();
        let service = Service::new(Store::open(Some(directory.path().into())).unwrap());
        let pending = service.clone();
        let worker = std::thread::spawn(move || {
            pending.wait_for_authorization(Command::new("sleep").arg("30"))
        });
        let deadline = Instant::now() + Duration::from_secs(2);
        let process = loop {
            if let Some(child) = service.authorization.lock().unwrap().as_ref() {
                break child.id();
            }
            assert!(
                Instant::now() < deadline,
                "authorization process did not start"
            );
            std::thread::sleep(Duration::from_millis(10));
        };
        service.shutdown().unwrap();
        assert!(worker.join().unwrap().is_err());
        assert!(service.authorization.lock().unwrap().is_none());
        let mut status = 0;
        assert_eq!(
            unsafe { libc::waitpid(process as i32, &mut status, libc::WNOHANG) },
            -1
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ECHILD)
        );
    }

    #[test]
    fn authorization_cancellation_and_activation_failure_keep_live_connection() {
        const CHILD: &str = "AEROBOX_AUTHORIZATION_LIFECYCLE_TEST";
        if std::env::var_os(CHILD).is_none() {
            shoes_test_support::isolated::run_isolated(
                "engine::tests::tun_activation_tests::authorization_cancellation_and_activation_failure_keep_live_connection",
                CHILD,
                "1",
            );
            return;
        }
        // The simulated successful dialog deliberately installs no helper.
        // Start this isolated child with the same privileges as the GUI.
        crate::privileges::initialize_test_desktop().unwrap();
        assert!(!crate::privileges::available().unwrap());
        let directory = tempfile::tempdir().unwrap();
        let mut store = Store::open(Some(directory.path().into())).unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        store
            .update(|state| {
                state.settings.system_proxy = false;
                state.settings.ipv6 = false;
                state.settings.routing_mode = RoutingMode::Global;
                state.settings.direct_dns = "udp://127.0.0.1:9".into();
                state.settings.remote_dns = "tcp://127.0.0.1:9".into();
                state.rulesets.clear();
                Ok(())
            })
            .unwrap();
        let service = Service::with_local_port(store, NonZeroU16::new(port).unwrap());
        service.import_subscription(crate::model::Subscription {
            nodes: vec![serde_json::json!({"type":"socks", "tag":"test", "server":"127.0.0.1", "server_port":9})],
            ..Default::default()
        }).unwrap();
        let id = service.snapshot().subscriptions[0].id.clone();
        service.select_subscription(&id).unwrap();
        service.start().unwrap();
        let generation = service.status().generation;
        let state = serde_json::to_value(service.snapshot().as_ref()).unwrap();
        assert!(
            service
                .change_tun(true, true, || bail!("cancelled"))
                .is_err()
        );
        assert_eq!(service.status().generation, generation);
        assert_eq!(
            serde_json::to_value(service.snapshot().as_ref()).unwrap(),
            state
        );
        // A successful dialog without a usable helper fails preflight. It must
        // preserve both the current proxy and settings instead of closing the app.
        assert!(service.change_tun(true, true, || Ok(())).is_err());
        assert_eq!(service.status().generation, generation);
        assert_eq!(
            serde_json::to_value(service.snapshot().as_ref()).unwrap(),
            state
        );
        service.set_tun_enabled(false).unwrap();
        assert_eq!(service.status().generation, generation);
        service.shutdown().unwrap();
    }
}
