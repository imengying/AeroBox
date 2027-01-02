use super::tsubasa::parse_tsubasa_rate;
use super::*;
use serde_json::json;

#[test]
fn typed_listeners_preserve_user_order_and_tls_defaults() {
    let ids = [Uuid::new_v4(), Uuid::new_v4()];
    let address = "[::1]:8443".parse().unwrap();
    for server_name in [None, Some("EXAMPLE.COM")] {
        let tls = serde_json::from_value(json!({
            "enabled": true,
            "server_name": server_name,
            "certificate": ["first", "second"],
            "key": "inline",
            "alpn": ["h2", "http/1.1"]
        }))
        .unwrap();
        let users = ids.map(|uuid| VlessUser {
            _name: None,
            uuid,
            flow: None,
        });
        let Config::Server(server) =
            vless(address, None, users.into(), Some(tls), None, Path::new(".")).unwrap()
        else {
            panic!("expected a listener")
        };
        assert!(server.name.is_none());
        let config::BindLocation::Address(bindings) = server.bind_location else {
            panic!("expected a socket address");
        };
        assert_eq!(bindings.into_vec()[0].to_socket_addrs().unwrap(), [address]);
        assert_eq!(server.transport, config::Transport::Tcp);
        assert_eq!(server.rules.len(), 1);
        let ServerProxyConfig::Tls {
            tls_targets,
            default_tls_target,
            ..
        } = server.protocol
        else {
            panic!("expected TLS")
        };
        let target = match server_name {
            Some(_) => &tls_targets["example.com"],
            None => default_tls_target.as_deref().unwrap(),
        };
        assert_eq!(target.cert, "first\nsecond");
        assert_eq!(target.alpn_protocols.clone().into_vec(), ["h2", "http/1.1"]);
        let ServerProxyConfig::Vless {
            user_id,
            decryption,
            udp_enabled,
            ..
        } = &target.protocol
        else {
            panic!("expected VLESS")
        };
        assert!(*udp_enabled && decryption.is_disabled());
        assert_eq!(user_id.clone().into_vec(), ids.map(|id| id.to_string()));
    }
}

#[test]
fn reality_time_policy_defaults_to_safe_window_and_respects_explicit_zero() {
    for (input, expected) in [
        (None, Some(60_000)),
        (Some("0"), None),
        (Some("1m30s"), Some(90_000)),
    ] {
        let mut document = json!({
            "enabled": true,
            "server_name": "EXAMPLE.COM",
            "reality": {
                "enabled": true,
                "private_key": "test-key",
                "short_id": "1234",
                "handshake": {"server": "127.0.0.1", "server_port": 443}
            }
        });
        if let Some(input) = input {
            document["reality"]["max_time_difference"] = json!(input);
        }
        let tls: Tls = serde_json::from_value(document).unwrap();
        let user = VlessUser {
            _name: None,
            uuid: Uuid::new_v4(),
            flow: Some("xtls-rprx-vision".into()),
        };
        let Config::Server(server) = vless(
            "127.0.0.1:8443".parse().unwrap(),
            Some("node".into()),
            vec![user],
            Some(tls),
            None,
            Path::new("."),
        )
        .unwrap() else {
            panic!("expected a server");
        };
        assert_eq!(server.name.as_deref(), Some("node"));
        let ServerProxyConfig::Tls {
            reality_targets, ..
        } = server.protocol
        else {
            panic!("expected a REALITY listener");
        };
        let target = &reality_targets["example.com"];
        assert_eq!(target.max_time_diff, expected);
        assert!(target.vision);
    }
    // Sub-second non-zero values must be rejected instead of truncating to 0s.
    let subsecond: Tls = serde_json::from_value(json!({
        "enabled": true,
        "server_name": "EXAMPLE.COM",
        "reality": {
            "enabled": true,
            "private_key": "test-key",
            "short_id": "1234",
            "handshake": {"server": "127.0.0.1", "server_port": 443},
            "max_time_difference": "500ms"
        }
    }))
    .unwrap();
    let user = VlessUser {
        _name: None,
        uuid: Uuid::new_v4(),
        flow: None,
    };
    assert!(
        vless(
            "127.0.0.1:8443".parse().unwrap(),
            None,
            vec![user],
            Some(subsecond),
            None,
            Path::new("."),
        )
        .is_err()
    );
}

#[test]
fn tsubasa_combines_default_and_named_users_and_rejects_duplicate_passwords() {
    let config = |password: &str| {
        tsubasa(
            vec!["127.0.0.1:8444".parse().unwrap()],
            Some("default-secret".into()),
            vec![PasswordUser {
                name: "phone".into(),
                password: password.into(),
            }],
            None,
            false,
            true,
            None,
        )
    };
    use ts::ServerCredential::Password;
    assert!(matches!(
        config("phone-secret").unwrap().credentials.as_slice(),
        [Password(first), Password(second)]
            if first == "default-secret" && second == "phone-secret"
    ));
    assert!(config("default-secret").is_err());
}

#[test]
fn parse_tsubasa_rate_distinguishes_bits_and_bytes() {
    assert_eq!(parse_tsubasa_rate("1000").unwrap(), 1_000);
    assert_eq!(parse_tsubasa_rate("1000B/s").unwrap(), 1_000);
    assert_eq!(parse_tsubasa_rate("800b/s").unwrap(), 100);
    assert_eq!(parse_tsubasa_rate("800bps").unwrap(), 100);
    assert_eq!(parse_tsubasa_rate("100M").unwrap(), 12_500_000);
    assert_eq!(parse_tsubasa_rate("10MB").unwrap(), 10_000_000);
    assert!(parse_tsubasa_rate("4b/s").is_err());
    assert!(parse_tsubasa_rate("0").is_err());
}

#[test]
fn reality_mldsa65_seed_validates_and_reaches_server_config() {
    let (seed, _verify) = shoes::embedding::generate_reality_mldsa65_keypair().unwrap();
    let tls: Tls = serde_json::from_value(json!({
        "enabled": true,
        "server_name": "EXAMPLE.COM",
        "reality": {
            "enabled": true,
            "private_key": "test-key",
            "short_id": "1234",
            "mldsa65_seed": seed,
            "handshake": {"server": "127.0.0.1", "server_port": 443}
        }
    }))
    .unwrap();
    let uid = Uuid::new_v4();
    let mk_user = || VlessUser {
        _name: None,
        uuid: uid,
        flow: Some("xtls-rprx-vision".into()),
    };
    let Config::Server(server) = vless(
        "127.0.0.1:8443".parse().unwrap(),
        None,
        vec![mk_user()],
        Some(tls),
        None,
        Path::new("."),
    )
    .unwrap() else {
        panic!("expected a server");
    };
    let ServerProxyConfig::Tls {
        reality_targets, ..
    } = server.protocol
    else {
        panic!("expected REALITY");
    };
    assert_eq!(
        reality_targets["example.com"].mldsa65_seed.as_deref(),
        Some(seed.as_str())
    );

    // Invalid seed must be rejected at config load time.
    let bad_tls: Tls = serde_json::from_value(json!({
        "enabled": true,
        "server_name": "EXAMPLE.COM",
        "reality": {
            "enabled": true,
            "private_key": "test-key",
            "short_id": "1234",
            "mldsa65_seed": "not-valid-seed",
            "handshake": {"server": "127.0.0.1", "server_port": 443}
        }
    }))
    .unwrap();
    assert!(
        vless(
            "127.0.0.1:8443".parse().unwrap(),
            None,
            vec![mk_user()],
            Some(bad_tls),
            None,
            Path::new("."),
        )
        .is_err()
    );
}

#[test]
fn default_log_level_is_warn_and_disabled_turns_logging_off() {
    let dir = std::env::temp_dir().join(format!("aerobox-server-log-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let _cleanup = std::mem::DropGuard::new(dir.clone(), |path| {
        let _ = std::fs::remove_dir_all(path);
    });
    let base_inbound = json!({
        "type": "tsubasa",
        "listen_port": 19443,
        "password": "fixture-password"
    });

    let default_path = dir.join("default.json");
    std::fs::write(
        &default_path,
        json!({"inbounds": [&base_inbound]}).to_string(),
    )
    .unwrap();
    assert_eq!(
        Listeners::load(&default_path).unwrap().log_level,
        log::LevelFilter::Warn
    );

    let info_path = dir.join("info.json");
    std::fs::write(
        &info_path,
        json!({"log": {"level": "info"}, "inbounds": [&base_inbound]}).to_string(),
    )
    .unwrap();
    assert_eq!(
        Listeners::load(&info_path).unwrap().log_level,
        log::LevelFilter::Info
    );

    let disabled_path = dir.join("disabled.json");
    std::fs::write(
        &disabled_path,
        json!({"log": {"disabled": true, "level": "debug"}, "inbounds": [&base_inbound]})
            .to_string(),
    )
    .unwrap();
    assert_eq!(
        Listeners::load(&disabled_path).unwrap().log_level,
        log::LevelFilter::Off
    );
}
