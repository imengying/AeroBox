use serde_json::json;

#[test]
fn android_naive_quic_accepts_bbr2_and_rejects_unknown_controllers() {
    let runtime = aerobox::AndroidRuntime::new().unwrap();
    let mut document = json!({
        "inbounds":[{"type":"tun","address":["172.19.0.1/28"],"stack":"mixed","mtu":9000}],
        "outbounds":[{"type":"naive","tag":"proxy","server":"127.0.0.1","server_port":443,
            "quic":true,"username":"user","password":"pass",
            "tls":{"enabled":true,"server_name":"proxy.test"}}],
        "route":{"final":"proxy"}
    });
    for controller in ["cubic", "bbr", "bbr2", "new_reno"] {
        document["outbounds"][0]["quic_congestion_control"] = controller.into();
        runtime
            .check(&document.to_string())
            .unwrap_or_else(|error| panic!("{controller}: {error}"));
        assert!(!runtime.is_running());
    }
    document["outbounds"][0]["quic_congestion_control"] = "bbr-invalid".into();
    assert!(runtime.check(&document.to_string()).is_err());
    assert!(!runtime.is_running());
}

#[test]
fn android_single_curve_matches_array_in_public_runtime_check() {
    let runtime = aerobox::AndroidRuntime::new().unwrap();
    for kind in ["vless", "trojan", "hysteria2", "tuic"] {
        let mut proxy = json!({"type":kind,"tag":"proxy","server":"127.0.0.1","server_port":443,
            "tls":{"enabled":true,"server_name":"proxy.test"}});
        if matches!(kind, "vless" | "tuic") {
            proxy["uuid"] = "01010101-0101-4101-8101-010101010101".into();
        }
        if kind != "vless" {
            proxy["password"] = "test-only".into();
        }
        let mut doc = json!({"outbounds":[proxy],"route":{"final":"proxy"},
            "inbounds":[{"type":"tun","address":["172.19.0.1/28"],"stack":"mixed","mtu":9000}]});
        for group in ["X25519", "SecP256r1", "SecP384r1", "SecP521r1"] {
            let mut native_forms = Vec::new();
            for value in [json!(group), json!([group])] {
                doc["outbounds"][0]["tls"]["curve_preferences"] = value;
                let source = doc.to_string();
                native_forms.push(aerobox_config::normalize_json(&source, Some(0)).unwrap());
                runtime
                    .check(&source)
                    .unwrap_or_else(|error| panic!("{kind}/{group}: {error}"));
                assert!(!runtime.is_running());
            }
            assert_eq!(native_forms[0], native_forms[1]);
        }
        for invalid in [
            json!(""),
            json!("invalid"),
            json!([]),
            json!(["X25519", "X25519"]),
            json!(42),
        ] {
            doc["outbounds"][0]["tls"]["curve_preferences"] = invalid.clone();
            assert!(
                runtime.check(&doc.to_string()).is_err(),
                "VPN {kind}/{invalid}"
            );
            let mut probe = doc.clone();
            probe["inbounds"] = json!([]);
            assert!(
                runtime.check(&probe.to_string()).is_err(),
                "probe {kind}/{invalid}"
            );
            assert!(!runtime.is_running());
        }
    }
}

#[test]
fn android_outbound_user_ids_reach_vmess_vless_and_both_vision_factories() {
    let runtime = aerobox::AndroidRuntime::new().unwrap();
    for (kind, tls, reality, vision) in [
        ("vmess", false, false, false),
        ("vmess", true, false, false),
        ("vless", false, false, false),
        ("vless", true, false, false),
        ("vless", true, false, true),
        ("vless", true, true, true),
    ] {
        for id in [
            "test-user",
            "用户",
            "550e8400-e29b-11d4-a716-446655440000",
            "00000000-0000-0000-0000-000000000000",
        ] {
            let mut proxy =
                json!({"type":kind,"tag":"proxy","server":"127.0.0.1","server_port":443,"uuid":id});
            if tls {
                proxy["tls"] = json!({"enabled":true,"server_name":"proxy.test","utls":{"enabled":true,"fingerprint":"chrome"}});
            }
            if reality {
                proxy["tls"]["reality"] = json!({"enabled":true,"public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","short_id":"0101010101010101"});
            }
            if vision {
                proxy["flow"] = "xtls-rprx-vision".into();
            }
            let doc = json!({"outbounds":[proxy],"route":{"final":"proxy"},
                "inbounds":[{"type":"tun","address":["172.19.0.1/28"],"stack":"mixed","mtu":9000}]});
            runtime.check(&doc.to_string()).unwrap_or_else(|error| {
                panic!("{kind} tls={tls} reality={reality} vision={vision}: {error}")
            });
            assert!(!runtime.is_running());
        }
    }
}

#[test]
fn android_tsubasa_outbound_validates_fields_and_rejects_tcp_or_tls() {
    let runtime = aerobox::AndroidRuntime::new().unwrap();
    let base = json!({
        "inbounds":[{"type":"tun","address":["172.19.0.1/28"],"stack":"mixed","mtu":9000}],
        "outbounds":[{
            "type":"tsubasa",
            "tag":"proxy",
            "server":"127.0.0.1",
            "server_port":8443,
            "password":"tsubasa-test-password",
            "obfs":true,
            "obfs_mode":"tls",
            "fec":true,
            "paths":4,
            "pq":true
        }],
        "route":{"final":"proxy"}
    });
    runtime.check(&base.to_string()).unwrap();
    assert!(!runtime.is_running());

    let mut probe = base.clone();
    probe["inbounds"] = json!([]);
    runtime.check(&probe.to_string()).unwrap();
    assert!(!runtime.is_running());

    let quic_look = json!({
        "inbounds":[{"type":"tun","address":["172.19.0.1/28"],"stack":"mixed","mtu":9000}],
        "outbounds":[{
            "type":"tsubasa",
            "tag":"proxy",
            "server":"127.0.0.1",
            "server_port":443,
            "password":"tsubasa-test-password",
            "look":"quic",
            "sni":"www.bing.com",
            "hop":"10m",
            "also":["192.0.2.1", "[2001:db8::1]:8443"],
            "paths":2
        }],
        "route":{"final":"proxy"}
    });
    runtime.check(&quic_look.to_string()).unwrap();

    let mut bad_combo = quic_look.clone();
    bad_combo["outbounds"][0]["obfs"] = json!(true);
    assert!(runtime.check(&bad_combo.to_string()).is_err());

    let mut bad_hop = quic_look.clone();
    bad_hop["outbounds"][0]["hop"] = json!("5s");
    assert!(runtime.check(&bad_hop.to_string()).is_err());

    for (field, value) in [
        ("password", json!("")),
        ("obfs_mode", json!("quic")),
        ("also", json!(["192.0.2.1", 42])),
        ("also", json!("192.0.2.1:0")),
        ("paths", json!(0)),
        ("paths", json!(17)),
        ("tcp_fast_open", json!(true)),
        ("tls", json!({"enabled":true})),
    ] {
        let mut invalid = base.clone();
        invalid["outbounds"][0][field] = value;
        assert!(
            runtime.check(&invalid.to_string()).is_err(),
            "accepted invalid Tsubasa {field}"
        );
        assert!(!runtime.is_running());
    }
}

#[test]
fn android_xhttp_outbound_validates_tcp_tls_reality_and_h3_quic() {
    let runtime = aerobox::AndroidRuntime::new().unwrap();
    let wrap = |outbound| {
        json!({
            "inbounds":[{"type":"tun","address":["172.19.0.1/28"],"stack":"mixed","mtu":9000}],
            "outbounds":[outbound],
            "route":{"final":"proxy"}
        })
    };

    // Plain TCP XHTTP (h1 / auto)
    let plain = json!({
        "type":"vless","tag":"proxy","server":"127.0.0.1","server_port":80,
        "uuid":"00000000-0000-4000-8000-000000000001",
        "transport":{"type":"xhttp","path":"/xhttp","mode":"packet-up"}
    });
    runtime.check(&wrap(plain).to_string()).unwrap();

    // TLS XHTTP (h1, h2, auto) + extra request/padding options
    for version in ["auto", "h1", "h2"] {
        let tls = json!({
            "type":"vless","tag":"proxy","server":"127.0.0.1","server_port":443,
            "uuid":"00000000-0000-4000-8000-000000000001",
            "tls":{"enabled":true,"server_name":"proxy.test"},
            "transport":{
                "type":"xhttp","path":"/xhttp","host":"cdn.test","mode":"stream-up",
                "http_version":version,"x_padding_bytes":"100-500",
                "headers":{"X-Token":"secret"},"no_grpc_header":true,
                "session_id_placement":"header","session_id_key":"X-Session",
                "seq_placement":"query","seq_key":"seq","uplink_http_method":"PUT"
            }
        });
        runtime
            .check(&wrap(tls).to_string())
            .unwrap_or_else(|e| panic!("tls {version}: {e}"));
    }

    // REALITY XHTTP (auto / h2 -> stream-one)
    let reality = json!({
        "type":"vless","tag":"proxy","server":"127.0.0.1","server_port":443,
        "uuid":"00000000-0000-4000-8000-000000000001",
        "tls":{
            "enabled":true,"server_name":"proxy.test",
            "reality":{"enabled":true,"public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","short_id":"0101010101010101"}
        },
        "transport":{"type":"xhttp","path":"/xhttp","mode":"auto"}
    });
    runtime.check(&wrap(reality.clone()).to_string()).unwrap();

    // QUIC H3 XHTTP (explicit h3 and auto + alpn=["h3"])
    for h3 in [
        json!({
            "type":"vless","tag":"proxy","server":"127.0.0.1","server_port":443,
            "uuid":"00000000-0000-4000-8000-000000000001",
            "tls":{"enabled":true,"server_name":"proxy.test"},
            "transport":{"type":"xhttp","path":"/h3","http_version":"h3","mode":"stream-one"}
        }),
        json!({
            "type":"trojan","tag":"proxy","server":"127.0.0.1","server_port":443,
            "password":"secret",
            "tls":{"enabled":true,"server_name":"proxy.test","alpn":["h3"]},
            "transport":{"type":"xhttp","path":"/h3"}
        }),
    ] {
        runtime.check(&wrap(h3).to_string()).unwrap();
    }

    // Invalid combinations rejected
    let mut reality_h1 = reality.clone();
    reality_h1["transport"]["http_version"] = json!("h1");
    assert!(runtime.check(&wrap(reality_h1).to_string()).is_err());

    let mut reality_h3 = reality;
    reality_h3["transport"]["http_version"] = json!("h3");
    assert!(runtime.check(&wrap(reality_h3).to_string()).is_err());

    let bad_header = json!({
        "type":"vless","tag":"proxy","server":"127.0.0.1","server_port":443,
        "uuid":"00000000-0000-4000-8000-000000000001",
        "tls":{"enabled":true,"server_name":"proxy.test"},
        "transport":{"type":"xhttp","headers":{"Host":"forbidden.test"}}
    });
    assert!(runtime.check(&wrap(bad_header).to_string()).is_err());
    assert!(!runtime.is_running());
}
