use aerobox_config::convert_outbound;
use serde_json::{Value, json};
fn node() -> Value {
    json!({"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":443,"uuid":"01010101-0101-0101-0101-010101010101","tls":{"enabled":true,"server_name":"cover.test"}})
}

#[test]
fn named_curves_map_to_runtime_groups_without_changing_order() {
    for (input, expected) in [
        (json!("P256"), json!(["SecP256r1"])),
        (
            json!(["P384", "X25519", "P521"]),
            json!(["SecP384r1", "X25519", "SecP521r1"]),
        ),
        (
            json!(["SecP256r1", "X25519MLKEM768"]),
            json!(["SecP256r1", "X25519MLKEM768"]),
        ),
    ] {
        let mut value = node();
        value["tls"]["curve_preferences"] = input;
        let output = convert_outbound(value, "$.node").unwrap();
        assert_eq!(
            output["client_chains"][0]["chain"][0]["protocol"]["key_exchange_groups"],
            expected
        );
    }
}
#[test]
fn imported_names_use_linux_policy_through_tls_reality_and_vision() {
    for (alias, expected) in [
        ("chrome", "chrome"),
        (" CHROME ", "chrome"),
        ("", "firefox"),
        ("firefox", "firefox"),
        ("edge", "firefox"),
        ("safari", "firefox"),
        ("ios", "firefox"),
        ("android", "firefox"),
        ("360", "firefox"),
        ("qq", "firefox"),
        ("random", "firefox"),
        ("randomized", "firefox"),
        ("chrome_pq", "firefox"),
        ("chrome133", "firefox"),
        ("unknown", "firefox"),
    ] {
        for reality in [false, true] {
            for vision in [false, true] {
                let mut input = node();
                input["tls"]["utls"] = json!({"enabled":true,"fingerprint":alias});
                input["tls"]["alpn"] = json!(["h2"]);
                input["tls"]["record_fragment"] = true.into();
                if vision {
                    input["flow"] = "xtls-rprx-vision".into();
                }
                if reality {
                    input["tls"]["reality"] = json!({"enabled":true,"public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","short_id":"0101010101010101"});
                }
                let out = convert_outbound(input, "$.node").unwrap();
                let p = &out["client_chains"][0]["chain"][0]["protocol"];
                assert_eq!(p["type"], if reality { "reality" } else { "tls" });
                assert_eq!(
                    if reality {
                        &p["fingerprint"]
                    } else {
                        &p["options"]["fingerprint"]
                    },
                    expected
                );
                assert_eq!(p["alpn_protocols"], json!(["h2"]));
                assert_eq!(p["fragmentation"]["record_fragment"], true);
                assert_eq!(p["vision"].as_bool().unwrap_or_default(), vision);
                assert!(!p["protocol"]["vision"].as_bool().unwrap_or_default());
            }
        }
    }
}
#[test]
fn default_and_explicitly_disabled_profiles_keep_their_meaning() {
    for (utls, expected) in [
        (None, Some("firefox")),
        (Some(json!({})), Some("firefox")),
        (Some(json!({"fingerprint":"chrome"})), Some("chrome")),
        (Some(json!({"enabled":true})), Some("firefox")),
        (Some(json!({"enabled":false})), None),
        (Some(json!({"enabled":false,"fingerprint":"chrome"})), None),
    ] {
        for reality in [false, true] {
            let mut input = node();
            if let Some(utls) = &utls {
                input["tls"]["utls"] = utls.clone();
            }
            if reality {
                input["tls"]["reality"] = json!({"enabled":true,"public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","short_id":"0101010101010101"});
            }
            let out = convert_outbound(input, "$").unwrap();
            let protocol = &out["client_chains"][0]["chain"][0]["protocol"];
            let profile = if reality {
                &protocol["fingerprint"]
            } else {
                &protocol["options"]["fingerprint"]
            };
            assert_eq!(profile.as_str(), expected);
            if expected.is_some() {
                assert_eq!(protocol["alpn_protocols"], json!(["h2", "http/1.1"]));
            }
        }
    }
    for kind in ["naive", "hysteria2", "tuic"] {
        let mut input = node();
        input["type"] = kind.into();
        input["password"] = "test-only".into();
        if kind != "tuic" {
            input.as_object_mut().unwrap().remove("uuid");
        }
        let out = convert_outbound(input, "$").unwrap();
        assert!(!out.to_string().contains("\"fingerprint\""));
    }
}
#[test]
fn malformed_browser_fields_are_explicit_errors() {
    for value in [
        json!({"enabled":true,"fingerprint":3}),
        json!({"enabled":true,"fingerprint":"chrome","typo":true}),
    ] {
        let mut input = node();
        input["tls"]["utls"] = value;
        let error = convert_outbound(input, "$.node").unwrap_err();
        assert!(error.path.starts_with("$.node.tls.utls"));
    }
}

#[test]
fn browser_profiles_reject_transports_with_their_own_tls_policy() {
    for alias in [
        "chrome",
        "edge",
        "qq",
        "safari",
        "ios",
        "firefox",
        "random",
        "randomized",
    ] {
        for kind in ["naive", "hysteria2", "tuic"] {
            let mut input = node();
            input["type"] = kind.into();
            input["password"] = "test-only".into();
            if kind != "tuic" {
                input.as_object_mut().unwrap().remove("uuid");
            }
            input["tls"]["utls"] = json!({"enabled":true,"fingerprint":alias});
            let error = convert_outbound(input, "$.node").unwrap_err();
            assert!(error.path.starts_with("$.node.tls.utls"), "{error}");
            assert!(
                error
                    .to_string()
                    .contains(if kind == "naive" { "Naive" } else { "QUIC" }),
                "{error}"
            );
        }
    }
}
