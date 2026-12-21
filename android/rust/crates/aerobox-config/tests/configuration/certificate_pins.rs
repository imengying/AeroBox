use aerobox_config::convert_outbound;
use serde_json::{Value, json};

fn node(kind: &str) -> Value {
    json!({"type":kind, "tag":"proxy", "server":"proxy.test", "server_port":443,
        "password":"fixture", "uuid":"11111111-1111-4111-8111-111111111111",
        "tls":{"enabled":true}})
}

#[test]
fn certificate_pins_are_distinct_from_spki_and_browser_fingerprints() {
    for kind in ["trojan", "anytls", "hysteria2", "tuic", "naive", "vless"] {
        let mut value = node(kind);
        if !["vless", "tuic"].contains(&kind) {
            value.as_object_mut().unwrap().remove("uuid");
        }
        if kind == "vless" {
            value.as_object_mut().unwrap().remove("password");
        }
        let pin = "ab:".repeat(31) + "ab";
        value["tls"]["certificate_sha256"] = pin.clone().into();
        let converted = convert_outbound(value, "$.node").unwrap();
        let client = &converted["client_chains"][0]["chain"][0];
        let tls = &client[if matches!(kind, "hysteria2" | "tuic") {
            "quic_settings"
        } else {
            "protocol"
        }];
        assert_eq!(tls["server_fingerprints"], json!([pin]));
        assert_eq!(tls["verify"], false);
        assert_eq!(
            tls["options"]["fingerprint"].as_str(),
            if matches!(kind, "trojan" | "anytls" | "vless") {
                Some("firefox")
            } else {
                None
            }
        );
        assert!(tls["options"]["certificate_public_key_sha256"].is_null());
    }
}

#[test]
fn invalid_pins_and_conflicting_trust_settings_are_rejected() {
    let mut node = node("vless");
    node.as_object_mut().unwrap().remove("password");
    for pin in [
        json!("any"),
        json!("ab"),
        json!("z".repeat(64)),
        json!(false),
        json!(["ab".repeat(32), 42]),
    ] {
        node["tls"]["certificate_sha256"] = pin;
        let error = convert_outbound(node.clone(), "$.node").unwrap_err();
        assert_eq!(error.path, "$.node.tls.certificate_sha256");
    }
    node["tls"]["certificate_sha256"] = "ab".repeat(32).into();
    for conflicting in [
        json!({"certificate":"fixture"}),
        json!({"reality":{"enabled":true,"public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}),
    ] {
        let mut input = node.clone();
        input["tls"]
            .as_object_mut()
            .unwrap()
            .extend(conflicting.as_object().unwrap().clone());
        assert!(convert_outbound(input, "$.node").is_err());
    }
}

#[test]
fn pem_line_arrays_become_complete_runtime_credentials() {
    let certificate =
        include_str!("../../../../../../crates/aerobox-crypto/tests/fixtures/rsa8192/leaf.pem");
    let key =
        include_str!("../../../../../../crates/aerobox-crypto/tests/fixtures/rsa8192/key.pem");
    for kind in ["vless", "tuic"] {
        let mut input = node(kind);
        if kind == "vless" {
            input.as_object_mut().unwrap().remove("password");
        }
        input["tls"]["certificate"] = json!(certificate.lines().collect::<Vec<_>>());
        input["tls"]["client_certificate"] = json!(certificate.lines().collect::<Vec<_>>());
        input["tls"]["client_key"] = json!(key.lines().collect::<Vec<_>>());
        let converted = convert_outbound(input, "$.node").unwrap();
        let client = &converted["client_chains"][0]["chain"][0];
        let tls = &client[if kind == "tuic" {
            "quic_settings"
        } else {
            "protocol"
        }];
        assert!(tls["cert"].is_string());
        assert!(tls["key"].is_string());
        assert_eq!(
            tls["cert"],
            certificate.lines().collect::<Vec<_>>().join("\n")
        );
        assert_eq!(tls["key"], key.lines().collect::<Vec<_>>().join("\n"));
        assert_eq!(tls["options"]["root_certificates"], json!([tls["cert"]]));
    }
}

#[test]
fn chain_pins_and_handshake_deadlines_reach_stream_reality_and_quic_clients() {
    for kind in ["vless", "tuic", "naive"] {
        let mut input = node(kind);
        if kind == "vless" {
            input.as_object_mut().unwrap().remove("password");
        } else if kind == "naive" {
            input.as_object_mut().unwrap().remove("uuid");
        }
        input["tls"]["certificate_chain_sha256"] = "YWJj".into();
        input["tls"]["handshake_timeout"] = "1m0.25s".into();
        let result = convert_outbound(input.clone(), "$.node").unwrap();
        let client = &result["client_chains"][0]["chain"][0];
        let tls = &client[if kind == "tuic" {
            "quic_settings"
        } else {
            "protocol"
        }];
        assert_eq!(tls["options"]["certificate_chain_sha256"], json!(["YWJj"]));
        assert_eq!(tls["options"]["handshake_timeout_ms"], 60_250);
        assert_eq!(tls["verify"], false);
        input["tls"]["certificate"] = "inline CA".into();
        assert!(convert_outbound(input, "$.node").is_err());
    }
    let mut input = node("vless");
    input.as_object_mut().unwrap().remove("password");
    input["tls"]["reality"] = json!({"enabled":true, "public_key":"fixture"});
    input["tls"]["handshake_timeout"] = "250ms".into();
    let result = convert_outbound(input, "$.node").unwrap();
    assert_eq!(
        result["client_chains"][0]["chain"][0]["protocol"]["handshake_timeout_ms"],
        250
    );
}

#[test]
fn handshake_duration_keeps_precision_and_rejects_invalid_or_overflowing_input() {
    let mut input = node("vless");
    input.as_object_mut().unwrap().remove("password");
    for (text, millis) in [
        ("0", 0u32),
        ("0s", 0),
        (".25s", 250),
        ("+1m30.5s", 90_500),
        ("4294967295ms", u32::MAX),
    ] {
        input["tls"]["handshake_timeout"] = text.into();
        let result = convert_outbound(input.clone(), "$.node").unwrap();
        assert_eq!(
            result["client_chains"][0]["chain"][0]["protocol"]["options"]["handshake_timeout_ms"],
            millis
        );
    }
    for value in [
        json!(true),
        json!(50),
        json!("-1s"),
        json!("+"),
        json!("1.s"),
        json!("1us"),
        json!("0.1ns"),
        json!("4294967296ms"),
    ] {
        input["tls"]["handshake_timeout"] = value;
        assert_eq!(
            convert_outbound(input.clone(), "$.node").unwrap_err().path,
            "$.node.tls.handshake_timeout"
        );
    }
}
