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
        assert!(tls["options"]["fingerprint"].is_null());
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
