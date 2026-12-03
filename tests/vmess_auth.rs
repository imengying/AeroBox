use aerobox_for_linux::{protocol, subscription};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};

const UUID: &str = "00000000-0000-4000-8000-000000000001";

fn raw() -> Value {
    json!({"type":"vmess", "tag":"fixture", "server":"offline.invalid", "server_port":443, "uuid":UUID, "security":"auto"})
}
fn clash() -> Value {
    json!({"type":"vmess", "name":"fixture", "server":"offline.invalid", "port":443, "uuid":UUID, "cipher":"auto"})
}
fn link_body() -> Value {
    json!({"v":"2", "ps":"fixture", "add":"offline.invalid", "port":"443", "id":UUID, "net":"tcp", "type":"none", "tls":"", "scy":"auto"})
}

#[test]
fn vmess_imports_use_the_current_protocol_defaults() {
    for source in [
        format!("vmess://{}", STANDARD.encode(link_body().to_string())),
        json!({"proxies":[clash()]}).to_string(),
        json!([raw()]).to_string(),
    ] {
        let node = subscription::parse(&source).unwrap().remove(0);
        let config = protocol::convert_outbound(node, "fixture").unwrap();
        let protocol = &config["client_chains"][0]["chain"][0]["protocol"];
        assert_eq!(protocol["type"], "vmess");
        assert_eq!(protocol["cipher"], "any");
    }
}

#[test]
fn unsupported_ciphers_are_rejected_in_every_import_format() {
    for cipher in ["aes-128-cfb", "unknown-cipher"] {
        let mut native = raw();
        native["security"] = cipher.into();
        let mut clash = clash();
        clash["cipher"] = cipher.into();
        let mut body = link_body();
        body["scy"] = cipher.into();
        for source in [
            json!([native]).to_string(),
            json!({"proxies":[clash]}).to_string(),
            format!("vmess://{}", STANDARD.encode(body.to_string())),
        ] {
            assert!(format!("{:#}", subscription::parse(&source).unwrap_err()).contains(cipher));
        }
    }
}

fn uuid_imports(kind: &str, identity: &str) -> [String; 3] {
    let native = json!({"type":kind,"tag":"uuid-fixture","server":"offline.invalid","server_port":443,"uuid":identity});
    let clash = json!({"type":kind,"name":"uuid-fixture","server":"offline.invalid","port":443,"uuid":identity});
    let uri = if kind == "vmess" {
        let body = json!({"v":"2","ps":"uuid-fixture","add":"offline.invalid","port":"443","id":identity,"net":"tcp"});
        format!("vmess://{}", STANDARD.encode(body.to_string()))
    } else {
        format!("vless://{identity}@offline.invalid:443#uuid-fixture")
    };
    [
        json!([native]).to_string(),
        json!({"proxies":[clash]}).to_string(),
        uri,
    ]
}

#[test]
fn vmess_and_vless_import_uuid_and_named_identities() {
    for identity in [
        "6ba7b810-9dad-11d1-80b4-00c04fd430c8", // Version 1.
        "6ba7b810-9dad-31d1-80b4-00c04fd430c8", // Version 3, common in subscriptions.
        "6ba7b810-9dad-51d1-80b4-00c04fd430c8", // Version 5.
        "6ba7b810-9dad-31d1-c0b4-00c04fd430c8", // Non-RFC variant.
        "00000000-0000-0000-0000-000000000000", // Nil is still a 16-byte identity.
        "6BA7B8109DAD31D180B400C04FD430C8",     // Compact uppercase form.
        "AeroBox-user",                         // Named identity mapped to UUID v5.
        "c0ffee00-9dad-31d1-80b4-00c04fd430zz", // Non-UUID strings use the same mapping.
    ] {
        for kind in ["vmess", "vless"] {
            for source in uuid_imports(kind, identity) {
                let node = subscription::parse(&source).unwrap().remove(0);
                assert_eq!(node["uuid"], identity);
                let converted = protocol::convert_outbound(node, "fixture").unwrap();
                assert_eq!(
                    converted["client_chains"][0]["chain"][0]["protocol"]["user_id"],
                    identity
                );
            }
        }
    }
}

#[test]
fn unsupported_fields_use_the_same_validation_regardless_of_value() {
    let good = json!({"type":"socks", "tag":"good", "server":"127.0.0.1", "server_port":1080});
    for (native_field, clash_field, link_field) in [
        ("unknown_option", "unknown_option", "unknown_option"),
        ("alter_id", "alterId", "aid"),
    ] {
        for value in [Value::Null, json!(0), json!("0"), json!(64), json!(false)] {
            let mut native = raw();
            native[native_field] = value.clone();
            let error = protocol::convert_outbound(native.clone(), "fixture").unwrap_err();
            assert_eq!(error.path, format!("fixture.{native_field}"));
            assert_eq!(error.message, "unrecognized or not yet implemented option");

            let mut clash = clash();
            clash[clash_field] = value.clone();
            let mut body = link_body();
            body[link_field] = value;
            for (source, field) in [
                (json!({"proxies":[clash]}).to_string(), clash_field),
                (
                    format!("vmess://{}", STANDARD.encode(body.to_string())),
                    link_field,
                ),
            ] {
                let error = format!("{:#}", subscription::parse(&source).unwrap_err());
                assert!(error.contains(&format!("不支持参数: {field}")), "{error}");
            }
            let (accepted, skipped) =
                subscription::parse_with_skips(&json!([native, good]).to_string()).unwrap();
            assert_eq!(accepted, vec![good.clone()]);
            assert_eq!(skipped.len(), 1);
            assert!(skipped[0].contains(native_field));
            assert!(skipped[0].contains("unrecognized or not yet implemented option"));
        }
    }
}

#[test]
fn common_inactive_clash_fields_do_not_hide_live_settings() {
    let mut node = clash();
    node["tls"] = false.into();
    node["skip-cert-verify"] = false.into();
    node["sni"] = "".into();
    node["servername"] = "".into();
    node["alpn"] = json!([]);
    node["client-fingerprint"] = "chrome".into();
    node["tfo"] = false.into();
    node["mptcp"] = false.into();
    let source = |node: Value| json!({"proxies":[node]}).to_string();
    let imported = subscription::parse(&source(node.clone())).unwrap();
    assert!(imported[0].get("tls").is_none());
    for (field, value) in [
        ("skip-cert-verify", json!(true)),
        ("skip-cert-verify", json!("false")),
        ("sni", json!("front.example")),
        ("servername", json!("front.example")),
        ("alpn", json!(["h2"])),
        ("alpn", json!("")),
        ("client-fingerprint", json!(true)),
        ("tfo", json!("true")),
        ("mptcp", json!("true")),
    ] {
        let mut invalid = node.clone();
        invalid[field] = value;
        assert!(
            subscription::parse(&source(invalid)).is_err(),
            "silently ignored {field}"
        );
    }
    node["tls"] = true.into();
    node["sni"] = "front.example".into();
    node["client-fingerprint"] = "".into();
    let imported = subscription::parse(&source(node.clone())).unwrap();
    assert_eq!(imported[0]["tls"]["server_name"], "front.example");
    assert!(imported[0]["tls"].get("utls").is_none());
    node["servername"] = "conflicting.example".into();
    assert!(subscription::parse(&source(node)).is_err());
}

#[test]
fn skipped_node_reports_keep_names_fields_and_actionable_reasons() {
    let mut invalid = clash();
    invalid["test_option"] = "broken".into();
    let mut plugin = json!({"type":"ss", "name":"plugin-node", "server":"offline.invalid", "port":443, "cipher":"aes-128-gcm", "password":"secret", "plugin":"unknown-plugin"});
    let body = json!({"proxies":[invalid, plugin]}).to_string();
    let error = format!("{:#}", subscription::parse_with_skips(&body).unwrap_err());
    for expected in [
        "fixture",
        "test_option",
        "不支持参数",
        "plugin-node",
        "plugin",
    ] {
        assert!(error.contains(expected), "{error}");
    }
    let messages = vec![
        "节点「a」：Clash 节点 不支持参数: test_option".into(),
        "节点「b」：Clash 节点 不支持参数: test_option".into(),
        "节点「c」：Clash 节点 不支持参数: another_option".into(),
    ];
    let summary = subscription::skipped_summary(&messages);
    assert_eq!(summary.matches("test_option").count(), 1);
    assert!(summary.contains("不支持参数: another_option"));
    assert!(summary.contains("跳过 3 个节点"));
    assert!(
        subscription::skipped_summary(&["错误".repeat(1000)])
            .chars()
            .count()
            < 230
    );
    // A supported node survives, while the rejection identifies the exact field.
    plugin.as_object_mut().unwrap().remove("plugin");
    let (kept, skipped) =
        subscription::parse_with_skips(&json!({"proxies":[invalid, plugin]}).to_string()).unwrap();
    assert_eq!(kept.len(), 1);
    let summary = subscription::skipped_summary(&skipped);
    assert!(
        summary.contains("test_option") && summary.contains("不支持参数"),
        "{summary}"
    );
}
