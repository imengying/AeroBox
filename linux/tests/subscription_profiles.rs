mod support;

use aerobox_for_linux::{
    model::{Store, Subscription},
    protocol, subscription,
};
use serde_json::{Value, json};

const UUID: &str = "00000000-0000-4000-8000-000000000001";
const REALITY_KEY: &str = "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk";

// Matches the reported Clash subscription's parameter combinations, using
// synthetic hosts and credentials. Global Clash DNS/groups are not node data.
fn clash_sample() -> Value {
    json!({"mixed-port":7890,"mode":"rule","dns":{"enable":true},"proxies":[
        {"name":"reality-default","type":"vless","server":"offline.invalid","port":443,
         "uuid":UUID,"encryption":"none","flow":"xtls-rprx-vision","network":"tcp",
         "udp":true,"tls":true,"client-fingerprint":"safari","servername":"offline.invalid",
         "reality-opts":{"public-key":REALITY_KEY}},
        {"name":"websocket-firefox","type":"vless","server":"offline.invalid","port":443,
         "uuid":UUID,"network":"ws","udp":true,"tls":true,"client-fingerprint":"firefox",
         "servername":"offline.invalid","ws-opts":{"path":"/fixture","headers":{"Host":"offline.invalid"}}},
        {"name":"shadowsocks","type":"ss","server":"offline.invalid","port":443,
         "cipher":"aes-256-gcm","password":"fixture-password","udp":true,"client-fingerprint":"chrome"},
        {"name":"anytls-chrome","type":"anytls","server":"offline.invalid","port":443,
         "password":"fixture-password","client-fingerprint":"chrome","udp":true,"udp-over-tcp":true,
         "idle-session-check-interval":30,"idle-session-timeout":30,"min-idle-session":0,
         "sni":"offline.invalid","alpn":["h2","http/1.1"],"skip-cert-verify":true}
    ]})
}

#[test]
fn clash_browser_profiles_only_apply_when_tls_is_enabled() {
    for kind in ["ss", "vmess", "vless", "socks5", "http"] {
        let mut plain = json!({"type":kind,"name":"plain","server":"offline.invalid","port":443});
        match kind {
            "ss" => {
                plain["cipher"] = "aes-256-gcm".into();
                plain["password"] = "fixture-password".into();
            }
            "vmess" | "vless" => plain["uuid"] = UUID.into(),
            _ => {}
        }
        let source = |node: Value| json!({"proxies":[node]}).to_string();
        let expected = subscription::parse(&source(plain.clone())).unwrap();
        for tls in [None, Some(false)] {
            let mut node = plain.clone();
            if let Some(tls) = tls {
                node["tls"] = tls.into();
            }
            for fingerprint in ["", "chrome", "firefox", "random", "unused-profile"] {
                node["client-fingerprint"] = fingerprint.into();
                let body = source(node.clone());
                let (imported, skipped) = subscription::parse_with_skips(&body)
                    .unwrap_or_else(|error| panic!("{kind}, {tls:?}, {fingerprint}: {error:#}"));
                assert!(skipped.is_empty());
                assert_eq!(imported, expected);
                assert_eq!(subscription::parse(&body).unwrap(), expected);
            }
        }
        plain["tls"] = true.into();
        for invalid in [json!(true), json!(1), json!([]), json!({}), Value::Null] {
            let mut node = plain.clone();
            node["client-fingerprint"] = invalid;
            let error = subscription::parse(&source(node)).unwrap_err();
            assert!(format!("{error:#}").contains("client-fingerprint"));
        }
        for fingerprint in [
            None,
            Some(""),
            Some("chrome"),
            Some("firefox"),
            Some("safari"),
            Some("random"),
        ] {
            if let Some(fingerprint) = fingerprint {
                plain["client-fingerprint"] = fingerprint.into();
            } else {
                plain.as_object_mut().unwrap().remove("client-fingerprint");
            }
            let imported = subscription::parse(&source(plain.clone())).unwrap();
            let converted = protocol::convert_outbound(imported[0].clone(), "fixture").unwrap();
            assert_eq!(
                converted["client_chains"][0]["chain"][0]["protocol"]["options"]["fingerprint"],
                if fingerprint == Some("chrome") {
                    "chrome"
                } else {
                    "firefox"
                }
            );
        }
    }
}

#[test]
fn mixed_clash_profiles_survive_download_storage_and_node_listing() {
    let _serial = support::runtime_lock();
    let sample = clash_sample();
    let (server, _) = support::http(sample.to_string());
    let app = support::App::new();
    let sub = Subscription {
        source: format!("http://{}/subscription", server.address),
        ..Default::default()
    };
    let id = sub.id.clone();
    app.service.import_subscription(sub).unwrap();
    let saved = app.service.snapshot();
    let sub = saved.subscriptions.iter().find(|sub| sub.id == id).unwrap();
    assert!(sub.import_issues.is_empty(), "{:?}", sub.import_issues);
    assert_eq!(sub.nodes.len(), 4);
    assert_eq!(
        sub.nodes
            .iter()
            .map(|node| node["type"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["vless", "vless", "shadowsocks", "anytls"]
    );
    let reality = protocol::convert_outbound(sub.nodes[0].clone(), "fixture").unwrap();
    assert_eq!(
        reality["client_chains"][0]["chain"][0]["protocol"]["fingerprint"],
        "firefox"
    );
    assert_eq!(
        reality["client_chains"][0]["chain"][0]["protocol"]["vision"],
        true
    );
    assert!(
        reality["client_chains"][0]["chain"][0]["protocol"]["protocol"]
            .get("udp_enabled")
            .and_then(Value::as_bool)
            .unwrap_or(true)
    );
    let anytls = protocol::convert_outbound(sub.nodes[3].clone(), "fixture").unwrap();
    assert_eq!(
        anytls["client_chains"][0]["chain"][0]["protocol"]["options"]["fingerprint"],
        "chrome"
    );
    assert_eq!(
        anytls["client_chains"][0]["chain"][0]["protocol"]["protocol"]["type"],
        "anytls"
    );
    assert_eq!(
        anytls["client_chains"][0]["chain"][0]["protocol"]["protocol"]["idle_session_timeout_secs"],
        30
    );
    assert!(
        anytls["client_chains"][0]["chain"][0]["protocol"]["protocol"]
            .get("udp_enabled")
            .and_then(Value::as_bool)
            .unwrap_or(true)
    );
    let reopened = support::service(Store::open(Some(app.dir.path().into())).unwrap());
    let listed = reopened.subscription_nodes(&id).unwrap();
    assert_eq!(listed.len(), 4);
    assert_eq!(
        listed
            .iter()
            .filter(|node| node.protocol == "vless")
            .count(),
        2
    );
}

#[test]
fn vless_reality_address_and_short_id_variants_survive_storage() {
    let _serial = support::runtime_lock();
    let mut sample = clash_sample();
    let cases = [
        ("192.0.2.1", "fd3e710308"),
        ("198.51.100.2", "01fb66541f5df40f"),
        ("2001:db8::1", "3d74b0e5793841"),
        ("2001:db8:1::2", "3ccfe96d"),
    ];
    sample["proxies"] = cases
        .iter()
        .enumerate()
        .map(|(index, (server, short_id))| {
            let mut node = sample["proxies"][0].clone();
            node["name"] = format!("节点 {index}").into();
            node["server"] = (*server).into();
            node["skip-cert-verify"] = false.into();
            node["reality-opts"]["short-id"] = (*short_id).into();
            node
        })
        .collect();
    let (server, _) = support::http(serde_yaml::to_string(&sample).unwrap());
    let app = support::App::new();
    let sub = Subscription {
        source: format!("http://{}/subscription", server.address),
        ..Default::default()
    };
    let id = sub.id.clone();
    app.service.import_subscription(sub).unwrap();
    let saved = Store::open(Some(app.dir.path().into())).unwrap();
    let sub = saved
        .state
        .subscriptions
        .iter()
        .find(|sub| sub.id == id)
        .unwrap();
    assert_eq!(sub.nodes.len(), cases.len());
    assert!(sub.import_issues.is_empty());
    for (node, (server, short_id)) in sub.nodes.iter().zip(cases) {
        assert_eq!(node["server"], server);
        assert_eq!(node["encryption"], "none");
        let converted = protocol::convert_outbound(node.clone(), "fixture").unwrap();
        let reality = &converted["client_chains"][0]["chain"][0]["protocol"];
        assert_eq!(reality["type"], "reality");
        assert_eq!(reality["fingerprint"], "firefox");
        assert_eq!(reality["vision"], true);
        assert_eq!(reality["public_key"], REALITY_KEY);
        assert_eq!(reality["short_id"], short_id);
        assert!(
            reality["protocol"]
                .get("udp_enabled")
                .and_then(Value::as_bool)
                .unwrap_or(true)
        );
    }
    let reopened = support::service(saved);
    assert_eq!(reopened.subscription_nodes(&id).unwrap().len(), cases.len());
}

#[test]
fn import_reports_are_persisted_and_replaced_after_successful_refresh() {
    let _serial = support::runtime_lock();
    let mut sample = clash_sample();
    sample["proxies"][0]["client-fingerprint"] = true.into();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("subscription.yaml");
    std::fs::write(&path, sample.to_string()).unwrap();
    let app = support::App::new();
    let sub = Subscription {
        source: path.to_string_lossy().into_owned(),
        ..Default::default()
    };
    let id = sub.id.clone();
    app.service.import_subscription(sub).unwrap();
    let loaded = Store::open(Some(app.dir.path().into())).unwrap();
    assert_eq!(loaded.state.subscriptions[0].nodes.len(), 3);
    let issues = &loaded.state.subscriptions[0].import_issues;
    assert_eq!(issues.len(), 1);
    assert!(issues[0].contains("fingerprint"));
    assert!(!issues[0].contains(REALITY_KEY));
    assert!(!issues[0].contains(UUID));
    std::fs::write(&path, clash_sample().to_string()).unwrap();
    app.service.update_subscription(&id).unwrap();
    let loaded = Store::open(Some(app.dir.path().into())).unwrap();
    assert!(loaded.state.subscriptions[0].import_issues.is_empty());
    assert_eq!(loaded.state.subscriptions[0].nodes.len(), 4);
}

#[test]
fn share_links_keep_browser_profiles_and_anytls_udp_policy() {
    for fingerprint in ["", "firefox", "chrome", "safari", "random", "unrecognized"] {
        let link = format!(
            "vless://{UUID}@offline.invalid:443?security=tls&fp={fingerprint}&type=ws&path=%2Ffixture#vless"
        );
        let nodes = subscription::parse(&link).unwrap();
        let converted = protocol::convert_outbound(nodes[0].clone(), "fixture").unwrap();
        let tls = &converted["client_chains"][0]["chain"][0]["protocol"];
        assert_eq!(
            tls["options"]["fingerprint"],
            if fingerprint == "chrome" {
                "chrome"
            } else {
                "firefox"
            }
        );
        assert_eq!(tls["alpn_protocols"], json!(["http/1.1"]));
    }
    let mut sample = clash_sample();
    sample["proxies"][3]["udp-over-tcp"] = false.into();
    let nodes = subscription::parse(&sample.to_string()).unwrap();
    let anytls = protocol::convert_outbound(nodes[3].clone(), "fixture").unwrap();
    assert_eq!(
        anytls["client_chains"][0]["chain"][0]["protocol"]["protocol"]["udp_enabled"],
        false
    );
    sample["proxies"][3]["udp-over-tcp"] = true.into();
    sample["proxies"][3]["udp"] = false.into();
    let nodes = subscription::parse(&sample.to_string()).unwrap();
    let anytls = protocol::convert_outbound(nodes[3].clone(), "fixture").unwrap();
    assert_eq!(
        anytls["client_chains"][0]["chain"][0]["protocol"]["protocol"]["udp_enabled"],
        false
    );
}

#[test]
fn disabling_a_browser_profile_keeps_tls_enabled() {
    for fingerprint in ["chrome", "safari", "unrecognized"] {
        let source = json!({"outbounds":[{
            "type":"vless","tag":"disabled-profile","server":"offline.invalid","server_port":443,
            "uuid":UUID,"tls":{"enabled":true,"server_name":"offline.invalid",
                "utls":{"enabled":false,"fingerprint":fingerprint}}
        }]});
        let nodes = subscription::parse(&source.to_string()).unwrap();
        let converted = protocol::convert_outbound(nodes[0].clone(), "fixture").unwrap();
        let tls = &converted["client_chains"][0]["chain"][0]["protocol"];
        assert_eq!(tls["type"], "tls");
        assert_eq!(tls["verify"], true);
        assert!(tls["options"]["fingerprint"].is_null());
    }
}

#[test]
fn transport_alpn_defaults_override_browser_defaults_and_keep_explicit_values() {
    for (transport, expected) in [
        (Value::Null, json!(["h2", "http/1.1"])),
        (json!({"type":"ws","path":"/"}), json!(["http/1.1"])),
        (
            json!({"type":"httpupgrade","path":"/"}),
            json!(["http/1.1"]),
        ),
        (json!({"type":"grpc","service_name":"test"}), json!(["h2"])),
        (json!({"type":"http","path":"/"}), json!(["h2"])),
    ] {
        for fingerprint in [
            None,
            Some(""),
            Some("chrome"),
            Some("firefox"),
            Some("safari"),
        ] {
            let explicit = if transport.is_null() {
                json!(["custom-protocol"])
            } else {
                let mut list = expected.as_array().unwrap().clone();
                list.push(json!("custom-protocol"));
                Value::Array(list)
            };
            for alpn in [None, Some(json!([])), Some(explicit)] {
                let mut node = json!({
                    "type":"vless","tag":"alpn","server":"offline.invalid","server_port":443,
                    "uuid":UUID,"tls":{"enabled":true,"server_name":"offline.invalid"}
                });
                if let Some(fingerprint) = fingerprint {
                    node["tls"]["utls"] = json!({"enabled":true,"fingerprint":fingerprint});
                }
                if !transport.is_null() {
                    node["transport"] = transport.clone();
                }
                if let Some(alpn) = &alpn {
                    node["tls"]["alpn"] = alpn.clone();
                }
                let converted = protocol::convert_outbound(node, "fixture").unwrap();
                let tls = &converted["client_chains"][0]["chain"][0]["protocol"];
                assert_eq!(
                    tls["alpn_protocols"],
                    alpn.filter(|value| value != &json!([]))
                        .unwrap_or_else(|| expected.clone()),
                    "transport={transport}, fingerprint={fingerprint:?}"
                );
                assert_eq!(
                    tls["options"]["fingerprint"],
                    if fingerprint == Some("chrome") {
                        "chrome"
                    } else {
                        "firefox"
                    }
                );
            }
        }
    }
}

#[test]
fn reality_preserves_explicit_alpn_and_tls13_cipher_selection() {
    let node = json!({
        "type":"vless","tag":"reality","server":"offline.invalid","server_port":443,
        "uuid":UUID,"flow":"xtls-rprx-vision",
        "tls":{"enabled":true,"server_name":"offline.invalid","alpn":["http/1.1"],
            "min_version":"1.2","max_version":"1.3",
            "cipher_suites":["TLS_AES_128_GCM_SHA256"],
            "utls":{"enabled":true,"fingerprint":"firefox"},
            "reality":{"enabled":true,"public_key":REALITY_KEY}}
    });
    let nodes = subscription::parse(&json!({"outbounds":[node]}).to_string()).unwrap();
    let converted = protocol::convert_outbound(nodes[0].clone(), "fixture").unwrap();
    let tls = &converted["client_chains"][0]["chain"][0]["protocol"];
    assert_eq!(tls["type"], "reality");
    assert_eq!(tls["alpn_protocols"], json!(["http/1.1"]));
    assert_eq!(tls["cipher_suites"], json!(["TLS_AES_128_GCM_SHA256"]));
}

#[test]
fn http_proxy_and_naive_keep_their_application_protocol_with_browser_profiles() {
    let http = json!({"type":"http","tag":"http","server":"offline.invalid","server_port":443,
        "tls":{"enabled":true,"server_name":"offline.invalid","utls":{"enabled":true}}});
    let converted = protocol::convert_outbound(http, "fixture").unwrap();
    assert_eq!(
        converted["client_chains"][0]["chain"][0]["protocol"]["alpn_protocols"],
        json!(["h2", "http/1.1"])
    );

    let naive = json!({"type":"naive","tag":"naive","server":"offline.invalid","server_port":443,
        "tls":{"enabled":true,"server_name":"offline.invalid"}});
    let converted = protocol::convert_outbound(naive.clone(), "fixture").unwrap();
    assert_eq!(
        converted["client_chains"][0]["chain"][0]["protocol"]["alpn_protocols"],
        json!(["h2"])
    );
    let mut naive_with_utls = naive;
    naive_with_utls["tls"]["utls"] = json!({"enabled":true});
    assert!(protocol::convert_outbound(naive_with_utls, "fixture").is_err());
}

#[test]
fn all_supported_protocols_remain_visible_after_reopening() {
    let _serial = support::runtime_lock();
    let mut nodes = Vec::new();
    for kind in [
        "shadowsocks",
        "vmess",
        "vless",
        "trojan",
        "anytls",
        "hysteria2",
        "tuic",
        "naive",
        "socks",
        "http",
    ] {
        let mut node = json!({"type":kind,"tag":kind,"server":"offline.invalid","server_port":443});
        match kind {
            "shadowsocks" => {
                node["method"] = "aes-256-gcm".into();
                node["password"] = "fixture-password".into();
            }
            "vmess" | "vless" => {
                node["uuid"] = UUID.into();
            }
            "tuic" => {
                node["uuid"] = UUID.into();
                node["password"] = "fixture-password".into();
            }
            "trojan" | "anytls" | "hysteria2" | "naive" => {
                node["password"] = "fixture-password".into();
            }
            _ => {}
        }
        node["tls"] = if matches!(kind, "hysteria2" | "tuic" | "naive") {
            json!({"enabled":true,"server_name":"offline.invalid"})
        } else {
            json!({"enabled":true,"server_name":"offline.invalid",
                "utls":{"enabled":true,"fingerprint":"unrecognized"}})
        };
        nodes.push(node);
    }
    let (server, _) = support::http(json!({"outbounds":nodes}).to_string());
    let app = support::App::new();
    let sub = Subscription {
        source: format!("http://{}/subscription", server.address),
        ..Default::default()
    };
    let id = sub.id.clone();
    app.service.import_subscription(sub).unwrap();
    let reopened = support::service(Store::open(Some(app.dir.path().into())).unwrap());
    let listed = reopened.subscription_nodes(&id).unwrap();
    assert_eq!(listed.len(), 10);
    for node in nodes {
        assert!(
            listed
                .iter()
                .any(|entry| entry.protocol == node["type"].as_str().unwrap())
        );
    }
}

#[test]
fn browser_profile_conversion_preserves_nodes_and_tls_authentication_across_formats() {
    for (fingerprint, expected) in [
        ("chrome", "chrome"),
        (" ChRoMe ", "chrome"),
        ("firefox", "firefox"),
        (" FireFox ", "firefox"),
        ("", "firefox"),
        ("safari", "firefox"),
        ("ios", "firefox"),
        ("edge", "firefox"),
        ("random", "firefox"),
        ("randomized", "firefox"),
        ("unrecognized", "firefox"),
    ] {
        for reality in [false, true] {
            let mut node = json!({"type":"vless","tag":"fixture","server":"offline.invalid","server_port":443,"uuid":UUID,
                "tls":{"enabled":true,"server_name":"front.example","utls":{"enabled":true,"fingerprint":fingerprint}}});
            let mut clash = json!({"type":"vless","name":"fixture","server":"offline.invalid","port":443,
                "uuid":UUID,"tls":true,"servername":"front.example","client-fingerprint":fingerprint});
            let mut link =
                url::Url::parse(&format!("vless://{UUID}@offline.invalid:443#fixture")).unwrap();
            link.query_pairs_mut().extend_pairs([
                ("security", if reality { "reality" } else { "tls" }),
                ("sni", "front.example"),
                ("fp", fingerprint),
            ]);
            if reality {
                node["tls"]["reality"] =
                    json!({"enabled":true,"public_key":REALITY_KEY,"short_id":"0123456789abcdef"});
                clash["reality-opts"] =
                    json!({"public-key":REALITY_KEY,"short-id":"0123456789abcdef"});
                link.query_pairs_mut()
                    .extend_pairs([("pbk", REALITY_KEY), ("sid", "0123456789abcdef")]);
            }
            for source in [
                json!({"outbounds":[node]}).to_string(),
                serde_yaml::to_string(&json!({"proxies":[clash]})).unwrap(),
                link.to_string(),
            ] {
                let (nodes, skipped) =
                    subscription::parse_with_skips(&source).unwrap_or_else(|error| {
                        panic!("{fingerprint:?}, reality={reality}: {error:#}")
                    });
                assert!(skipped.is_empty(), "{skipped:?}");
                assert_eq!(nodes.len(), 1);
                let converted = protocol::convert_outbound(nodes[0].clone(), "fixture").unwrap();
                let tls = &converted["client_chains"][0]["chain"][0]["protocol"];
                assert_eq!(tls["sni_hostname"], "front.example");
                assert_eq!(tls["alpn_protocols"], json!(["h2", "http/1.1"]));
                if reality {
                    assert_eq!(tls["type"], "reality");
                    assert_eq!(tls["fingerprint"], expected);
                    assert_eq!(tls["public_key"], REALITY_KEY);
                    assert_eq!(tls["short_id"], "0123456789abcdef");
                } else {
                    assert_eq!(tls["type"], "tls");
                    assert_eq!(tls["options"]["fingerprint"], expected);
                    assert_eq!(tls["verify"], true);
                }
            }
        }
    }
}
