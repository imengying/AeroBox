use aerobox_config::convert_outbound;
use serde_json::{Value, json};

fn converted(transport: Value) -> Value {
    convert_outbound(
        json!({
            "type": "vmess", "tag": "proxy", "server": "127.0.0.1", "server_port": 443,
            "uuid": "00112233-4455-6677-8899-aabbccddeeff", "tls": {"enabled": true},
            "transport": transport
        }),
        "$.node",
    )
    .unwrap()["client_chains"][0]["chain"][0]["protocol"]["protocol"]
        .clone()
}

#[test]
fn android_http_and_grpc_keepalive_options_reach_the_transport() {
    for kind in ["grpc", "http"] {
        let protocol =
            converted(json!({"type": kind, "idle_timeout": "1m30.5s", "ping_timeout": "250ms"}));
        assert_eq!(protocol["idle_timeout"], "1m30.5s");
        assert_eq!(protocol["ping_timeout"], "250ms");
        assert_eq!(
            protocol["kind"],
            if kind == "grpc" { "grpc" } else { "http2" }
        );
    }
}

#[test]
fn grpc_idle_ping_policy_reaches_the_runtime() {
    let plain = converted(json!({"type":"grpc", "service_name":"GunService"}));
    assert_eq!(plain["permit_without_stream"], false);
    for permit in [false, true] {
        let protocol = converted(
            json!({"type":"grpc", "service_name":"GunService", "permit_without_stream":permit}),
        );
        assert_eq!(protocol["permit_without_stream"], permit);
        assert_eq!(protocol["service_name"], "GunService");
    }
}

#[test]
fn unused_transport_options_are_rejected_instead_of_silently_ignored() {
    let base = json!({
        "type":"vmess", "tag":"proxy", "server":"proxy.test", "server_port":443,
        "uuid":"00112233-4455-6677-8899-aabbccddeeff"
    });
    for (kind, key, value) in [
        ("http", "idle_timeout", json!("1ms")),
        ("http", "ping_timeout", json!("1m")),
        ("http", "service_name", json!("ignored")),
        ("httpupgrade", "service_name", json!("ignored")),
        ("ws", "service_name", json!("ignored")),
        ("grpc", "path", json!("/ignored")),
        ("grpc", "method", json!("GET")),
        ("httpupgrade", "method", json!("POST")),
    ] {
        let mut node = base.clone();
        node["transport"] = json!({"type":kind,key:value});
        assert_eq!(
            convert_outbound(node, "$.node").unwrap_err().path,
            format!("$.node.transport.{key}")
        );
    }
    for (kind, key, value) in [
        ("http", "idle_timeout", json!("0ms")),
        ("http", "ping_timeout", json!("0s")),
        ("http", "service_name", json!("")),
        ("grpc", "path", json!("/")),
        ("grpc", "path", json!("")),
        ("grpc", "method", json!("POST")),
        ("httpupgrade", "method", json!("GET")),
    ] {
        let mut node = base.clone();
        node["transport"] = json!({"type":kind,key:value});
        convert_outbound(node, "$.node").unwrap();
    }
}

#[test]
fn http_host_candidates_are_preserved_for_each_connection() {
    for hosts in [
        json!("one.example"),
        json!(["one.example", "two.example"]),
        json!([]),
    ] {
        let protocol = converted(json!({"type":"http", "host":hosts}));
        assert_eq!(protocol["host"], hosts);
    }
}

#[test]
fn repeated_transport_headers_retain_values_for_http_and_upgrade() {
    for kind in ["http", "httpupgrade"] {
        let headers = json!({"X-Route":["one", "two"], "X-Label":"fixture"});
        let protocol = converted(json!({"type":kind, "headers":headers}));
        assert_eq!(protocol["headers"], headers);
    }
}

#[test]
fn hysteria_rejects_removed_brutal_debug_field() {
    let node = json!({"type":"hysteria2", "tag":"proxy", "server":"127.0.0.1", "server_port":443,
        "password":"test-only", "up_mbps":100, "down_mbps":200, "tls":{"enabled":true}});
    for value in [json!(false), json!(true), json!("yes")] {
        let mut invalid = node.clone();
        invalid["brutal_debug"] = value;
        assert_eq!(
            convert_outbound(invalid, "$.node").unwrap_err().path,
            "$.node.brutal_debug"
        );
    }
}

#[test]
fn xhttp_transport_supports_modes_versions_and_h3_quic() {
    let base = json!({
        "type": "vless",
        "tag": "proxy",
        "server": "proxy.example",
        "server_port": 443,
        "uuid": "00000000-0000-4000-8000-000000000001",
        "tls": {"enabled": true, "server_name": "proxy.example"},
        "transport": {
            "type": "xhttp",
            "path": "/xhttp",
            "host": "cdn.example",
            "mode": "packet-up",
            "headers": {"X-Token": "secret"},
            "x_padding_bytes": "100-500",
            "sc_max_each_post_bytes": 500000,
            "sc_min_posts_interval_ms": 20,
            "no_grpc_header": true,
            "session_id_placement": "header",
            "session_id_key": "X-Session",
            "seq_placement": "query",
            "seq_key": "seq",
            "uplink_http_method": "PUT"
        }
    });
    let converted = convert_outbound(base.clone(), "$.node").unwrap();
    let client = &converted["client_chains"][0]["chain"][0];
    assert!(client.get("transport").is_none());
    assert_eq!(client["protocol"]["type"], "tls");
    assert_eq!(client["protocol"]["alpn_protocols"], json!(["h2"]));
    let xhttp = &client["protocol"]["protocol"];
    assert_eq!(xhttp["type"], "xhttp");
    assert_eq!(xhttp["http_version"], "auto");
    assert_eq!(xhttp["path"], "/xhttp");
    assert_eq!(xhttp["host"], "cdn.example");
    assert_eq!(xhttp["mode"], "packet-up");
    assert_eq!(xhttp["headers"], json!({"X-Token": "secret"}));
    assert_eq!(xhttp["x_padding_bytes"], "100-500");
    assert_eq!(xhttp["sc_max_each_post_bytes"], 500000);
    assert_eq!(xhttp["sc_min_posts_interval_ms"], 20);
    assert_eq!(xhttp["no_grpc_header"], true);
    assert_eq!(
        xhttp["request_options"],
        json!({
            "session_id_placement": "header",
            "session_id_key": "X-Session",
            "seq_placement": "query",
            "seq_key": "seq",
            "uplink_http_method": "PUT"
        })
    );

    // Explicit H3 and auto+alpn=["h3"] both promote to QUIC transport.
    for (http_version, alpn) in [(Some("h3"), None), (None, Some(json!(["h3"])))] {
        let mut h3 = json!({
            "type": "vless",
            "tag": "proxy",
            "server": "proxy.example",
            "server_port": 443,
            "uuid": "00000000-0000-4000-8000-000000000001",
            "tls": {"enabled": true, "server_name": "proxy.example"},
            "transport": {"type": "xhttp", "path": "/h3"}
        });
        if let Some(version) = http_version {
            h3["transport"]["http_version"] = version.into();
        }
        if let Some(alpn) = alpn {
            h3["tls"]["alpn"] = alpn;
        }
        let converted = convert_outbound(h3, "$.node").unwrap();
        let client = &converted["client_chains"][0]["chain"][0];
        assert_eq!(client["transport"], "quic");
        assert_eq!(client["protocol"]["type"], "xhttp");
        assert_eq!(client["protocol"]["http_version"], "h3");
        assert_eq!(client["quic_settings"]["alpn_protocols"], json!(["h3"]));
    }

    // H3 without TLS is rejected.
    let no_tls_h3 = json!({
        "type": "vless",
        "tag": "proxy",
        "server": "proxy.example",
        "server_port": 80,
        "uuid": "00000000-0000-4000-8000-000000000001",
        "transport": {"type": "xhttp", "http_version": "h3"}
    });
    assert_eq!(
        convert_outbound(no_tls_h3, "$.node").unwrap_err().path,
        "$.node.transport"
    );
}

#[test]
fn hysteria_obfuscation_sizes_are_validated_and_preserved() {
    let original = json!({"type":"hysteria2","tag":"proxy","server":"proxy.test","server_port":443,
        "password":"fixture","tls":{"enabled":true}});
    for obfs in [
        json!({"type":"salamander","password":"密码"}),
        json!({"type":"gecko","password":"fixture"}),
        json!({"type":"gecko","password":"fixture","min_packet_size":0,"max_packet_size":0}),
        json!({"type":"gecko","password":"fixture","min_packet_size":1,"max_packet_size":2048}),
    ] {
        let mut node = original.clone();
        node["obfs"] = obfs.clone();
        let output = convert_outbound(node, "$.node").unwrap();
        assert_eq!(
            output["client_chains"][0]["chain"][0]["protocol"]["obfs"],
            obfs
        );
    }
    for (obfs, field) in [
        (json!({"type":"other","password":"fixture"}), "type"),
        (json!({"type":"gecko","password":"三"}), "password"),
        (
            json!({"type":"gecko","password":"fixture","min_packet_size":-1}),
            "min_packet_size",
        ),
        (
            json!({"type":"gecko","password":"fixture","min_packet_size":2049}),
            "min_packet_size",
        ),
        (
            json!({"type":"gecko","password":"fixture","max_packet_size":1.5}),
            "max_packet_size",
        ),
        (
            json!({"type":"gecko","password":"fixture","max_packet_size":511}),
            "max_packet_size",
        ),
        (
            json!({"type":"gecko","password":"fixture","min_packet_size":1201,"max_packet_size":0}),
            "max_packet_size",
        ),
        (
            json!({"type":"salamander","password":"fixture","min_packet_size":0}),
            "min_packet_size",
        ),
    ] {
        let mut node = original.clone();
        node["obfs"] = obfs;
        assert_eq!(
            convert_outbound(node, "$.node").unwrap_err().path,
            format!("$.node.obfs.{field}")
        );
    }
}

#[test]
fn hysteria_congestion_and_hop_bounds_reach_native_options() {
    let original = json!({"type":"hysteria2","tag":"proxy","server":"proxy.test","server_port":443,
        "password":"fixture","tls":{"enabled":true}});
    for congestion in ["bbr", "reno"] {
        let mut node = original.clone();
        node["congestion_control"] = congestion.into();
        node["disable_loss_compensation"] = true.into();
        node["server_ports"] = json!(["443", "1000:1002"]);
        node["hop_interval"] = "10s".into();
        node["hop_interval_max"] = "1m".into();
        let result = convert_outbound(node, "$.node").unwrap();
        let protocol = &result["client_chains"][0]["chain"][0]["protocol"];
        assert_eq!(protocol["congestion_control"], congestion);
        assert_eq!(protocol["disable_loss_compensation"], true);
        assert_eq!(
            protocol["hopping"],
            json!({"ports":"443,1000-1002","min_interval_secs":10,"max_interval_secs":60})
        );
    }
    for (key, value) in [
        ("congestion_control", json!("cubic")),
        ("disable_loss_compensation", json!("true")),
        ("hop_interval_max", json!("1m")),
        ("hop_interval", json!("10s")),
    ] {
        let mut node = original.clone();
        node[key] = value;
        assert_eq!(
            convert_outbound(node, "$.node").unwrap_err().path,
            format!("$.node.{key}")
        );
    }
    for (min, max, error) in [
        ("4s", "1m", "hop_interval"),
        ("10s", "5s", "hop_interval_max"),
        ("0", "29s", "hop_interval_max"),
    ] {
        let mut node = original.clone();
        node["server_ports"] = json!(["443"]);
        node["hop_interval"] = min.into();
        node["hop_interval_max"] = max.into();
        assert_eq!(
            convert_outbound(node, "$.node").unwrap_err().path,
            format!("$.node.{error}")
        );
    }
    for zero in ["", "0", "0s"] {
        let mut node = original.clone();
        node["server_ports"] = json!([]);
        node["hop_interval"] = zero.into();
        node["hop_interval_max"] = zero.into();
        let result = convert_outbound(node, "$.node").unwrap();
        assert!(result["client_chains"][0]["chain"][0]["protocol"]["hopping"].is_null());
    }
}

#[test]
fn websocket_repeated_headers_reach_the_runtime() {
    let headers = json!({"Host":"edge.example", "X-Route":["one", "two"]});
    let protocol = converted(
        json!({"type":"ws", "path":"/tunnel", "headers":headers, "max_early_data":1024, "early_data_header_name":"Sec-WebSocket-Protocol"}),
    );
    assert_eq!(protocol["matching_headers"], headers);
    assert_eq!(protocol["max_early_data"], 1024);
}

#[test]
fn tls_alpn_defaults_match_the_protocol_carried_by_the_transport() {
    for (kind, transport, expected, fingerprint) in [
        ("vmess", Some("ws"), Some("http/1.1"), "chrome"),
        ("vmess", Some("httpupgrade"), Some("http/1.1"), "chrome"),
        ("vmess", Some("grpc"), Some("h2"), "chrome"),
        ("vmess", Some("http"), Some("h2"), "chrome"),
        ("http", None, Some("http/1.1"), "chrome"),
        ("vmess", Some("ws"), Some("http/1.1"), "firefox"),
        ("vmess", Some("httpupgrade"), Some("http/1.1"), "firefox"),
        ("http", None, Some("http/1.1"), "firefox"),
    ] {
        for empty_alpn in [false, true] {
            let mut node = json!({"type":kind,"tag":"proxy","server":"proxy.test","server_port":443,
                "tls":{"enabled":true,"utls":{"enabled":true,"fingerprint":fingerprint}}});
            if kind == "vmess" {
                node["uuid"] = "00112233-4455-6677-8899-aabbccddeeff".into();
            } else if kind == "http" {
                node["version"] = 1.into();
            }
            if let Some(transport) = transport {
                node["transport"] = json!({"type":transport});
            }
            if empty_alpn {
                node["tls"]["alpn"] = json!([]);
            }
            let converted = convert_outbound(node, "$.node").unwrap();
            let tls = &converted["client_chains"][0]["chain"][0]["protocol"];
            assert_eq!(
                tls["alpn_protocols"],
                expected.map(|name| json!([name])).unwrap_or(Value::Null),
                "{kind}/{transport:?}/{fingerprint}"
            );
            assert_eq!(
                tls["options"]["fingerprint"],
                if fingerprint == "chrome" {
                    "chrome"
                } else {
                    "firefox"
                }
            );
        }
    }
}

#[test]
fn explicit_alpn_must_include_the_transport_protocol() {
    for (kind, transport, required) in [
        ("vmess", Some("ws"), "http/1.1"),
        ("vmess", Some("httpupgrade"), "http/1.1"),
        ("vmess", Some("grpc"), "h2"),
        ("vmess", Some("http"), "h2"),
        ("http", None, "http/1.1"),
    ] {
        let mut node = json!({"type":kind,"tag":"proxy","server":"proxy.test","server_port":443,
            "tls":{"enabled":true}});
        if kind == "vmess" {
            node["uuid"] = "00112233-4455-6677-8899-aabbccddeeff".into();
        } else if kind == "http" {
            node["version"] = 1.into();
        }
        if let Some(transport) = transport {
            node["transport"] = json!({"type":transport});
        }
        let mismatch = if required == "h2" { "http/1.1" } else { "h2" };
        for value in [json!([mismatch]), json!(mismatch), json!(["h3"])] {
            node["tls"]["alpn"] = value;
            let error = convert_outbound(node.clone(), "$.node").unwrap_err();
            assert_eq!(error.path, "$.node.tls.alpn", "{kind}/{transport:?}");
        }
        for value in [
            json!([required]),
            json!(required),
            json!(["h2", "http/1.1"]),
        ] {
            node["tls"]["alpn"] = value.clone();
            let converted = convert_outbound(node.clone(), "$.node").unwrap();
            assert_eq!(
                converted["client_chains"][0]["chain"][0]["protocol"]["alpn_protocols"],
                if value.is_string() {
                    json!([value])
                } else {
                    value
                },
            );
        }
        for malformed in [json!(null), json!(true), json!(["h2", false]), json!([""])] {
            node["tls"]["alpn"] = malformed;
            let error = convert_outbound(node.clone(), "$.node").unwrap_err();
            assert_eq!(error.path, "$.node.tls.alpn");
        }
    }
}

#[test]
fn http_proxy_version_fallback_and_timers_reach_runtime_options() {
    let original = json!({"type":"http","tag":"proxy","server":"proxy.test","server_port":443,
        "tls":{"enabled":true}});
    for (version, tls, h1_option, expected) in [
        (0, true, None, "h2"),
        (0, false, None, "h1"),
        (0, true, Some("path"), "h1"),
        (0, true, Some("headers"), "h1"),
        (1, true, None, "h1"),
        (2, true, None, "h2"),
        (2, false, None, "h2"),
    ] {
        for disabled in [false, true] {
            let mut node = original.clone();
            node["version"] = version.into();
            node["disable_version_fallback"] = disabled.into();
            node["tls"]["enabled"] = tls.into();
            if let Some(key) = h1_option {
                node[key] = if key == "path" {
                    json!("/tunnel")
                } else {
                    json!({"Host":""})
                };
            }
            if expected == "h2" {
                node["idle_timeout"] = "1m30.5s".into();
                node["ping_timeout"] = "250us".into();
            }
            let result = convert_outbound(node, "$.node").unwrap();
            let outer = &result["client_chains"][0]["chain"][0]["protocol"];
            let http = if tls { &outer["protocol"] } else { outer };
            assert_eq!(http["http_version"], expected);
            let fallback = expected == "h2" && tls && !disabled;
            assert_eq!(http["settings"]["alpn_fallback"], fallback);
            if expected == "h2" {
                assert_eq!(http["settings"]["idle_timeout"], "1m30.5s");
                assert_eq!(http["settings"]["ping_timeout"], "250us");
                if tls {
                    assert_eq!(
                        outer["alpn_protocols"],
                        if fallback {
                            json!(["h2", "http/1.1"])
                        } else {
                            json!(["h2"])
                        }
                    );
                }
            }
        }
    }
    for (key, value) in [
        ("version", json!("2")),
        ("version", json!(3)),
        ("idle_timeout", json!("-1s")),
        ("ping_timeout", json!("0.1ns")),
    ] {
        let mut node = original.clone();
        node[key] = value;
        assert_eq!(
            convert_outbound(node, "$.node").unwrap_err().path,
            format!("$.node.{key}")
        );
    }
    for key in ["idle_timeout", "ping_timeout"] {
        let mut node = original.clone();
        node["version"] = 1.into();
        node[key] = "1ns".into();
        assert_eq!(
            convert_outbound(node.clone(), "$.node").unwrap_err().path,
            format!("$.node.{key}")
        );
        node[key] = "0s".into();
        convert_outbound(node, "$.node").unwrap();
    }
    for (key, value) in [("path", json!("/tunnel")), ("headers", json!({"hOSt":""}))] {
        let mut node = original.clone();
        node["version"] = 2.into();
        node[key] = value;
        assert_eq!(
            convert_outbound(node, "$.node").unwrap_err().path,
            format!("$.node.{key}")
        );
    }
}
