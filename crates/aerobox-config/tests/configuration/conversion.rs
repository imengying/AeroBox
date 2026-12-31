use aerobox_config::{convert_outbound, normalize_json};
use serde_json::{Value, json};
const UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
fn node(kind: &str) -> Value {
    let mut node = json!({"type":kind,"tag":"proxy","server":"127.0.0.1","server_port":443});
    match kind {
        "shadowsocks" => {
            node["method"] = "aes-128-gcm".into();
            node["password"] = "test-only".into();
        }
        "vmess" | "vless" => node["uuid"] = UUID.into(),
        "trojan" | "anytls" | "hysteria2" | "tuic" => node["password"] = "test-only".into(),
        _ => {}
    }
    if kind == "tuic" {
        node["uuid"] = UUID.into();
    }
    if ["trojan", "anytls", "hysteria2", "tuic", "naive"].contains(&kind) {
        node["tls"] = json!({"enabled":true,"server_name":"test.example"});
    }
    node
}
#[test]
fn all_android_protocol_families_convert() {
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
        let converted = convert_outbound(node(kind), "$.node").unwrap();
        assert_eq!(converted["client_group"], "proxy");
        let client = &converted["client_chains"][0]["chain"][0];
        assert_eq!(client["address"], "127.0.0.1:443");
        let mut protocol = &client["protocol"];
        if protocol["type"] == "tls" {
            protocol = &protocol["protocol"];
        }
        assert_eq!(
            protocol["type"],
            if kind == "naive" { "naiveproxy" } else { kind }
        );
    }
    let mut ss2022 = node("shadowsocks");
    ss2022["method"] = "2022-blake3-aes-128-gcm".into();
    ss2022["password"] = "AAAAAAAAAAAAAAAAAAAAAA==".into();
    let converted = convert_outbound(ss2022, "$.node").unwrap();
    assert_eq!(
        converted["client_chains"][0]["chain"][0]["protocol"]["cipher"],
        "2022-blake3-aes-128-gcm"
    );
}
#[test]
fn security_and_transport_options_cannot_be_silently_ignored() {
    for change in [
        json!({"tls":{"enabled":true,"insecure":false,"unrecognized_security_flag":true}}),
        json!({"transport":{"type":"grpc","typo":true}}),
        json!({"multiplex":{"enabled":true,"typo":true}}),
    ] {
        let mut value = node("vmess");
        value
            .as_object_mut()
            .unwrap()
            .extend(change.as_object().unwrap().clone());
        let error = convert_outbound(value, "$.outbounds[3]").unwrap_err();
        assert!(error.path.starts_with("$.outbounds[3]."));
        assert!(!error.to_string().contains(UUID));
    }
}
#[test]
fn vision_and_transport_layers_preserve_order() {
    let mut vless = node("vless");
    vless["flow"] = "xtls-rprx-vision".into();
    vless["tls"] = json!({"enabled":true,"server_name":"example.org","reality":{"enabled":true,"public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","short_id":"12345678"}});
    let result = convert_outbound(vless, "$").unwrap();
    let p = &result["client_chains"][0]["chain"][0]["protocol"];
    assert_eq!(p["type"], "reality");
    assert_eq!(p["vision"], true);
    assert_eq!(p["protocol"]["type"], "vless");
    let mut vmess = node("vmess");
    vmess["tls"] = json!({"enabled":true});
    vmess["transport"] = json!({"type":"grpc","service_name":"proxy"});
    let result = convert_outbound(vmess, "$").unwrap();
    let p = &result["client_chains"][0]["chain"][0]["protocol"];
    assert_eq!(p["type"], "tls");
    assert_eq!(p["alpn_protocols"], json!(["h2"]));
    assert_eq!(p["protocol"]["kind"], "grpc");
    assert_eq!(p["protocol"]["protocol"]["type"], "vmess");
}

#[test]
fn vision_rejects_combinations_the_runtime_cannot_execute() {
    let mut base = node("vless");
    base["flow"] = "xtls-rprx-vision".into();
    base["tls"] = json!({"enabled":true});
    for (field, value, error_field) in [
        ("tls", json!({"enabled":false}), "flow"),
        ("transport", json!({"type":"ws"}), "transport"),
        ("transport", json!({"type":"quic"}), "transport"),
        ("multiplex", json!({"enabled":true}), "multiplex"),
        ("packet_encoding", json!("none"), "packet_encoding"),
        ("packet_encoding", json!("packetaddr"), "packet_encoding"),
    ] {
        let mut input = base.clone();
        input[field] = value;
        let error = convert_outbound(input, "$.node").unwrap_err();
        assert_eq!(error.path, format!("$.node.{error_field}"));
    }
}
#[test]
fn android_document_has_explicit_fail_closed_routing() {
    // Native runtime arrays must not bypass the App's supported protocol policy.
    let native = json!([{"address":"127.0.0.1:1080","protocol":{"type":"socks"}}]);
    assert!(normalize_json(&native.to_string(), None).is_err());
    let value = json!({"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct","rules":[{"domain_suffix":["blocked.example"],"action":"reject"}]},"inbounds":[{"type":"tun","address":["172.19.0.1/28"],"device_fd":31}]});
    let output: Value =
        serde_json::from_str(&normalize_json(&value.to_string(), None).unwrap()).unwrap();
    assert_eq!(output[1]["rules"][0]["action"], "block");
    assert_eq!(output[1]["rules"][1]["client_chain"], "__aerobox_direct");
    let mut missing = value.clone();
    missing["route"].as_object_mut().unwrap().remove("final");
    assert!(normalize_json(&missing.to_string(), None).is_err());
    let mut unknown = value;
    unknown["outbounds"][0]["tcp_fast_opne"] = true.into();
    assert!(normalize_json(&unknown.to_string(), None).is_err());
}
#[test]
fn tun_fd_is_passed_as_a_borrowed_number_and_never_opened_by_conversion() {
    let value = json!({"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"},"inbounds":[{"type":"tun","mtu":9000,"dns_hijack":true}]});
    assert!(normalize_json(&value.to_string(), None).is_err());
    let mut named = value.clone();
    named["inbounds"][0]["interface_name"] = "tun0".into();
    assert!(normalize_json(&named.to_string(), None).is_err());
    let output: Value =
        serde_json::from_str(&normalize_json(&value.to_string(), Some(12345)).unwrap()).unwrap();
    assert_eq!(output[1]["device_fd"], 12345);
    assert!(normalize_json(&value.to_string(), Some(-1)).is_err());
}

#[test]
fn naive_http3_options_and_uot_remain_on_native_quic_connector() {
    let mut value = node("naive");
    value.as_object_mut().unwrap().extend(json!({"quic":true,"quic_congestion_control":"bbr","stream_receive_window":"512 KiB","quic_session_receive_window":"2 MiB","insecure_concurrency":2,"extra_headers":{"x-label":["a","b"]},"udp_over_tcp":{"enabled":true,"version":2}}).as_object().unwrap().clone());
    let converted = convert_outbound(value, "$").unwrap();
    let client = &converted["client_chains"][0]["chain"][0];
    assert_eq!(client["transport"], "quic");
    assert_eq!(client["quic_settings"]["alpn_protocols"], json!(["h3"]));
    assert_eq!(client["protocol"]["type"], "naiveproxy");
    assert_eq!(
        client["protocol"]["settings"]["stream_receive_window"],
        524288
    );
    assert_eq!(
        client["protocol"]["settings"]["session_receive_window"],
        2097152
    );
    assert_eq!(client["protocol"]["settings"]["udp_over_tcp"], 2);
}

#[test]
fn vmess_authenticated_length_and_global_padding_reach_the_runtime() {
    let mut value = node("vmess");
    value["global_padding"] = true.into();
    value["authenticated_length"] = true.into();
    let converted = convert_outbound(value, "$").unwrap();
    let protocol = &converted["client_chains"][0]["chain"][0]["protocol"];
    assert_eq!(protocol["global_padding"], true);
    assert_eq!(protocol["authenticated_length"], true);
}

#[test]
fn udp_encodings_preserve_explicit_choices_and_protocol_defaults() {
    for kind in ["vmess", "vless"] {
        for encoding in ["none", "xudp", "packetaddr"] {
            let mut value = node(kind);
            value["packet_encoding"] = encoding.into();
            let converted = convert_outbound(value, "$").unwrap();
            assert_eq!(
                converted["client_chains"][0]["chain"][0]["protocol"]["packet_encoding"],
                encoding
            );
        }
        let converted = convert_outbound(node(kind), "$").unwrap();
        assert_eq!(
            converted["client_chains"][0]["chain"][0]["protocol"]["packet_encoding"],
            if kind == "vless" { "xudp" } else { "none" }
        );
        let mut value = node(kind);
        value["packet_encoding"] = "typo".into();
        assert!(
            convert_outbound(value, "$")
                .unwrap_err()
                .path
                .ends_with(".packet_encoding")
        );
    }
}

#[test]
fn encrypted_vless_keeps_vision_inside_the_encryption_layer() {
    const KEY: &str = "mlkem768x25519plus.native.0rtt.pOCSkrZRwni5dyxWn1-puxPZBrRqtoyd-dwrRAn4ogk";
    for flow in ["", "xtls-rprx-vision"] {
        for carrier in ["plain", "tls", "reality", "websocket"] {
            let mut input = node("vless");
            input["encryption"] = KEY.into();
            input["flow"] = flow.into();
            if matches!(carrier, "tls" | "reality") {
                input["tls"] = json!({"enabled":true});
            }
            if carrier == "reality" {
                input["tls"]["reality"] = json!({"enabled":true,"public_key":"fixture"});
            } else if carrier == "websocket" {
                input["transport"] = json!({"type":"ws","path":"/encrypted"});
            }
            let result = convert_outbound(input, "$.node").unwrap();
            let mut protocol = &result["client_chains"][0]["chain"][0]["protocol"];
            if carrier != "plain" {
                assert!(protocol["vision"].is_null());
                protocol = &protocol["protocol"];
            }
            assert_eq!(protocol["encryption"], KEY);
            assert_eq!(protocol["vision"], !flow.is_empty());
        }
    }
}

#[test]
fn kernel_tls_flags_reach_only_ordinary_direct_stream_tls() {
    for (tx, rx) in [(true, false), (false, true), (true, true)] {
        for kind in ["vless", "naive"] {
            let mut input = node(kind);
            input["tls"] = json!({"enabled":true,"kernel_tx":tx,"kernel_rx":rx});
            let result = convert_outbound(input.clone(), "$.node").unwrap();
            let options = &result["client_chains"][0]["chain"][0]["protocol"]["options"];
            assert_eq!(options["kernel_tx"].as_bool().unwrap_or(false), tx);
            assert_eq!(options["kernel_rx"].as_bool().unwrap_or(false), rx);
            input["detour"] = "another-proxy".into();
            assert_eq!(
                convert_outbound(input, "$.node").unwrap_err().path,
                "$.node.detour"
            );
        }
    }
    for update in [
        json!({"tls":{"enabled":true,"kernel_tx":"true"}}),
        json!({"tls":{"enabled":true,"kernel_tx":true,"fragment":true}}),
        json!({"tls":{"enabled":true,"kernel_rx":true,"record_fragment":true}}),
        json!({"tls":{"enabled":true,"kernel_tx":true,"reality":{"enabled":true,"public_key":"fixture"}}}),
        json!({"tls":{"enabled":true,"kernel_tx":true},"flow":"xtls-rprx-vision"}),
        json!({"tls":{"enabled":true,"kernel_tx":true},"transport":{"type":"quic"}}),
    ] {
        let mut input = node("vless");
        input
            .as_object_mut()
            .unwrap()
            .extend(update.as_object().unwrap().clone());
        assert!(convert_outbound(input, "$.node").is_err());
    }
}

#[test]
fn tsubasa_client_settings_keep_node_errors_and_runtime_defaults_in_sync() {
    use aerobox_config::tsubasa::TsubasaClientConfig;

    let mut base = node("tsubasa");
    base["password"] = json!("secret");
    for (key, value, field) in [
        ("paths", json!(17), "paths"),
        ("hop", json!("29s"), "hop"),
        ("hop", json!("30.5s"), "hop"),
        ("hop", json!("24h1s"), "hop"),
        ("sni", json!("example.com"), "sni"),
    ] {
        let mut invalid = base.clone();
        invalid[key] = value;
        assert_eq!(
            convert_outbound(invalid, "n").unwrap_err().path,
            format!("n.{field}")
        );
    }
    let mut raw = serde_json::json!({"password": "secret"});
    let defaults: TsubasaClientConfig = serde_json::from_value(raw.clone()).unwrap();
    let converted = convert_outbound(base.clone(), "n").unwrap();
    let mut defaults = serde_json::to_value(defaults).unwrap();
    defaults["type"] = json!("tsubasa");
    assert_eq!(
        converted["client_chains"][0]["chain"][0]["protocol"],
        defaults
    );
    raw["also"] = json!(["127.0.0.1:0"]);
    assert!(serde_json::from_value::<TsubasaClientConfig>(raw).is_err());

    base["look"] = json!("quic");
    base["hop"] = json!("24h");
    base["also"] = json!("192.0.2.1, [2001:db8::1]:8443");
    let mut converted = convert_outbound(base.clone(), "n").unwrap();
    let mut protocol = converted["client_chains"][0]["chain"][0]["protocol"].take();
    protocol.as_object_mut().unwrap().remove("type");
    let settings: TsubasaClientConfig = serde_json::from_value(protocol).unwrap();
    settings.validate().unwrap();
    assert_eq!(settings.hop_secs, 86_400);
    assert_eq!(settings.also[0].socket_addr().port(), 0);
    assert_eq!(settings.also[1].socket_addr().port(), 8443);
    for (field, value) in [("obfs", true), ("pq", false)] {
        let mut invalid = base.clone();
        invalid[field] = json!(value);
        assert_eq!(
            convert_outbound(invalid, "n").unwrap_err().path,
            format!("n.{field}")
        );
    }
}

#[test]
fn tsubasa_outbound_conversion_sets_udp_and_rejects_invalid_options() {
    let converted = convert_outbound(
        json!({
            "type": "tsubasa",
            "tag": "ts-node",
            "server": "example.com",
            "server_port": 8443,
            "password": "secret",
            "obfs": true,
            "obfs_mode": "plain",
            "fec": true,
            "paths": 4,
            "pq": false,
            "udp_fragment": true
        }),
        "$.outbounds[0]",
    )
    .unwrap();
    let client = &converted["client_chains"][0]["chain"][0];
    assert_eq!(client["transport"], "udp");
    assert_eq!(client["protocol"]["type"], "tsubasa");
    assert_eq!(client["protocol"]["password"], "secret");
    assert_eq!(client["protocol"]["obfs"], true);
    assert_eq!(client["protocol"]["obfs_mode"], "plain");
    assert_eq!(client["protocol"]["fec"], true);
    assert_eq!(client["protocol"]["paths"], 4);
    assert_eq!(client["protocol"]["pq"], false);
    assert_eq!(client["dial_options"]["udp_fragment"], true);

    for bad in [
        json!({"type":"tsubasa","tag":"t","server":"example.com","server_port":443,"password":""}),
        json!({"type":"tsubasa","tag":"t","server":"example.com","server_port":443,"password":"p","obfs_mode":"quic"}),
        json!({"type":"tsubasa","tag":"t","server":"example.com","server_port":443,"password":"p","paths":0}),
        json!({"type":"tsubasa","tag":"t","server":"example.com","server_port":443,"password":"p","paths":17}),
        json!({"type":"tsubasa","tag":"t","server":"example.com","server_port":443,"password":"p","tls":{"enabled":true}}),
        json!({"type":"tsubasa","tag":"t","server":"example.com","server_port":443,"password":"p","transport":{"type":"ws"}}),
        json!({"type":"tsubasa","tag":"t","server":"example.com","server_port":443,"password":"p","tcp_fast_open":true}),
        json!({"type":"tsubasa","tag":"t","server":"example.com","server_port":443,"password":"p","tcp_keep_alive":"30s"}),
    ] {
        assert!(
            convert_outbound(bad.clone(), "$.outbounds[0]").is_err(),
            "accepted invalid tsubasa outbound: {bad}"
        );
    }
}
