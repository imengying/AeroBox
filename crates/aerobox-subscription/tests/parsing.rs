use aerobox_subscription::{
    parse, parse_tolerant, parse_with_skips, skipped_summary, uri, validate_outbound,
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};
use serde_json::{Value, json};

fn parse_default(body: &str) -> anyhow::Result<Vec<Value>> {
    parse(body, validate_outbound)
}

fn parse_skips(body: &str) -> anyhow::Result<(Vec<Value>, Vec<String>)> {
    parse_with_skips(body, validate_outbound)
}

#[test]
fn clash_http_and_h2_keep_host_path_and_headers() {
    let nodes = parse_default(
        r#"
proxies:
  - name: h2
    type: vless
    server: example.com
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
    tls: true
    network: h2
    h2-opts:
      host: [front.example.com, alternate.example.com]
      path: /secret
  - name: http
    type: vmess
    server: example.com
    port: 80
    uuid: 00000000-0000-4000-8000-000000000001
    network: http
    http-opts:
      method: POST
      path: [/video]
      headers:
        hOsT: [front.example.com]
        X-Token: [fixture]
        User-Agent: AeroBox-test
"#,
    )
    .unwrap();
    assert_eq!(
        nodes[0]["transport"],
        json!({"type":"http","host":["front.example.com","alternate.example.com"],"path":"/secret"})
    );
    assert_eq!(
        nodes[1]["transport"],
        json!({"type":"http","host":"front.example.com","path":"/video","method":"POST","headers":{"X-Token":["fixture"],"User-Agent":"AeroBox-test"}})
    );
}

#[test]
fn unsupported_plugins_are_rejected_without_losing_other_nodes() {
    let source = json!({"proxies":[
        {"name":"plugin","type":"ss","server":"127.0.0.1","port":443,"cipher":"aes-128-gcm","password":"fixture-secret","plugin":"unknown-plugin","plugin-opts":{"mode":"http"}},
        {"name":"plain","type":"ss","server":"127.0.0.1","port":443,"cipher":"aes-128-gcm","password":"fixture-secret"}
    ]});
    assert!(parse_default(&source.to_string()).is_err());
    let (nodes, skipped) = parse_skips(&source.to_string()).unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0]["tag"], "plain");
    assert_eq!(skipped.len(), 1);
    assert!(skipped[0].contains("plugin"));
}

#[test]
fn formats_including_single_json_sip008_and_base64_wrapped_clash() {
    let clash_yaml = "proxies:\n- name: test\n  type: ss\n  server: example.com\n  port: 443\n  cipher: aes-128-gcm\n  password: secret";
    let sip008 = r#"{"version":1,"servers":[{"remarks":"sip","server":"example.com","server_port":8388,"method":"aes-128-gcm","password":"secret"}]}"#;
    let single_json = r#"{"type":"socks","tag":"single","server":"127.0.0.1","server_port":1080}"#;
    for text in [
        r#"{"outbounds":[{"type":"socks","tag":"local","server":"127.0.0.1","server_port":1080},{"type":"direct","tag":"direct"}]}"#.to_owned(),
        clash_yaml.to_owned(),
        STANDARD.encode(clash_yaml),
        sip008.to_owned(),
        STANDARD.encode(sip008),
        single_json.to_owned(),
        STANDARD.encode(single_json),
        "vless://00000000-0000-4000-8000-000000000001@example.com:443?security=tls&sni=example.com#demo".to_owned(),
    ] {
        assert_eq!(parse_default(&text).unwrap().len(), 1, "failed on {text}");
    }
}

#[test]
fn base64_and_auth() {
    let link = format!(
        "ss://{}@example.com:443#node",
        STANDARD_NO_PAD.encode("aes-128-gcm:p:a:ss")
    );
    let p = parse_default(&STANDARD.encode(link)).unwrap();
    assert_eq!(p[0]["password"], "p:a:ss");
}

#[test]
fn rejects_bad_nodes_and_explicit_detours() {
    assert!(parse_default("fake://x@host:1").is_err());
    assert!(parse_default(r#"[{"type":"direct","tag":"a"},{"type":"direct","tag":"a"}]"#).is_err());
    assert!(
        parse_default("vless://00000000-0000-4000-8000-000000000001@example.com:443?detour=other")
            .is_err()
    );
    assert!(
        parse_default(
            &json!({"proxies":[{"name":"a","type":"vless","server":"example.com","port":443,"uuid":"00000000-0000-4000-8000-000000000001","detour":"other"}]}).to_string()
        )
        .is_err()
    );
    assert!(
        parse_default(
            &json!({"type":"vless","tag":"a","server":"example.com","server_port":443,"uuid":"00000000-0000-4000-8000-000000000001","detour":"other"}).to_string()
        )
        .is_err()
    );
    // Empty detour is accepted cleanly.
    assert_eq!(
        parse_default(
            &json!({"type":"vless","tag":"a","server":"example.com","server_port":443,"uuid":"00000000-0000-4000-8000-000000000001","detour":""}).to_string()
        )
        .unwrap()
        .len(),
        1
    );
}

#[test]
fn anytls_and_naive_links_preserve_protocol_settings() {
    let anytls = uri("anytls://secret@example.com:443?sni=example.com#A").unwrap();
    assert_eq!(anytls["type"], "anytls");
    assert_eq!(anytls["password"], "secret");
    assert_eq!(anytls["tls"]["server_name"], "example.com");

    let h2 = uri("naive+https://user:pass@example.com:443?sni=example.com#N").unwrap();
    assert_eq!(h2["type"], "naive");
    assert_eq!(h2["username"], "user");
    assert_eq!(h2["password"], "pass");
    assert!(h2.get("quic").is_none());

    let h3 = uri("naive+quic://user:pass@example.com:443?congestion_control=bbr#N").unwrap();
    assert_eq!(h3["quic"], true);
    assert_eq!(h3["quic_congestion_control"], "bbr");
}

#[test]
fn hysteria2_authority_port_hopping_and_byte_rate_units() {
    let node = uri("hy2://secret@[2001:db8::1]:443,35601-41308?sni=example.com#Hop").unwrap();
    assert_eq!(node["server"], "2001:db8::1");
    assert_eq!(node["server_port"], 443);
    assert_eq!(node["server_ports"], json!(["443", "35601:41308"]));
    validate_outbound(&node).unwrap();

    for invalid in [
        "hy2://secret@example.com:8443-443",
        "hy2://secret@example.com:443,0",
        "hy2://secret@example.com:443,65536",
    ] {
        assert!(uri(invalid).is_err(), "accepted {invalid}");
    }

    let clash = json!({"proxies":[{
        "name": "hy2-rates",
        "type": "hysteria2",
        "server": "example.com",
        "port": 443,
        "password": "secret",
        "up": "30 Mbps",
        "down": "2 MBps"
    }]});
    let nodes = parse_default(&clash.to_string()).unwrap();
    assert_eq!(nodes[0]["up_mbps"], 30.0);
    assert_eq!(nodes[0]["down_mbps"], 16.0);
}

#[test]
fn clash_anytls_naive_smux_brutal_and_xhttp_convert() {
    let source = json!({"proxies":[
        {"name":"any","type":"anytls","server":"a.example.com","port":443,"password":"p","sni":"a.example.com"},
        {"name":"n2","type":"naive","server":"n.example.com","port":443,"username":"u","password":"p","sni":"n.example.com","extra-headers":{"X-Test":["one","two"]}},
        {"name":"n3","type":"naive+quic","server":"n.example.com","port":443,"username":"u","password":"p","congestion-controller":"bbr"},
        {"name":"v","type":"vless","server":"v.example.com","port":443,"uuid":"00000000-0000-4000-8000-000000000001","network":"h2","tls":true,"h2-opts":{"host":"v.example.com","path":"/h2"},"packet-encoding":"xudp","smux":{"enabled":true,"protocol":"yamux","brutal-opts":{"enabled":true,"up":10,"down":20}}},
        {"name":"x","type":"vless","server":"x.example.com","port":443,"uuid":"00000000-0000-4000-8000-000000000001","network":"xhttp","tls":true,"xhttp-opts":{"path":"/x","host":"cdn.example","mode":"packet-up","http-version":"h2","x-padding-bytes":"100-500","no-grpc-header":true}}
    ]});
    let nodes = parse_default(&source.to_string()).unwrap();
    assert_eq!(nodes[0]["type"], "anytls");
    assert_eq!(nodes[1]["extra_headers"], json!({"X-Test":["one","two"]}));
    assert_eq!(nodes[2]["quic"], true);
    assert_eq!(nodes[2]["congestion_control"], "bbr");
    assert_eq!(nodes[3]["packet_encoding"], "xudp");
    assert_eq!(nodes[3]["multiplex"]["brutal"]["up_mbps"], 10);
    assert_eq!(nodes[3]["multiplex"]["brutal"]["down_mbps"], 20);
    assert_eq!(nodes[4]["transport"]["type"], "xhttp");
    assert_eq!(nodes[4]["transport"]["http_version"], "h2");
}

#[test]
fn parse_tolerant_preserves_duplicate_tags_and_handles_empty_or_all_invalid() {
    let body = [
        "ss://YWVzLTEyOC1nY206c2VjcmV0@example.com:8388#Same",
        "ss://YWVzLTEyOC1nY206c2VjcmV0@example.com:8388#Same",
        "ssh://user:pass@example.com:22#SSH",
    ]
    .join("\n");
    let outcome = parse_tolerant(&body, validate_outbound).unwrap();
    assert_eq!(outcome.nodes.len(), 2);
    assert_eq!(outcome.nodes[0]["tag"], "Same");
    assert_eq!(outcome.nodes[1]["tag"], "Same");
    assert_eq!(outcome.skipped.len(), 1);

    let (linux_nodes, linux_skipped) = parse_skips(&body).unwrap();
    assert_eq!(linux_nodes[0]["tag"], "Same");
    assert_eq!(linux_nodes[1]["tag"], "Same (2)");
    assert_eq!(linux_skipped.len(), 1);

    let empty = parse_tolerant("   \n  ", validate_outbound).unwrap();
    assert!(empty.nodes.is_empty() && empty.skipped.is_empty());

    let all_bad = parse_tolerant("ssh://user:pass@example.com:22#SSH", validate_outbound).unwrap();
    assert!(all_bad.nodes.is_empty());
    assert_eq!(all_bad.skipped.len(), 1);

    let err = parse_skips("ssh://user:pass@example.com:22#SSH\nssh://b@c:22#D")
        .unwrap_err()
        .to_string();
    assert!(err.contains("跳过 2 个"), "{err}");
    assert!(skipped_summary(&["节点「a」：bad".into()]).contains("跳过 1 个节点"));
}

#[test]
fn tsubasa_uri_clash_and_json_roundtrip_and_validate() {
    let link = "tsubasa://my%3Apass@example.com:8443?obfs=1&obfs-mode=plain&fec=true&paths=4&pq=0#Tsubasa%20Demo";
    let from_uri = parse_default(link).unwrap();
    assert_eq!(from_uri.len(), 1);
    assert_eq!(from_uri[0]["type"], "tsubasa");
    assert_eq!(from_uri[0]["tag"], "Tsubasa Demo");
    assert_eq!(from_uri[0]["password"], "my:pass");
    assert_eq!(from_uri[0]["obfs"], true);
    assert_eq!(from_uri[0]["obfs_mode"], "plain");
    assert_eq!(from_uri[0]["fec"], true);
    assert_eq!(from_uri[0]["paths"], 4);
    assert_eq!(from_uri[0]["pq"], false);

    let quic_link = "tsubasa://secret@example.com:443?look=quic&sni=www.bing.com&hop=10m&paths=2#Tsubasa%20QUIC";
    let from_quic = parse_default(quic_link).unwrap();
    assert_eq!(from_quic[0]["look"], "quic");
    assert_eq!(from_quic[0]["sni"], "www.bing.com");
    assert_eq!(from_quic[0]["hop"], "10m");

    // Official `tsubasa -link HOST` v310 share-link syntax (`?obfs=tls`, `?obfs=none`, `?transport=udp`).
    let official_tls = parse_default("tsubasa://secret@example.com:443?obfs=tls#Main").unwrap();
    assert_eq!(official_tls[0]["tag"], "Main");
    assert_eq!(official_tls[0]["obfs"], true);
    assert_eq!(official_tls[0]["obfs_mode"], "tls");

    let official_none =
        parse_default("tsubasa://secret@example.com:443?transport=udp&obfs=none#Plain").unwrap();
    assert_eq!(official_none[0]["obfs"], false);

    let official_quic = parse_default(
        "tsubasa://secret@example.com:443?transport=udp&look=quic&sni=www.bing.com#QUIC",
    )
    .unwrap();
    assert_eq!(official_quic[0]["look"], "quic");
    assert_eq!(official_quic[0]["sni"], "www.bing.com");

    assert!(parse_default("tsubasa://secret@example.com:443?paths=17#BadPaths").is_err());
    assert!(parse_default("tsubasa://secret@example.com:443?look=quic&obfs=1#BadCombo").is_err());
    assert!(
        parse_default(
            "tsubasa://secret@example.com:443?look=quic&obfs=tls&sni=www.bing.com#BadCombo2"
        )
        .is_err()
    );
    assert!(
        parse_default("tsubasa://secret@example.com:443?transport=tcp#UnsupportedTcp").is_err()
    );
    assert!(
        parse_default("tsubasa://secret@example.com:443?transport=faketcp#UnsupportedFakeTcp")
            .is_err()
    );
    assert!(
        parse_default("tsubasa://secret@example.com:443?via=relaypass#UnsupportedVia").is_err()
    );
    assert!(parse_default("tsubasa://secret@example.com:443?security=tls#BadTls").is_err());
}

#[test]
fn tsubasa_addresses_match_across_imports_and_runtime() {
    use aerobox_config::{convert_outbound, flat_node::canonical_outbound_to_flat};

    let addresses = json!(["192.0.2.1", "2001:db8::2", "[2001:db8::1]:8443"]);
    let text = "192.0.2.1,2001:db8::2,[2001:db8::1]:8443";
    let clash = json!({"proxies":[{
        "name":"test","type":"tsubasa","server":"example.com","port":443,
        "password":"secret","paths":3,"also":[" 192.0.2.1 ","2001:db8::2","[2001:db8::1]:8443"]
    }]});
    let canonical = json!([{
        "tag":"test","type":"tsubasa","server":"example.com","server_port":443,
        "password":"secret","paths":3,"also":addresses
    }]);
    for source in [
        format!("tsubasa://secret@example.com:443?paths=3&also={text}#test"),
        clash.to_string(),
        canonical.to_string(),
    ] {
        let nodes = parse_default(&source).unwrap();
        let flat = canonical_outbound_to_flat(&nodes[0]).unwrap();
        assert_eq!(flat.tsubasa_also.as_deref(), Some(text));
        let runtime = convert_outbound(nodes.into_iter().next().unwrap(), "test").unwrap();
        assert_eq!(
            runtime["client_chains"][0]["chain"][0]["protocol"]["also"],
            addresses
        );
    }

    for bad in [
        json!(["192.0.2.1", 3]),
        json!(false),
        json!([""]),
        json!("192.0.2.1,,::1"),
        json!("[::1]:0"),
    ] {
        let mut clash = clash.clone();
        clash["proxies"][0]["also"] = bad.clone();
        assert!(
            parse_default(&clash.to_string()).is_err(),
            "Clash accepted {bad}"
        );
        let mut node = canonical[0].clone();
        node["also"] = bad.clone();
        assert_eq!(
            canonical_outbound_to_flat(&node).unwrap_err(),
            "invalid_node_option:also"
        );
        assert_eq!(
            convert_outbound(node, "test").unwrap_err().path,
            "test.also"
        );
        if let Some(s) = bad.as_str() {
            assert!(uri(&format!("tsubasa://secret@example.com:443?also={s}")).is_err());
        }
    }
}

#[test]
fn unsupported_protocols_and_plugins_are_rejected() {
    for link in [
        "shadowtls://p@example.com:443?version=3#ST",
        "snell://p@example.com:443?version=6#S",
        "ssh://user:pass@example.com:22#S",
        "hysteria://secret@example.com:443#H",
        "wireguard://key@example.com:51820?publickey=x&address=10.0.0.2%2F32#W",
    ] {
        assert!(uri(link).is_err(), "accepted {link}");
    }
    for plugin in ["shadow-tls", "obfs-local", "v2ray-plugin", "unknown-plugin"] {
        let link = format!(
            "ss://YWVzLTEyOC1nY206c2VjcmV0@example.com:443?plugin={plugin}%3Bhost%3Dfront.example%3Bpassword%3Dsecret%3Bversion%3D3#plugin"
        );
        assert!(uri(&link).unwrap_err().to_string().contains("plugin"));
    }
}

#[test]
fn xhttp_uri_preserves_http_version_and_extra_options() {
    let link = "vless://00000000-0000-4000-8000-000000000001@example.com:443?security=tls&type=xhttp&path=%2Fxhttp&host=cdn.example&mode=packet-up&http_version=h2&extra=%7B%22headers%22%3A%7B%22X-Token%22%3A%22secret%22%7D%2C%22xPaddingBytes%22%3A%22100-500%22%2C%22noGRPCHeader%22%3Atrue%7D#X";
    let nodes = parse_default(link).unwrap();
    let t = &nodes[0]["transport"];
    assert_eq!(t["type"], "xhttp");
    assert_eq!(t["path"], "/xhttp");
    assert_eq!(t["host"], "cdn.example");
    assert_eq!(t["mode"], "packet-up");
    assert_eq!(t["http_version"], "h2");
    assert_eq!(t["headers"]["X-Token"], "secret");
    assert_eq!(t["x_padding_bytes"], "100-500");
    assert_eq!(t["no_grpc_header"], true);
}

#[test]
fn metadata_headers_comments_redirects_and_local_path_stripping() {
    use aerobox_subscription::{metadata, strip_untrusted_local_paths};

    let title = STANDARD.encode("订阅标题");
    let source = format!(
        "# profile-title: comment\n# unknown: keep\nnode\n{}# profile-title: late",
        "\n".repeat(8)
    );
    let headers = vec![
        ("PROFILE-TITLE".into(), format!("BASE64:{title}")),
        (
            "Content-Disposition".into(),
            "attachment; filename=fallback.yaml".into(),
        ),
        (
            "subscription-userinfo".into(),
            format!(
                "upload={}; download={}; total=100; expire=1800000000",
                u64::MAX,
                u64::MAX
            ),
        ),
    ];
    let meta = metadata::parse_metadata(&source, Some("https://example.com/source.yaml"), &headers);
    assert_eq!(meta.profile_title.as_deref(), Some("订阅标题"));
    assert!(!meta.sanitized_content.contains("profile-title: comment"));
    assert!(meta.sanitized_content.contains("# unknown: keep"));
    assert!(meta.sanitized_content.ends_with("# profile-title: late"));
    let info = meta.user_info.unwrap();
    assert_eq!(info.remaining_bytes(), Some(0));
    assert_eq!(info.expire_timestamp_ms, Some(1_800_000_000_000));
    assert_eq!(info.expire_timestamp_secs, Some(1_800_000_000));

    // Same-origin HTTPS redirect accepted; cross-origin or downgrade rejected.
    let same = metadata::parse_metadata(
        "node",
        Some("https://example.com/v1"),
        &[(
            "moved-permanently-to".into(),
            "https://example.com/v2".into(),
        )],
    );
    assert_eq!(
        same.canonical_url.as_deref(),
        Some("https://example.com/v2")
    );
    let cross = metadata::parse_metadata(
        "node",
        Some("https://example.com/v1"),
        &[(
            "moved-permanently-to".into(),
            "https://evil.example/v2".into(),
        )],
    );
    assert_eq!(cross.canonical_url, None);

    // Untrusted local paths are stripped cleanly including v2ray-plugin cert=.
    let mut node = json!({
        "type": "shadowsocks",
        "plugin": "v2ray-plugin",
        "plugin_opts": "tls;host=example.com;cert=/etc/passwd;path=/ws\\;x",
        "tls": {
            "enabled": true,
            "certificate_path": "/etc/ca.pem",
            "client_certificate_path": "/etc/client.pem",
            "client_key_path": "/etc/client.key",
            "ech": {"enabled": true, "config_path": "/etc/ech.pem"}
        }
    });
    strip_untrusted_local_paths(&mut node);
    assert_eq!(node["plugin_opts"], "tls;host=example.com;path=/ws\\;x");
    assert!(node["tls"].get("certificate_path").is_none());
    assert!(node["tls"].get("client_certificate_path").is_none());
    assert!(node["tls"].get("client_key_path").is_none());
    assert!(node["tls"]["ech"].get("config_path").is_none());
}
