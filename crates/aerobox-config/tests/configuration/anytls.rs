use aerobox_config::convert_outbound;
use serde_json::json;

#[test]
fn session_pool_options_reach_anytls_inside_tls() {
    let node = json!({
        "type":"anytls", "tag":"proxy", "server":"proxy.test", "server_port":443,
        "password":"fixture", "tls":{"enabled":true},
        "idle_session_check_interval":"15s", "idle_session_timeout":"2m", "min_idle_session":0,
        "disable_reuse":true, "client_metadata":"AeroBox/测试=1"
    });
    let converted = convert_outbound(node, "$.outbounds[0]").unwrap();
    let protocol = &converted["client_chains"][0]["chain"][0]["protocol"]["protocol"];
    assert_eq!(protocol["type"], "anytls");
    assert_eq!(protocol["idle_session_check_interval_secs"], 15);
    assert_eq!(protocol["idle_session_timeout_secs"], 120);
    assert_eq!(protocol["min_idle_session"], 0);
    assert_eq!(protocol["disable_reuse"], true);
    assert_eq!(protocol["client_metadata"], "AeroBox/测试=1");
}

#[test]
fn invalid_pool_values_do_not_fall_back_to_another_interval() {
    let original = json!({"type":"anytls", "tag":"proxy", "server":"proxy.test", "server_port":443,
        "password":"fixture", "tls":{"enabled":true}});
    for duration in ["0s", "5s", "1500ms", "4294967296s"] {
        let mut node = original.clone();
        node["idle_session_timeout"] = duration.into();
        assert_eq!(
            convert_outbound(node, "$.node").unwrap_err().path,
            "$.node.idle_session_timeout"
        );
    }
    for count in [json!(-1), json!(0.5), json!(2147483648u64)] {
        let mut node = original.clone();
        node["min_idle_session"] = count;
        assert_eq!(
            convert_outbound(node, "$.node").unwrap_err().path,
            "$.node.min_idle_session"
        );
    }
    for metadata in [
        json!(1),
        json!("a\nb=c"),
        json!("a\rb"),
        json!("x".repeat(65_480)),
    ] {
        let mut node = original.clone();
        node["client_metadata"] = metadata;
        assert_eq!(
            convert_outbound(node, "$.node").unwrap_err().path,
            "$.node.client_metadata"
        );
    }
}
