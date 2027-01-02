//! TLS, REALITY, ECH, and uTLS outbound object builders for [`FlatNode`].

use super::{put_bool, put_non_blank, put_string_or_array, uses_quic_transport};
use crate::flat_node::{FlatNode, non_blank, normalize_tls_fingerprint};
use serde_json::{Map, Value, json};

pub(super) fn has_tls_options(node: &FlatNode) -> bool {
    match node.node_type.as_str() {
        "SHADOWSOCKS" | "SHADOWSOCKS_2022" | "SOCKS" | "TSUBASA" => false,
        "VMESS" | "HTTP" => node.tls,
        "VLESS" => node.tls || non_blank(node.public_key.as_deref()).is_some(),
        _ => true,
    }
}

pub(super) fn effective_tls_fingerprint(node: &FlatNode) -> Option<String> {
    if let Some(fp) = node.fingerprint.as_deref() {
        return non_blank(Some(fp)).map(normalize_tls_fingerprint);
    }
    if has_tls_options(node) && !uses_quic_transport(node) && node.node_type != "NAIVE" {
        Some("firefox".into())
    } else {
        None
    }
}

pub(super) fn build_naive_tls_object(node: &FlatNode) -> Value {
    let mut tls = Map::new();
    tls.insert("enabled".into(), json!(true));
    put_non_blank(&mut tls, "server_name", node.sni.as_deref());
    apply_common_tls_fields(&mut tls, node);
    if let Some(ech) = build_ech_object(node) {
        tls.insert("ech".into(), ech);
    }
    Value::Object(tls)
}

pub(super) fn build_tls_object(node: &FlatNode, include_reality: bool) -> Value {
    let mut tls = Map::new();
    tls.insert("enabled".into(), json!(true));
    let sni_to_use =
        non_blank(node.sni.as_deref()).or_else(|| include_reality.then_some(node.server.as_str()));
    if let Some(sni) = sni_to_use {
        tls.insert("server_name".into(), json!(sni));
    }
    apply_common_tls_fields(&mut tls, node);
    if include_reality && let Some(pk) = non_blank(node.public_key.as_deref()) {
        let mut reality = Map::new();
        reality.insert("enabled".into(), json!(true));
        reality.insert("public_key".into(), json!(pk));
        put_non_blank(&mut reality, "short_id", node.short_id.as_deref());
        put_non_blank(
            &mut reality,
            "mldsa65_verify",
            node.mldsa65_verify.as_deref(),
        );
        tls.insert("reality".into(), Value::Object(reality));
    }
    if let Some(ech) = build_ech_object(node) {
        tls.insert("ech".into(), ech);
    }
    Value::Object(tls)
}

fn build_ech_object(node: &FlatNode) -> Option<Value> {
    if node.ech_enabled == Some(false) {
        return Some(json!({"enabled": false}));
    }
    let config = node
        .ech_config
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let config_path = node
        .ech_config_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let query_server_name = node
        .ech_query_server_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if node.ech_enabled.is_none()
        && config.is_none()
        && config_path.is_none()
        && query_server_name.is_none()
    {
        return None;
    }
    let mut ech = Map::new();
    ech.insert("enabled".into(), json!(node.ech_enabled.unwrap_or(true)));
    if let Some(v) = config {
        ech.insert("config".into(), json!(v));
    }
    if let Some(v) = config_path {
        ech.insert("config_path".into(), json!(v));
    }
    if let Some(v) = query_server_name {
        ech.insert("query_server_name".into(), json!(v));
    }
    Some(Value::Object(ech))
}

fn apply_common_tls_fields(tls: &mut Map<String, Value>, node: &FlatNode) {
    put_bool(tls, "disable_sni", node.tls_disable_sni);
    put_non_blank(
        tls,
        "handshake_timeout",
        node.tls_handshake_timeout.as_deref(),
    );
    if node.allow_insecure {
        tls.insert("insecure".into(), json!(true));
    }
    put_non_blank(tls, "min_version", node.tls_min_version.as_deref());
    put_non_blank(tls, "max_version", node.tls_max_version.as_deref());
    put_string_or_array(tls, "cipher_suites", node.tls_cipher_suites.as_deref());
    put_string_or_array(
        tls,
        "curve_preferences",
        node.tls_curve_preferences.as_deref(),
    );
    put_credential(
        tls,
        "certificate",
        node.tls_certificate.as_deref(),
        node.tls_certificate_path.as_deref(),
    );
    put_string_or_array(
        tls,
        "certificate_sha256",
        node.tls_certificate_sha256.as_deref(),
    );
    put_string_or_array(
        tls,
        "certificate_chain_sha256",
        node.tls_certificate_chain_sha256.as_deref(),
    );
    put_string_or_array(
        tls,
        "certificate_public_key_sha256",
        node.tls_certificate_public_key_sha256.as_deref(),
    );
    put_credential(
        tls,
        "client_certificate",
        node.tls_client_certificate.as_deref(),
        node.tls_client_certificate_path.as_deref(),
    );
    put_credential(
        tls,
        "client_key",
        node.tls_client_key.as_deref(),
        node.tls_client_key_path.as_deref(),
    );
    put_bool(tls, "fragment", node.tls_fragment);
    put_non_blank(
        tls,
        "fragment_fallback_delay",
        node.tls_fragment_fallback_delay.as_deref(),
    );
    put_bool(tls, "record_fragment", node.tls_record_fragment);
    put_bool(tls, "kernel_tx", node.tls_kernel_tx);
    put_bool(tls, "kernel_rx", node.tls_kernel_rx);

    if let Some(alpn) = non_blank(node.alpn.as_deref()) {
        let items: Vec<Value> = alpn
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| json!(s))
            .collect();
        if !items.is_empty() {
            tls.insert("alpn".into(), Value::Array(items));
        }
    }

    let supports_browser_tls =
        has_tls_options(node) && !uses_quic_transport(node) && node.node_type != "NAIVE";
    if let Some(fp) = effective_tls_fingerprint(node) {
        tls.insert("utls".into(), json!({"enabled": true, "fingerprint": fp}));
    } else if supports_browser_tls && node.fingerprint.is_some() {
        tls.insert("utls".into(), json!({"enabled": false}));
    }
}

fn put_credential(
    tls: &mut Map<String, Value>,
    key: &str,
    inline: Option<&str>,
    path: Option<&str>,
) {
    if let Some(v) = non_blank(inline) {
        tls.insert(key.into(), json!(v));
    } else if let Some(p) = non_blank(path) {
        tls.insert(format!("{key}_path"), json!(p));
    }
}
