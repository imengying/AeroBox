//! Bidirectional schema mapping between AeroBox's flat Android node DTO
//! (`ProxyNode`) and canonical sing-box outbound JSON.
//!
//! Keeping both directions in `aerobox-config` eliminates ~750 lines of
//! duplicated protocol JSON construction and parsing in Kotlin and makes the
//! Rust crate the single source of truth for outbound field mapping.

mod build;
mod parse;

pub use build::build_proxy_outbound;
pub use parse::{canonical_outbound_to_flat, parse_canonical_outbounds};

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlatNodeError {
    pub code: String,
    pub message: String,
}

impl FlatNodeError {
    pub(crate) fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

impl std::fmt::Display for FlatNodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for FlatNodeError {}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FlatNodeBatch {
    pub nodes: Vec<FlatNode>,
    pub ignored: BTreeMap<String, usize>,
}

/// Flat representation matching Android's Room `ProxyNode` columns.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FlatNode {
    #[serde(default)]
    pub name: String,
    /// Enum name matching Android `ProxyType`: SHADOWSOCKS, SHADOWSOCKS_2022,
    /// VMESS, VLESS, TROJAN, ANYTLS, HYSTERIA2, TUIC, TSUBASA, NAIVE, SOCKS, HTTP.
    #[serde(rename = "type")]
    pub node_type: String,
    pub server: String,
    pub port: i32,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub bind_interface: Option<String>,
    #[serde(default)]
    pub connect_timeout: Option<String>,
    #[serde(default)]
    pub tcp_fast_open: Option<bool>,
    #[serde(default)]
    pub tcp_multi_path: Option<bool>,
    #[serde(default)]
    pub udp_fragment: Option<bool>,
    #[serde(default)]
    pub network_strategy: Option<String>,
    #[serde(default)]
    pub network_type: Option<String>,
    #[serde(default)]
    pub fallback_network_type: Option<String>,
    #[serde(default)]
    pub fallback_delay: Option<String>,
    #[serde(default)]
    pub disable_tcp_keep_alive: Option<bool>,
    #[serde(default)]
    pub tcp_keep_alive: Option<String>,
    #[serde(default)]
    pub tcp_keep_alive_interval: Option<String>,
    #[serde(default)]
    pub uuid: Option<String>,
    #[serde(default)]
    pub global_padding: Option<bool>,
    #[serde(default)]
    pub authenticated_length: Option<bool>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub flow: Option<String>,
    #[serde(default)]
    pub vless_encryption: Option<String>,
    #[serde(default)]
    pub security: Option<String>,
    #[serde(default)]
    pub packet_encoding: Option<String>,
    #[serde(default)]
    pub transport_type: Option<String>,
    #[serde(default)]
    pub transport_host: Option<String>,
    #[serde(default)]
    pub transport_path: Option<String>,
    #[serde(default)]
    pub transport_method: Option<String>,
    #[serde(default)]
    pub transport_headers: Option<String>,
    #[serde(default)]
    pub transport_idle_timeout: Option<String>,
    #[serde(default)]
    pub transport_ping_timeout: Option<String>,
    #[serde(default)]
    pub grpc_permit_without_stream: Option<bool>,
    #[serde(default)]
    pub transport_service_name: Option<String>,
    #[serde(default)]
    pub ws_max_early_data: Option<i32>,
    #[serde(default)]
    pub ws_early_data_header_name: Option<String>,
    #[serde(default)]
    pub xhttp_mode: Option<String>,
    #[serde(default)]
    pub xhttp_http_version: Option<String>,
    #[serde(default)]
    pub xhttp_extra: Option<String>,
    #[serde(default)]
    pub tls: bool,
    #[serde(default)]
    pub sni: Option<String>,
    #[serde(default)]
    pub alpn: Option<String>,
    #[serde(default)]
    pub allow_insecure: bool,
    #[serde(default)]
    pub tls_disable_sni: Option<bool>,
    #[serde(default)]
    pub tls_handshake_timeout: Option<String>,
    #[serde(default)]
    pub tls_min_version: Option<String>,
    #[serde(default)]
    pub tls_max_version: Option<String>,
    #[serde(default)]
    pub tls_cipher_suites: Option<String>,
    #[serde(default)]
    pub tls_curve_preferences: Option<String>,
    #[serde(default)]
    pub tls_certificate: Option<String>,
    #[serde(default)]
    pub tls_certificate_path: Option<String>,
    #[serde(default)]
    pub tls_certificate_sha256: Option<String>,
    #[serde(default)]
    pub tls_certificate_chain_sha256: Option<String>,
    #[serde(default)]
    pub tls_certificate_public_key_sha256: Option<String>,
    #[serde(default)]
    pub tls_client_certificate: Option<String>,
    #[serde(default)]
    pub tls_client_certificate_path: Option<String>,
    #[serde(default)]
    pub tls_client_key: Option<String>,
    #[serde(default)]
    pub tls_client_key_path: Option<String>,
    #[serde(default)]
    pub tls_fragment: Option<bool>,
    #[serde(default)]
    pub tls_fragment_fallback_delay: Option<String>,
    #[serde(default)]
    pub tls_record_fragment: Option<bool>,
    #[serde(default)]
    pub tls_kernel_tx: Option<bool>,
    #[serde(default)]
    pub tls_kernel_rx: Option<bool>,
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub public_key: Option<String>,
    #[serde(default)]
    pub short_id: Option<String>,
    #[serde(default)]
    pub mldsa65_verify: Option<String>,
    #[serde(default)]
    pub ech_enabled: Option<bool>,
    #[serde(default)]
    pub ech_config: Option<String>,
    #[serde(default)]
    pub ech_config_path: Option<String>,
    #[serde(default)]
    pub ech_query_server_name: Option<String>,
    #[serde(default)]
    pub plugin: Option<String>,
    #[serde(default)]
    pub plugin_opts: Option<String>,
    #[serde(default)]
    pub udp_over_tcp_enabled: Option<bool>,
    #[serde(default)]
    pub udp_over_tcp_version: Option<i32>,
    #[serde(default)]
    pub anytls_idle_session_check_interval: Option<String>,
    #[serde(default)]
    pub anytls_idle_session_timeout: Option<String>,
    #[serde(default)]
    pub anytls_min_idle_session: Option<i32>,
    #[serde(default)]
    pub anytls_client_metadata: Option<String>,
    #[serde(default)]
    pub anytls_disable_reuse: Option<bool>,
    #[serde(default)]
    pub obfs_type: Option<String>,
    #[serde(default)]
    pub obfs_password: Option<String>,
    #[serde(default)]
    pub obfs_min_packet_size: Option<i32>,
    #[serde(default)]
    pub obfs_max_packet_size: Option<i32>,
    #[serde(default)]
    pub server_ports: Option<String>,
    #[serde(default)]
    pub hop_interval: Option<String>,
    #[serde(default)]
    pub hop_interval_max: Option<String>,
    #[serde(default)]
    pub hysteria2_disable_loss_compensation: Option<bool>,
    #[serde(default)]
    pub up_mbps: Option<i32>,
    #[serde(default)]
    pub down_mbps: Option<i32>,
    #[serde(default)]
    pub mux_enabled: Option<bool>,
    #[serde(default)]
    pub mux_protocol: Option<String>,
    #[serde(default)]
    pub mux_max_connections: Option<i32>,
    #[serde(default)]
    pub mux_min_streams: Option<i32>,
    #[serde(default)]
    pub mux_max_streams: Option<i32>,
    #[serde(default)]
    pub mux_padding: Option<bool>,
    #[serde(default)]
    pub mux_brutal_enabled: Option<bool>,
    #[serde(default)]
    pub mux_brutal_up_mbps: Option<i32>,
    #[serde(default)]
    pub mux_brutal_down_mbps: Option<i32>,
    #[serde(default)]
    pub congestion_control: Option<String>,
    #[serde(default)]
    pub udp_relay_mode: Option<String>,
    #[serde(default)]
    pub udp_over_stream: Option<bool>,
    #[serde(default)]
    pub zero_rtt_handshake: Option<bool>,
    #[serde(default)]
    pub heartbeat: Option<String>,
    #[serde(default)]
    pub tsubasa_obfs: Option<bool>,
    #[serde(default)]
    pub tsubasa_obfs_mode: Option<String>,
    #[serde(default)]
    pub tsubasa_look: Option<String>,
    #[serde(default)]
    pub tsubasa_fec: Option<bool>,
    #[serde(default)]
    pub tsubasa_paths: Option<i32>,
    #[serde(default)]
    pub tsubasa_pq: Option<bool>,
    #[serde(default)]
    pub tsubasa_hop: Option<String>,
    pub tsubasa_also: Option<String>,
    #[serde(default)]
    pub tsubasa_ports: Option<String>,
    #[serde(default)]
    pub naive_protocol: Option<String>,
    #[serde(default)]
    pub naive_extra_headers: Option<String>,
    #[serde(default)]
    pub naive_insecure_concurrency: Option<i32>,
    #[serde(default)]
    pub naive_stream_receive_window: Option<String>,
    #[serde(default)]
    pub naive_quic_session_receive_window: Option<String>,
    #[serde(default)]
    pub http_version: Option<i32>,
    #[serde(default)]
    pub http_disable_version_fallback: Option<bool>,
    #[serde(default)]
    pub http_idle_timeout: Option<String>,
    #[serde(default)]
    pub http_ping_timeout: Option<String>,
}

pub(crate) fn normalize_tls_fingerprint(value: &str) -> String {
    if value.trim().eq_ignore_ascii_case("chrome") {
        "chrome".into()
    } else {
        "firefox".into()
    }
}

pub(crate) fn non_blank(value: Option<&str>) -> Option<&str> {
    value.filter(|s| !s.trim().is_empty())
}

pub(crate) fn non_empty(value: Option<&str>) -> Option<&str> {
    value.filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn tsubasa_v2_and_vless_reality_roundtrip_flat_node() {
        let tsubasa = FlatNode {
            name: "Tsubasa".into(),
            node_type: "TSUBASA".into(),
            server: "192.0.2.1".into(),
            port: 443,
            password: Some("psk".into()),
            tsubasa_look: Some("quic".into()),
            sni: Some("www.bing.com".into()),
            tsubasa_paths: Some(2),
            tsubasa_pq: Some(true),
            tsubasa_hop: Some("5m".into()),
            tsubasa_also: Some("198.51.100.2,[2001:db8::1]:8444".into()),
            tsubasa_ports: Some("443,8443".into()),
            tcp_fast_open: Some(true),
            connect_timeout: Some("5s".into()),
            ..FlatNode::default()
        };
        let mut outbound = build_proxy_outbound(&tsubasa, "dns-direct").unwrap();
        assert!(outbound.get("tcp_fast_open").is_none());
        assert_eq!(outbound["look"], json!("quic"));
        assert_eq!(outbound["sni"], json!("www.bing.com"));
        assert_eq!(outbound["hop"], json!("5m"));
        outbound["tag"] = json!(tsubasa.name);
        let restored = canonical_outbound_to_flat(&outbound).unwrap();
        assert_eq!(restored.node_type, "TSUBASA");
        assert_eq!(restored.tsubasa_look.as_deref(), Some("quic"));
        assert_eq!(restored.sni.as_deref(), Some("www.bing.com"));
        assert_eq!(restored.tsubasa_hop.as_deref(), Some("5m"));
        assert_eq!(
            restored.tsubasa_also.as_deref(),
            Some("198.51.100.2,[2001:db8::1]:8444")
        );
        assert_eq!(restored.tsubasa_ports.as_deref(), Some("443,8443"));

        let vless_pq = FlatNode {
            name: "RealityPQ".into(),
            node_type: "VLESS".into(),
            server: "192.0.2.1".into(),
            port: 443,
            uuid: Some("11111111-2222-3333-4444-555555555555".into()),
            tls: true,
            sni: Some("example.com".into()),
            public_key: Some("pk".into()),
            mldsa65_verify: Some("mldsa65-key-token".into()),
            ..FlatNode::default()
        };
        let mut vless_out = build_proxy_outbound(&vless_pq, "dns-direct").unwrap();
        assert_eq!(
            vless_out["tls"]["reality"]["mldsa65_verify"],
            json!("mldsa65-key-token")
        );
        vless_out["tag"] = json!(vless_pq.name);
        let restored_vless = canonical_outbound_to_flat(&vless_out).unwrap();
        assert_eq!(
            restored_vless.mldsa65_verify.as_deref(),
            Some("mldsa65-key-token")
        );

        let vless = FlatNode {
            name: "Reality".into(),
            node_type: "VLESS".into(),
            server: "192.0.2.1".into(),
            port: 443,
            uuid: Some("11111111-2222-3333-4444-555555555555".into()),
            tls: true,
            public_key: Some("pk".into()),
            ..FlatNode::default()
        };
        let err = build_proxy_outbound(&vless, "dns-direct").unwrap_err();
        assert_eq!(err.code, "reality_requires_sni");
    }
}
