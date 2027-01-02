mod tls;
mod transport;

use super::{FlatNode, FlatNodeError, non_blank, non_empty};
use serde_json::{Map, Value, json};
use tls::{build_naive_tls_object, build_tls_object};
use transport::{build_header_object, build_transport, normalized_transport_path};

pub fn build_proxy_outbound(node: &FlatNode, dns_direct_tag: &str) -> Result<Value, FlatNodeError> {
    let clean_server = normalize_outbound_server(&node.server);
    let uses_reality = non_blank(node.public_key.as_deref()).is_some();
    if uses_reality && is_ip_literal(&clean_server) && non_blank(node.sni.as_deref()).is_none() {
        return Err(FlatNodeError::new(
            "reality_requires_sni",
            "REALITY with IP server requires SNI",
        ));
    }
    if clean_server.is_empty() {
        return Err(FlatNodeError::new(
            "node_server_empty",
            "node server must not be empty",
        ));
    }

    let enabled_network = effective_enabled_network(node);
    let transport_type = effective_transport_type(node);
    let mut outbound = Map::new();
    outbound.insert("server".into(), json!(clean_server));
    outbound.insert("server_port".into(), json!(node.port));

    match node.node_type.as_str() {
        "SHADOWSOCKS" | "SHADOWSOCKS_2022" => {
            outbound.insert("type".into(), json!("shadowsocks"));
            outbound.insert(
                "method".into(),
                json!(node.method.as_deref().unwrap_or("aes-128-gcm")),
            );
            put_non_blank(&mut outbound, "password", node.password.as_deref());
            put_non_blank(&mut outbound, "plugin", node.plugin.as_deref());
            put_non_blank(&mut outbound, "plugin_opts", node.plugin_opts.as_deref());
            if let Some(uot) =
                build_udp_over_tcp(node.udp_over_tcp_enabled, node.udp_over_tcp_version)
            {
                outbound.insert("udp_over_tcp".into(), uot);
            }
        }
        "VMESS" => {
            outbound.insert("type".into(), json!("vmess"));
            put_non_blank(&mut outbound, "uuid", node.uuid.as_deref());
            outbound.insert(
                "security".into(),
                json!(node.security.as_deref().unwrap_or("auto")),
            );
            put_bool(&mut outbound, "global_padding", node.global_padding);
            put_bool(
                &mut outbound,
                "authenticated_length",
                node.authenticated_length,
            );
            put_non_blank(
                &mut outbound,
                "packet_encoding",
                node.packet_encoding.as_deref(),
            );
            if node.tls {
                outbound.insert("tls".into(), build_tls_object(node, false));
            }
        }
        "VLESS" => {
            outbound.insert("type".into(), json!("vless"));
            put_non_blank(&mut outbound, "uuid", node.uuid.as_deref());
            put_non_blank(&mut outbound, "flow", node.flow.as_deref());
            if let Some(enc) = node.vless_encryption.as_deref() {
                outbound.insert("encryption".into(), json!(enc));
            }
            put_non_blank(
                &mut outbound,
                "packet_encoding",
                node.packet_encoding.as_deref(),
            );
            if node.tls || non_blank(node.public_key.as_deref()).is_some() {
                outbound.insert("tls".into(), build_tls_object(node, true));
            }
        }
        "TROJAN" => {
            outbound.insert("type".into(), json!("trojan"));
            put_non_blank(&mut outbound, "password", node.password.as_deref());
            outbound.insert("tls".into(), build_tls_object(node, true));
        }
        "ANYTLS" => {
            outbound.insert("type".into(), json!("anytls"));
            put_non_blank(&mut outbound, "password", node.password.as_deref());
            put_non_blank(
                &mut outbound,
                "idle_session_check_interval",
                node.anytls_idle_session_check_interval.as_deref(),
            );
            put_non_blank(
                &mut outbound,
                "idle_session_timeout",
                node.anytls_idle_session_timeout.as_deref(),
            );
            put_i32(
                &mut outbound,
                "min_idle_session",
                node.anytls_min_idle_session,
            );
            if let Some(meta) = node.anytls_client_metadata.as_deref() {
                outbound.insert("client_metadata".into(), json!(meta));
            }
            put_bool(&mut outbound, "disable_reuse", node.anytls_disable_reuse);
            outbound.insert("tls".into(), build_tls_object(node, false));
        }
        "HYSTERIA2" => {
            outbound.insert("type".into(), json!("hysteria2"));
            put_non_blank(
                &mut outbound,
                "congestion_control",
                node.congestion_control.as_deref(),
            );
            put_bool(
                &mut outbound,
                "disable_loss_compensation",
                node.hysteria2_disable_loss_compensation,
            );
            put_non_blank(&mut outbound, "password", node.password.as_deref());
            outbound.insert("tls".into(), build_tls_object(node, false));
            if non_blank(node.obfs_type.as_deref()).is_some()
                || node.obfs_min_packet_size.is_some()
                || node.obfs_max_packet_size.is_some()
            {
                let mut obfs = Map::new();
                if let Some(t) = node.obfs_type.as_deref() {
                    obfs.insert("type".into(), json!(t));
                }
                if let Some(pw) = non_empty(node.obfs_password.as_deref()) {
                    obfs.insert("password".into(), json!(pw));
                }
                put_i32(&mut obfs, "min_packet_size", node.obfs_min_packet_size);
                put_i32(&mut obfs, "max_packet_size", node.obfs_max_packet_size);
                outbound.insert("obfs".into(), Value::Object(obfs));
            }
            let ports = normalized_hysteria_server_ports(node.server_ports.as_deref());
            if !ports.is_empty() {
                outbound.remove("server_port");
                outbound.insert(
                    "server_ports".into(),
                    Value::Array(ports.into_iter().map(Value::String).collect()),
                );
            }
            if let Some(hop) = non_blank(node.hop_interval.as_deref()) {
                outbound.insert(
                    "hop_interval".into(),
                    json!(normalize_hysteria_hop_interval(hop)),
                );
            }
            if let Some(hop_max) = non_blank(node.hop_interval_max.as_deref()) {
                outbound.insert(
                    "hop_interval_max".into(),
                    json!(normalize_hysteria_hop_interval(hop_max)),
                );
            }
            if let Some(up) = node.up_mbps.filter(|&v| v > 0) {
                outbound.insert("up_mbps".into(), json!(up));
            }
            if let Some(down) = node.down_mbps.filter(|&v| v > 0) {
                outbound.insert("down_mbps".into(), json!(down));
            }
        }
        "TUIC" => {
            outbound.insert("type".into(), json!("tuic"));
            put_non_blank(&mut outbound, "uuid", node.uuid.as_deref());
            put_non_blank(&mut outbound, "password", node.password.as_deref());
            put_non_blank(
                &mut outbound,
                "congestion_control",
                node.congestion_control.as_deref(),
            );
            put_non_blank(
                &mut outbound,
                "udp_relay_mode",
                node.udp_relay_mode.as_deref(),
            );
            put_bool(&mut outbound, "udp_over_stream", node.udp_over_stream);
            put_bool(&mut outbound, "zero_rtt_handshake", node.zero_rtt_handshake);
            put_non_blank(&mut outbound, "heartbeat", node.heartbeat.as_deref());
            outbound.insert("tls".into(), build_tls_object(node, false));
        }
        "TSUBASA" => {
            outbound.insert("type".into(), json!("tsubasa"));
            put_non_blank(&mut outbound, "password", node.password.as_deref());
            put_bool(&mut outbound, "obfs", node.tsubasa_obfs);
            put_non_blank(
                &mut outbound,
                "obfs_mode",
                node.tsubasa_obfs_mode.as_deref(),
            );
            put_non_blank(&mut outbound, "look", node.tsubasa_look.as_deref());
            put_non_blank(&mut outbound, "sni", node.sni.as_deref());
            put_bool(&mut outbound, "fec", node.tsubasa_fec);
            put_i32(&mut outbound, "paths", node.tsubasa_paths);
            put_bool(&mut outbound, "pq", node.tsubasa_pq);
            put_non_blank(&mut outbound, "hop", node.tsubasa_hop.as_deref());
            put_non_blank(&mut outbound, "also", node.tsubasa_also.as_deref());
            put_non_blank(&mut outbound, "ports", node.tsubasa_ports.as_deref());
        }
        "NAIVE" => {
            outbound.insert("type".into(), json!("naive"));
            put_non_blank(&mut outbound, "username", node.username.as_deref());
            put_non_blank(&mut outbound, "password", node.password.as_deref());
            outbound.insert("tls".into(), build_naive_tls_object(node));
            let is_quic = node
                .naive_protocol
                .as_deref()
                .is_some_and(|v| v.eq_ignore_ascii_case("quic"))
                || node
                    .transport_type
                    .as_deref()
                    .is_some_and(|v| v.eq_ignore_ascii_case("quic"));
            if is_quic {
                outbound.insert("quic".into(), json!(true));
                put_non_blank(
                    &mut outbound,
                    "quic_congestion_control",
                    node.congestion_control.as_deref(),
                );
                put_non_blank(
                    &mut outbound,
                    "quic_session_receive_window",
                    node.naive_quic_session_receive_window.as_deref(),
                );
            }
            put_i32(
                &mut outbound,
                "insecure_concurrency",
                node.naive_insecure_concurrency,
            );
            put_non_blank(
                &mut outbound,
                "stream_receive_window",
                node.naive_stream_receive_window.as_deref(),
            );
            if let Some(headers) = build_header_object(node.naive_extra_headers.as_deref(), None)? {
                outbound.insert("extra_headers".into(), headers);
            }
            if let Some(uot) =
                build_udp_over_tcp(node.udp_over_tcp_enabled, node.udp_over_tcp_version)
            {
                outbound.insert("udp_over_tcp".into(), uot);
            }
        }
        "SOCKS" => {
            outbound.insert("type".into(), json!("socks"));
            if let Some(u) = node.username.as_deref() {
                outbound.insert("username".into(), json!(u));
            }
            if let Some(p) = node.password.as_deref() {
                outbound.insert("password".into(), json!(p));
            }
            if let Some(uot) =
                build_udp_over_tcp(node.udp_over_tcp_enabled, node.udp_over_tcp_version)
            {
                outbound.insert("udp_over_tcp".into(), uot);
            }
        }
        "HTTP" => {
            outbound.insert("type".into(), json!("http"));
            put_i32(&mut outbound, "version", node.http_version);
            put_bool(
                &mut outbound,
                "disable_version_fallback",
                node.http_disable_version_fallback,
            );
            put_non_blank(
                &mut outbound,
                "idle_timeout",
                node.http_idle_timeout.as_deref(),
            );
            put_non_blank(
                &mut outbound,
                "ping_timeout",
                node.http_ping_timeout.as_deref(),
            );
            if let Some(u) = node.username.as_deref() {
                outbound.insert("username".into(), json!(u));
            }
            if let Some(p) = node.password.as_deref() {
                outbound.insert("password".into(), json!(p));
            }
            if node.tls {
                outbound.insert("tls".into(), build_tls_object(node, false));
            }
            if let Some(path) = normalized_transport_path(node.transport_path.as_deref()) {
                outbound.insert("path".into(), json!(path));
            }
            if let Some(headers) = build_header_object(
                node.transport_headers.as_deref(),
                node.transport_host.as_deref(),
            )? {
                outbound.insert("headers".into(), headers);
            }
        }
        other => {
            return Err(FlatNodeError::new(
                "unsupported_node_type",
                format!("unsupported node type: {other}"),
            ));
        }
    }

    if (node.tls_kernel_tx == Some(true) || node.tls_kernel_rx == Some(true))
        && !outbound.contains_key("tls")
    {
        return Err(FlatNodeError::new(
            "kernel_tls_conflict",
            "kernel TLS requires TLS to be enabled",
        ));
    }

    if let Some(net) = enabled_network {
        outbound.insert("network".into(), json!(net));
    }
    apply_dial_fields(&mut outbound, node);
    if matches!(node.node_type.as_str(), "VMESS" | "VLESS" | "TROJAN")
        && let Some(t) = transport_type
    {
        outbound.insert("transport".into(), build_transport(node, &t)?);
    }
    if supports_multiplex(node) {
        apply_multiplex(&mut outbound, node);
    }
    if !outbound.contains_key("domain_resolver")
        && (node.node_type == "NAIVE" || !is_ip_literal(&clean_server))
    {
        outbound.insert(
            "domain_resolver".into(),
            json!({
                "server": dns_direct_tag,
                "strategy": "prefer_ipv4"
            }),
        );
    }

    Ok(Value::Object(outbound))
}

fn normalized_proxy_field(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lowered = trimmed.to_ascii_lowercase();
    Some(match lowered.as_str() {
        "websocket" => "ws".into(),
        "http-upgrade" => "httpupgrade".into(),
        _ => lowered,
    })
}

fn effective_enabled_network(node: &FlatNode) -> Option<String> {
    normalized_proxy_field(node.network.as_deref()).filter(|s| matches!(s.as_str(), "tcp" | "udp"))
}

fn effective_transport_type(node: &FlatNode) -> Option<String> {
    normalized_proxy_field(node.transport_type.as_deref()).filter(|s| {
        matches!(
            s.as_str(),
            "ws" | "grpc" | "http" | "h2" | "httpupgrade" | "xhttp" | "quic"
        )
    })
}

fn uses_xhttp_quic(node: &FlatNode) -> bool {
    if effective_transport_type(node).as_deref() != Some("xhttp") {
        return false;
    }
    let version = node
        .xhttp_http_version
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if version == "h3" {
        return true;
    }
    if !version.is_empty() && version != "auto" {
        return false;
    }
    let alpns: Vec<&str> = node
        .alpn
        .as_deref()
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    alpns == ["h3"]
}

pub(super) fn uses_quic_transport(node: &FlatNode) -> bool {
    match node.node_type.as_str() {
        "HYSTERIA2" | "TUIC" => true,
        "NAIVE" => {
            node.naive_protocol
                .as_deref()
                .is_some_and(|v| v.eq_ignore_ascii_case("quic"))
                || node
                    .transport_type
                    .as_deref()
                    .is_some_and(|v| v.eq_ignore_ascii_case("quic"))
        }
        "VMESS" | "VLESS" | "TROJAN" => {
            effective_transport_type(node).as_deref() == Some("quic") || uses_xhttp_quic(node)
        }
        "SHADOWSOCKS" | "SHADOWSOCKS_2022" => {
            node.plugin.as_deref() == Some("v2ray-plugin")
                && node
                    .plugin_opts
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .and_then(|raw| crate::parse_ss_plugin_option(raw, "mode").ok().flatten())
                    .as_deref()
                    == Some("quic")
        }
        _ => false,
    }
}

fn uses_udp_only_transport(node: &FlatNode) -> bool {
    uses_quic_transport(node) || node.node_type == "TSUBASA"
}

fn apply_dial_fields(outbound: &mut Map<String, Value>, node: &FlatNode) {
    put_non_blank(outbound, "bind_interface", node.bind_interface.as_deref());
    put_non_blank(outbound, "connect_timeout", node.connect_timeout.as_deref());
    put_bool(outbound, "udp_fragment", node.udp_fragment);
    put_non_blank(
        outbound,
        "network_strategy",
        node.network_strategy.as_deref(),
    );
    put_string_or_array(outbound, "network_type", node.network_type.as_deref());
    put_string_or_array(
        outbound,
        "fallback_network_type",
        node.fallback_network_type.as_deref(),
    );
    put_non_blank(outbound, "fallback_delay", node.fallback_delay.as_deref());
    if uses_udp_only_transport(node) {
        return;
    }
    if node.node_type != "ANYTLS" {
        put_bool(outbound, "tcp_fast_open", node.tcp_fast_open);
    }
    put_bool(outbound, "tcp_multi_path", node.tcp_multi_path);
    put_bool(
        outbound,
        "disable_tcp_keep_alive",
        node.disable_tcp_keep_alive,
    );
    put_non_blank(outbound, "tcp_keep_alive", node.tcp_keep_alive.as_deref());
    put_non_blank(
        outbound,
        "tcp_keep_alive_interval",
        node.tcp_keep_alive_interval.as_deref(),
    );
}

fn supports_multiplex(node: &FlatNode) -> bool {
    matches!(
        node.node_type.as_str(),
        "SHADOWSOCKS" | "SHADOWSOCKS_2022" | "VMESS" | "VLESS" | "TROJAN"
    )
}

fn apply_multiplex(outbound: &mut Map<String, Value>, node: &FlatNode) {
    let Some(enabled) = node.mux_enabled else {
        return;
    };
    let mut multiplex = Map::new();
    multiplex.insert("enabled".into(), json!(enabled));
    if !enabled {
        outbound.insert("multiplex".into(), Value::Object(multiplex));
        return;
    }
    if let Some(proto) = node
        .mux_protocol
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
    {
        multiplex.insert("protocol".into(), json!(proto));
    }
    put_i32(&mut multiplex, "max_connections", node.mux_max_connections);
    put_i32(&mut multiplex, "min_streams", node.mux_min_streams);
    put_i32(&mut multiplex, "max_streams", node.mux_max_streams);
    put_bool(&mut multiplex, "padding", node.mux_padding);
    if node.mux_brutal_enabled.is_some()
        || node.mux_brutal_up_mbps.is_some()
        || node.mux_brutal_down_mbps.is_some()
    {
        let mut brutal = Map::new();
        brutal.insert(
            "enabled".into(),
            json!(node.mux_brutal_enabled.unwrap_or(true)),
        );
        if node.mux_brutal_enabled != Some(false) {
            put_i32(&mut brutal, "up_mbps", node.mux_brutal_up_mbps);
            put_i32(&mut brutal, "down_mbps", node.mux_brutal_down_mbps);
        }
        multiplex.insert("brutal".into(), Value::Object(brutal));
    }
    outbound.insert("multiplex".into(), Value::Object(multiplex));
}

fn build_udp_over_tcp(enabled: Option<bool>, version: Option<i32>) -> Option<Value> {
    if enabled == Some(false) {
        return Some(json!(false));
    }
    if enabled.is_none() && version.is_none() {
        return None;
    }
    if let Some(ver) = version {
        return Some(json!({
            "enabled": enabled.unwrap_or(true),
            "version": ver
        }));
    }
    enabled.map(Value::Bool)
}

fn normalized_hysteria_server_ports(raw: Option<&str>) -> Vec<String> {
    raw.unwrap_or("")
        .split(',')
        .filter_map(normalize_hysteria_server_port_entry)
        .collect()
}

fn normalize_hysteria_server_port_entry(entry: &str) -> Option<String> {
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((start, end)) = trimmed.split_once('-') {
        let start = start.trim();
        let end = end.trim();
        if (1..=5).contains(&start.len())
            && (1..=5).contains(&end.len())
            && start.bytes().all(|b| b.is_ascii_digit())
            && end.bytes().all(|b| b.is_ascii_digit())
        {
            return Some(format!("{start}:{end}"));
        }
    }
    Some(trimmed.replace(' ', ""))
}

fn normalize_hysteria_hop_interval(value: &str) -> String {
    let trimmed = value.trim();
    if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()) {
        format!("{trimmed}s")
    } else {
        trimmed.to_owned()
    }
}

fn normalize_outbound_server(server: &str) -> String {
    let trimmed = server.trim();
    let stripped = trimmed.strip_prefix('[').unwrap_or(trimmed);
    let stripped = stripped.strip_suffix(']').unwrap_or(stripped);
    stripped
        .split_once('%')
        .map_or(stripped, |(head, _)| head)
        .trim()
        .to_owned()
}

fn is_ip_literal(server: &str) -> bool {
    let stripped = server.strip_prefix('[').unwrap_or(server);
    let normalized = stripped.strip_suffix(']').unwrap_or(stripped);
    let parts: Vec<&str> = normalized.split('.').collect();
    if parts.len() == 4
        && parts
            .iter()
            .all(|p| p.parse::<u16>().is_ok_and(|n| n <= 255))
    {
        return true;
    }
    normalized.contains(':')
        && normalized
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
}

pub(super) fn put_non_blank(map: &mut Map<String, Value>, key: &str, value: Option<&str>) {
    if let Some(v) = non_blank(value) {
        map.insert(key.into(), json!(v));
    }
}

pub(super) fn put_bool(map: &mut Map<String, Value>, key: &str, value: Option<bool>) {
    if let Some(v) = value {
        map.insert(key.into(), json!(v));
    }
}

pub(super) fn put_i32(map: &mut Map<String, Value>, key: &str, value: Option<i32>) {
    if let Some(v) = value {
        map.insert(key.into(), json!(v));
    }
}

pub(super) fn put_string_or_array(map: &mut Map<String, Value>, key: &str, raw: Option<&str>) {
    let values = split_list(raw);
    match values.len() {
        0 => {}
        1 => {
            map.insert(key.into(), json!(values[0]));
        }
        _ => {
            map.insert(
                key.into(),
                Value::Array(values.into_iter().map(Value::String).collect()),
            );
        }
    }
}

fn split_list(raw: Option<&str>) -> Vec<String> {
    let Some(text) = raw else {
        return Vec::new();
    };
    text.replace("\r\n", "\n")
        .replace('\r', "\n")
        .split(['\n', ','])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}
