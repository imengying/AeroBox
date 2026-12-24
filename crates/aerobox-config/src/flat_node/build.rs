use super::{FlatNode, FlatNodeError, non_blank, non_empty, normalize_tls_fingerprint};
use serde_json::{Map, Value, json};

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

fn uses_quic_transport(node: &FlatNode) -> bool {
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

fn has_tls_options(node: &FlatNode) -> bool {
    match node.node_type.as_str() {
        "SHADOWSOCKS" | "SHADOWSOCKS_2022" | "SOCKS" | "TSUBASA" => false,
        "VMESS" | "HTTP" => node.tls,
        "VLESS" => node.tls || non_blank(node.public_key.as_deref()).is_some(),
        _ => true,
    }
}

fn effective_tls_fingerprint(node: &FlatNode) -> Option<String> {
    if let Some(fp) = node.fingerprint.as_deref() {
        return non_blank(Some(fp)).map(normalize_tls_fingerprint);
    }
    if has_tls_options(node) && !uses_quic_transport(node) && node.node_type != "NAIVE" {
        Some("firefox".into())
    } else {
        None
    }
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

fn build_naive_tls_object(node: &FlatNode) -> Value {
    let mut tls = Map::new();
    tls.insert("enabled".into(), json!(true));
    put_non_blank(&mut tls, "server_name", node.sni.as_deref());
    apply_common_tls_fields(&mut tls, node);
    if let Some(ech) = build_ech_object(node) {
        tls.insert("ech".into(), ech);
    }
    Value::Object(tls)
}

fn build_tls_object(node: &FlatNode, include_reality: bool) -> Value {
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

fn build_transport(node: &FlatNode, transport_type: &str) -> Result<Value, FlatNodeError> {
    let mut transport = Map::new();
    match transport_type.to_ascii_lowercase().as_str() {
        "ws" => {
            transport.insert("type".into(), json!("ws"));
            if let Some(path) = normalized_transport_path(node.transport_path.as_deref()) {
                transport.insert("path".into(), json!(path));
            }
            if let Some(headers) = build_header_object(
                node.transport_headers.as_deref(),
                first_transport_host(node),
            )? {
                transport.insert("headers".into(), headers);
            }
            put_i32(&mut transport, "max_early_data", node.ws_max_early_data);
            put_non_blank(
                &mut transport,
                "early_data_header_name",
                node.ws_early_data_header_name.as_deref(),
            );
        }
        "grpc" => {
            transport.insert("type".into(), json!("grpc"));
            put_non_blank(
                &mut transport,
                "service_name",
                node.transport_service_name.as_deref(),
            );
            put_non_blank(
                &mut transport,
                "idle_timeout",
                node.transport_idle_timeout.as_deref(),
            );
            put_non_blank(
                &mut transport,
                "ping_timeout",
                node.transport_ping_timeout.as_deref(),
            );
            put_bool(
                &mut transport,
                "permit_without_stream",
                node.grpc_permit_without_stream,
            );
        }
        "h2" | "http" => {
            transport.insert("type".into(), json!("http"));
            if let Some(path) = normalized_transport_path(node.transport_path.as_deref()) {
                transport.insert("path".into(), json!(path));
            }
            put_non_blank(&mut transport, "method", node.transport_method.as_deref());
            if let Some(host_value) = first_transport_host(node) {
                let hosts: Vec<Value> = host_value
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| json!(s))
                    .collect();
                if !hosts.is_empty() {
                    transport.insert("host".into(), Value::Array(hosts));
                }
            }
            if let Some(headers) = build_header_object(node.transport_headers.as_deref(), None)? {
                transport.insert("headers".into(), headers);
            }
            put_non_blank(
                &mut transport,
                "idle_timeout",
                node.transport_idle_timeout.as_deref(),
            );
            put_non_blank(
                &mut transport,
                "ping_timeout",
                node.transport_ping_timeout.as_deref(),
            );
        }
        "httpupgrade" => {
            transport.insert("type".into(), json!("httpupgrade"));
            if let Some(path) = normalized_transport_path(node.transport_path.as_deref()) {
                transport.insert("path".into(), json!(path));
            }
            if let Some(host) = first_transport_host(node) {
                transport.insert("host".into(), json!(host));
            }
            if let Some(headers) = build_header_object(node.transport_headers.as_deref(), None)? {
                transport.insert("headers".into(), headers);
            }
        }
        "xhttp" => {
            transport.insert("type".into(), json!("xhttp"));
            if let Some(path) = normalized_transport_path(node.transport_path.as_deref()) {
                transport.insert("path".into(), json!(path));
            }
            if let Some(host) = node
                .transport_host
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                transport.insert("host".into(), json!(host));
            }
            if let Some(mode) = node
                .xhttp_mode
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                transport.insert("mode".into(), json!(mode));
            }
            if let Some(ver) = node
                .xhttp_http_version
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                transport.insert("http_version".into(), json!(ver));
            }
            if let Some(headers) = build_header_object(node.transport_headers.as_deref(), None)? {
                transport.insert("headers".into(), headers);
            }
            if let Some(raw_extra) = node
                .xhttp_extra
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let parsed = crate::xhttp::parse_extra_json(raw_extra, true)
                    .map_err(|e| FlatNodeError::new("invalid_xhttp_extra", e.to_string()))?;
                if let Some(Value::Object(extra_map)) = parsed {
                    for (k, v) in extra_map {
                        transport.entry(k).or_insert(v);
                    }
                }
            }
        }
        "quic" => {
            transport.insert("type".into(), json!("quic"));
        }
        _ => {}
    }
    Ok(Value::Object(transport))
}

fn build_header_object(
    raw: Option<&str>,
    host: Option<&str>,
) -> Result<Option<Value>, FlatNodeError> {
    let mut headers = parse_headers(raw)
        .map_err(|msg| FlatNodeError::new("invalid_headers", msg))?
        .unwrap_or_default();
    if let Some(host_val) = host.map(str::trim).filter(|s| !s.is_empty())
        && !headers.keys().any(|k| k.eq_ignore_ascii_case("host"))
    {
        headers.insert("Host".into(), json!(host_val));
    }
    if headers.is_empty() {
        Ok(None)
    } else {
        Ok(Some(Value::Object(headers)))
    }
}

fn parse_headers(raw: Option<&str>) -> Result<Option<Map<String, Value>>, String> {
    let Some(value) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if value.starts_with('{') {
        let Value::Object(map) = serde_json::from_str::<Value>(value).map_err(|e| e.to_string())?
        else {
            return Err("headers must be a JSON object".into());
        };
        for (name, entry) in &map {
            if !valid_header_name(name) {
                return Err(format!("invalid header name: {name}"));
            }
            match entry {
                Value::String(s) => {
                    if !valid_header_value(s) {
                        return Err(format!("invalid header value for {name}"));
                    }
                }
                Value::Array(items) => {
                    for item in items {
                        let Some(s) = item.as_str() else {
                            return Err("header array items must be strings".into());
                        };
                        if !valid_header_value(s) {
                            return Err(format!("invalid header value for {name}"));
                        }
                    }
                }
                _ => return Err("Header values must be strings or arrays of strings".into()),
            }
        }
        return Ok((!map.is_empty()).then_some(map));
    }

    let mut headers = Map::new();
    let normalized = value.replace("\r\n", "\n").replace('\r', "\n");
    for line in normalized.lines() {
        let first_sep = line.find([':', '=']);
        let use_semi = first_sep.is_some_and(|i| line.as_bytes()[i] == b'=');
        let entries: Vec<&str> = if use_semi {
            line.split(';').collect()
        } else {
            vec![line]
        };
        for entry in entries.into_iter().filter(|e| !e.trim().is_empty()) {
            let sep = entry
                .find([':', '='])
                .filter(|&i| i > 0)
                .ok_or_else(|| format!("invalid header entry: {entry}"))?;
            let name = entry[..sep].trim();
            let header_val = entry[sep + 1..].trim();
            if !valid_header_name(name) || !valid_header_value(header_val) {
                return Err(format!("invalid header: {name}"));
            }
            let key = headers
                .keys()
                .find(|k| k.eq_ignore_ascii_case(name))
                .cloned()
                .unwrap_or_else(|| name.to_owned());
            match headers.get_mut(&key) {
                None => {
                    headers.insert(key, json!(header_val));
                }
                Some(Value::Array(arr)) => {
                    arr.push(json!(header_val));
                }
                Some(prev) => {
                    let prev_val = prev.take();
                    *prev = Value::Array(vec![prev_val, json!(header_val)]);
                }
            }
        }
    }
    Ok((!headers.is_empty()).then_some(headers))
}

fn valid_header_name(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn valid_header_value(value: &str) -> bool {
    !value
        .chars()
        .any(|c| (c < ' ' && c != '\t') || c == '\u{007f}')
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

fn first_transport_host(node: &FlatNode) -> Option<&str> {
    non_blank(node.transport_host.as_deref()).or_else(|| non_blank(node.sni.as_deref()))
}

fn normalized_transport_path(path: Option<&str>) -> Option<String> {
    let value = path.map(str::trim).filter(|s| !s.is_empty())?;
    if value.starts_with('/') {
        Some(value.to_owned())
    } else {
        Some(format!("/{value}"))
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

fn put_non_blank(map: &mut Map<String, Value>, key: &str, value: Option<&str>) {
    if let Some(v) = non_blank(value) {
        map.insert(key.into(), json!(v));
    }
}

fn put_bool(map: &mut Map<String, Value>, key: &str, value: Option<bool>) {
    if let Some(v) = value {
        map.insert(key.into(), json!(v));
    }
}

fn put_i32(map: &mut Map<String, Value>, key: &str, value: Option<i32>) {
    if let Some(v) = value {
        map.insert(key.into(), json!(v));
    }
}

fn put_string_or_array(map: &mut Map<String, Value>, key: &str, raw: Option<&str>) {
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
