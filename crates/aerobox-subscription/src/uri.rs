use crate::{
    DIAL_FIELDS, SUPPORTED_PROTOCOLS, TRANSPORT_KEEPALIVE_FIELDS, decode, link_transport, number,
    query_bool, quic, ss_plugin, tls, transport_keepalive, unescape, validate_server, xhttp,
};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::collections::HashMap;
use url::Url;

pub(crate) fn strip_scheme_prefix<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    if input.len() >= prefix.len()
        && input.is_char_boundary(prefix.len())
        && input[..prefix.len()].eq_ignore_ascii_case(prefix)
    {
        Some(&input[prefix.len()..])
    } else {
        None
    }
}

/// Extract Hysteria2 authority port-hopping syntax (`host:443,35601-41308` or
/// `[2001:db8::1]:443,35601-41308`) into a single port for `Url::parse` plus
/// the normalized `server_ports` array.
fn preprocess_hysteria2_authority(input: &str) -> Result<(String, Option<Value>)> {
    let Some((scheme, rest)) = input.split_once("://") else {
        return Ok((input.to_owned(), None));
    };
    if !scheme.eq_ignore_ascii_case("hy2") && !scheme.eq_ignore_ascii_case("hysteria2") {
        return Ok((input.to_owned(), None));
    }
    let split_idx = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, suffix) = rest.split_at(split_idx);
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, authority),
    };
    let (host_part, port_part) = if let Some(rest) = hostport.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return Ok((input.to_owned(), None));
        };
        let host = &hostport[..=end + 1];
        let after = &hostport[end + 2..];
        let Some(ports) = after.strip_prefix(':') else {
            return Ok((input.to_owned(), None));
        };
        (host, ports)
    } else {
        let Some((host, ports)) = hostport.split_once(':') else {
            return Ok((input.to_owned(), None));
        };
        (host, ports)
    };
    if !port_part.contains([',', '-']) {
        return Ok((input.to_owned(), None));
    }
    let server_ports = quic::ports(port_part)?;
    let first_port = port_part
        .split(',')
        .next()
        .and_then(|part| part.split(['-', ':']).next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .context("端口范围无效")?;
    let rewritten = match userinfo {
        Some(u) => format!("{scheme}://{u}@{host_part}:{first_port}{suffix}"),
        None => format!("{scheme}://{host_part}:{first_port}{suffix}"),
    };
    Ok((rewritten, Some(server_ports)))
}

pub fn uri(input: &str) -> Result<Value> {
    if let Some(v) = strip_scheme_prefix(input, "vmess://") {
        let v: Value = serde_json::from_str(&decode(v)?)?;
        v.as_object().context("VMess 链接须为对象")?;
        if let Some(detour) = v.get("detour") {
            ensure!(
                detour.as_str().is_some_and(str::is_empty),
                "不支持代理链 detour"
            );
        }
        for field in ["type", "net", "scy", "tls"] {
            ensure!(
                v.get(field).is_none_or(Value::is_string),
                "VMess {field} 须为文本"
            );
        }
        ensure!(
            v.get("v").is_none_or(|v| v == "2" || v == 2),
            "不支持的 VMess 链接版本"
        );
        ensure!(
            v["type"].as_str().is_none_or(|v| matches!(v, "" | "none")),
            "不支持 VMess TCP 伪装参数 type"
        );
        ensure!(
            v["tls"]
                .as_str()
                .is_none_or(|v| matches!(v, "" | "none" | "tls")),
            "不支持的 VMess TLS 设置"
        );
        let mut node = json!({
            "type": "vmess",
            "tag": v["ps"].as_str().unwrap_or("VMess"),
            "server": v["add"],
            "server_port": number(&v["port"]),
            "uuid": v["id"],
            "security": v["scy"].as_str().filter(|value| !value.is_empty()).unwrap_or("auto")
        });
        for field in ["global_padding", "authenticated_length"] {
            if let Some(value) = v.get(field) {
                ensure!(value.is_boolean(), "VMess {field} 须为开关");
                node[field] = value.clone();
            }
        }
        for field in DIAL_FIELDS {
            if let Some(value) = v.get(field) {
                node[field] = value.clone();
            }
        }
        for field in ["packetEncoding", "packet_encoding", "packet-encoding"] {
            if let Some(encoding) = v.get(field) {
                ensure!(
                    node.get("packet_encoding").is_none(),
                    "VMess 链接重复设置 UDP 编码"
                );
                node["packet_encoding"] = encoding.clone();
            }
        }
        if v["tls"] == "tls" {
            for field in ["sni", "alpn", "fp"] {
                ensure!(
                    v.get(field).is_none_or(Value::is_string),
                    "VMess {field} 须为文本"
                );
            }
            node["tls"] = json!({"enabled": true, "server_name": v["sni"].as_str().unwrap_or("")});
            if let Some(alpn) = v["alpn"].as_str().filter(|v| !v.is_empty()) {
                node["tls"]["alpn"] = json!(alpn.split(',').collect::<Vec<_>>());
            }
            if let Some(fingerprint) = v["fp"].as_str().filter(|value| !value.is_empty()) {
                node["tls"]["utls"] = json!({"enabled": true, "fingerprint": fingerprint});
            }
            tls::link(&v, &mut node["tls"], false)?;
        }
        match v["net"].as_str().unwrap_or("tcp") {
            "tcp" | "" => {}
            "xhttp" => {
                for field in ["host", "path"] {
                    ensure!(
                        v.get(field).is_none_or(Value::is_string),
                        "VMess {field} 须为文本"
                    );
                }
                node["transport"] = xhttp::link(
                    v["path"].as_str().unwrap_or(""),
                    v["host"].as_str().unwrap_or(""),
                    v.get("mode")
                        .map(|value| value.as_str().context("XHTTP mode 须为文本"))
                        .transpose()?
                        .unwrap_or(""),
                    v.get("http_version")
                        .or_else(|| v.get("http-version"))
                        .map(|value| value.as_str().context("XHTTP http_version 须为文本"))
                        .transpose()?
                        .unwrap_or(""),
                    &v.get("extra")
                        .map(|value| {
                            value
                                .as_str()
                                .map(str::to_owned)
                                .unwrap_or_else(|| value.to_string())
                        })
                        .unwrap_or_default(),
                )?;
            }
            "quic" => {
                node["transport"] = json!({"type": "quic"});
            }
            "ws" | "httpupgrade" => {
                for field in ["host", "path"] {
                    ensure!(
                        v.get(field).is_none_or(Value::is_string),
                        "VMess {field} 须为文本"
                    );
                }
                node["transport"] = link_transport(
                    v["net"].as_str().unwrap(),
                    v["path"].as_str().unwrap_or(""),
                    v["host"].as_str().unwrap_or(""),
                );
            }
            "grpc" => {
                ensure!(
                    v.get("path").is_none_or(Value::is_string),
                    "VMess path 须为文本"
                );
                node["transport"] =
                    json!({"type": "grpc", "service_name": v["path"].as_str().unwrap_or("")});
            }
            "http" | "h2" => {
                for field in ["host", "path"] {
                    ensure!(
                        v.get(field).is_none_or(Value::is_string),
                        "VMess {field} 须为文本"
                    );
                }
                node["transport"] = link_transport(
                    "http",
                    v["path"].as_str().unwrap_or(""),
                    v["host"].as_str().unwrap_or(""),
                );
            }
            other => bail!("不支持 VMess 传输: {other}"),
        }
        if TRANSPORT_KEEPALIVE_FIELDS
            .iter()
            .any(|(alias, _)| v.get(alias).is_some())
        {
            transport_keepalive(&v, &mut node["transport"], "VMess 链接")?;
        }
        validate_server(&node)?;
        return Ok(node);
    }

    let (mut raw, authority_server_ports) = preprocess_hysteria2_authority(input)?;
    if let Some(ss) = strip_scheme_prefix(input, "ss://") {
        let (authority, tag) = ss.split_once('#').unwrap_or((ss, ""));
        let (authority, query) = authority
            .split_once('?')
            .map_or((authority, String::new()), |(authority, query)| {
                (authority, format!("?{query}"))
            });
        if !authority.contains('@') {
            raw = format!(
                "ss://{}{query}#{}",
                decode(authority.trim_end_matches('/'))?,
                tag
            );
        }
    }
    let u = Url::parse(&raw)?;
    let typ = match u.scheme() {
        "ss" => "shadowsocks",
        "hy2" => "hysteria2",
        "socks5" => "socks",
        "https" => "http",
        // Naive is exposed as plain HTTPS/QUIC over HTTP/2 or HTTP/3.
        "naive+https" | "naive" | "naive+quic" => "naive",
        other => other,
    };
    ensure!(
        SUPPORTED_PROTOCOLS.contains(&typ),
        "不支持的节点协议: {typ}"
    );
    let server = u
        .host_str()
        .context("节点缺少服务器")?
        .trim_matches(['[', ']']);
    let port = u.port_or_known_default().unwrap_or(443);
    let tag = unescape(u.fragment().unwrap_or(server));
    let mut node = json!({"type": typ, "tag": tag, "server": server, "server_port": port});
    let mut query = HashMap::new();
    for (key, value) in u.query_pairs() {
        let key = match key.as_ref() {
            "udp-over-tcp" | "uot" => "udp_over_tcp",
            "udp-over-tcp-version" => "udp_over_tcp_version",
            "hop-interval" => "hop_interval",
            "hop-interval-max" => "hop_interval_max",
            "upmbps" => "up_mbps",
            "downmbps" => "down_mbps",
            "idle-session-check-interval" => "idle_session_check_interval",
            "idle-session-timeout" => "idle_session_timeout",
            "min-idle-session" => "min_idle_session",
            "disable-reuse" => "disable_reuse",
            "client-metadata" => "client_metadata",
            "http_version" | "http-version" if typ == "http" => "version",
            "disable-version-fallback" => "disable_version_fallback",
            "disable-loss-compensation" => "disable_loss_compensation",
            "congestion-controller" | "congestion-control" => "congestion_control",
            "quic-congestion-control" => "quic_congestion_control",
            "insecure-concurrency" => "insecure_concurrency",
            "stream-receive-window" => "stream_receive_window",
            "quic-session-receive-window" => "quic_session_receive_window",
            "extra-headers" => "extra_headers",
            "obfs-mode" => "obfs_mode",
            "obfs-min-packet-size" | "obfs_min_packet_size" => "minPacketSize",
            "obfs-max-packet-size" | "obfs_max_packet_size" => "maxPacketSize",
            "tfo" | "tcp-fast-open" => "tcp_fast_open",
            "mptcp" | "tcp-multi-path" => "tcp_multi_path",
            "udp-fragment" => "udp_fragment",
            "bind-interface" | "interface-name" | "interface_name" => "bind_interface",
            "connect-timeout" => "connect_timeout",
            "disable-tcp-keep-alive" => "disable_tcp_keep_alive",
            "tcp-keep-alive" => "tcp_keep_alive",
            "tcp-keep-alive-interval" => "tcp_keep_alive_interval",
            "network-strategy" => "network_strategy",
            "network-type" => "network_type",
            "fallback-network-type" => "fallback_network_type",
            "fallback-delay" => "fallback_delay",
            "handshake-timeout" | "tls_handshake_timeout" => "handshake_timeout",
            "certificate-chain-sha256" => "certificate_chain_sha256",
            "certificate-sha256" | "pinSHA256" => "certificate_sha256",
            "certificate-public-key-sha256" => "certificate_public_key_sha256",
            "disable-sni" => "disable_sni",
            "min-version" | "tls_min_version" | "tls-min-version" => "min_version",
            "max-version" | "tls_max_version" | "tls-max-version" => "max_version",
            "cipher-suites" => "cipher_suites",
            "curve-preferences" => "curve_preferences",
            "http-version" if typ != "http" => "http_version",
            "max-early-data" | "ws_max_early_data" | "ed" => "max_early_data",
            "early-data-header-name" | "ws_early_data_header_name" | "eh" => {
                "early_data_header_name"
            }
            key => key,
        };
        ensure!(
            query.insert(key.to_owned(), value.into_owned()).is_none(),
            "节点链接包含重复参数"
        );
    }
    let q = |key: &str| query.get(key).map(String::as_str).unwrap_or_default();
    if let Some(detour) = query.get("detour") {
        ensure!(detour.is_empty(), "不支持代理链 detour");
    }
    let integer = |key: &str| -> Result<u32> {
        q(key)
            .parse()
            .with_context(|| format!("节点链接的 {key} 须为非负整数"))
    };
    let user = unescape(u.username());
    let pass = unescape(u.password().unwrap_or(""));
    match typ {
        "shadowsocks" => {
            let credentials = if pass.is_empty() {
                decode(&user)?
            } else {
                format!("{user}:{pass}")
            };
            let (method, password) = credentials
                .split_once(':')
                .context("无效 Shadowsocks 凭据")?;
            node["method"] = json!(method);
            node["password"] = json!(password);
            if query.contains_key("plugin") {
                ss_plugin::link(q("plugin"), &mut node)?;
            }
        }
        "vless" => {
            node["uuid"] = json!(user);
            for field in ["packetEncoding", "packet_encoding", "packet-encoding"] {
                if query.contains_key(field) {
                    ensure!(
                        node.get("packet_encoding").is_none(),
                        "节点链接重复设置 UDP 编码"
                    );
                    node["packet_encoding"] = q(field).into();
                }
            }
            if query.contains_key("encryption") {
                node["encryption"] = q("encryption").into();
            }
            if !q("flow").is_empty() {
                node["flow"] = json!(q("flow"));
            }
        }
        "trojan" | "hysteria2" => {
            node["password"] = json!(if pass.is_empty() {
                user
            } else {
                format!("{user}:{pass}")
            });
            if !q("obfs").is_empty() {
                node["obfs"] = json!({"type": q("obfs"), "password": q("obfs-password")});
                if typ == "hysteria2" {
                    // Current v2rayN/v2rayNG share-link extension names.
                    for (key, field) in [
                        ("minPacketSize", "min_packet_size"),
                        ("maxPacketSize", "max_packet_size"),
                    ] {
                        if query.contains_key(key) {
                            node["obfs"][field] = q(key)
                                .parse::<u16>()
                                .with_context(|| format!("无效的 {key}"))?
                                .into();
                        }
                    }
                }
            }
            if typ == "hysteria2" && query.contains_key("disable_loss_compensation") {
                node["disable_loss_compensation"] =
                    query_bool(q("disable_loss_compensation"), "disable_loss_compensation")?.into();
            }
            if typ == "hysteria2" && query.contains_key("congestion_control") {
                node["congestion_control"] = q("congestion_control").into();
            }
            if typ == "hysteria2" {
                if let Some(ports) = authority_server_ports {
                    ensure!(!query.contains_key("mport"), "节点链接重复设置跳跃端口");
                    node["server_ports"] = ports;
                } else if let Some(ports) = query.get("mport") {
                    node["server_ports"] = quic::ports(ports)?;
                }
                for field in ["hop_interval", "hop_interval_max"] {
                    if let Some(value) = query.get(field) {
                        node[field] = value.as_str().into();
                    }
                }
                for field in ["up_mbps", "down_mbps"] {
                    if let Some(value) = query.get(field) {
                        node[field] = quic::bandwidth(&json!(value))
                            .with_context(|| format!("无效的 {field}"))?
                            .into();
                    }
                }
            }
        }
        "tuic" => {
            node["uuid"] = json!(user);
            node["password"] = json!(pass);
            if !q("congestion_control").is_empty() {
                node["congestion_control"] = json!(q("congestion_control"));
            }
            for field in ["udp_relay_mode", "heartbeat"] {
                if query.contains_key(field) {
                    node[field] = q(field).into();
                }
            }
            if query.contains_key("udp_over_stream") {
                node["udp_over_stream"] =
                    query_bool(q("udp_over_stream"), "udp_over_stream")?.into();
            }
            for field in ["zero_rtt_handshake", "zero-rtt-handshake", "0rtt"] {
                if query.contains_key(field) {
                    ensure!(
                        node.get("zero_rtt_handshake").is_none(),
                        "节点链接重复设置 zero_rtt_handshake"
                    );
                    node["zero_rtt_handshake"] = query_bool(q(field), field)?.into();
                }
            }
        }
        "anytls" => {
            node["password"] = json!(if pass.is_empty() {
                user
            } else {
                format!("{user}:{pass}")
            });
            if query.contains_key("disable_reuse") {
                node["disable_reuse"] = query_bool(q("disable_reuse"), "disable_reuse")?.into();
            }
            for field in [
                "client_metadata",
                "idle_session_check_interval",
                "idle_session_timeout",
            ] {
                if let Some(value) = query.get(field) {
                    node[field] = value.as_str().into();
                }
            }
            if query.contains_key("min_idle_session") {
                node["min_idle_session"] = integer("min_idle_session")?.into();
            }
        }
        "tsubasa" => {
            node["password"] = json!(if pass.is_empty() {
                user
            } else {
                format!("{user}:{pass}")
            });
            if let Some(transport) = query.get("transport").filter(|v| !v.is_empty()) {
                ensure!(
                    transport.eq_ignore_ascii_case("udp"),
                    "Tsubasa 仅支持 UDP 传输方式，不支持 transport={transport}"
                );
            }
            if let Some(via) = query.get("via").filter(|v| !v.is_empty()) {
                bail!("Tsubasa 暂不支持多跳中继链参数 via={via}");
            }
            let explicit_mode = query.get("obfs_mode").filter(|v| !v.is_empty());
            if let Some(obfs_raw) = query.get("obfs") {
                match obfs_raw.to_ascii_lowercase().as_str() {
                    "tls" => {
                        node["obfs"] = json!(true);
                        if explicit_mode.is_none() {
                            node["obfs_mode"] = json!("tls");
                        }
                    }
                    "plain" => {
                        node["obfs"] = json!(true);
                        if explicit_mode.is_none() {
                            node["obfs_mode"] = json!("plain");
                        }
                    }
                    "none" => {
                        node["obfs"] = json!(false);
                    }
                    _ => {
                        node["obfs"] = query_bool(obfs_raw, "obfs")?.into();
                    }
                }
            }
            if let Some(mode) = explicit_mode {
                node["obfs_mode"] = mode.as_str().into();
            }
            if let Some(look) = query.get("look").filter(|v| !v.is_empty()) {
                node["look"] = look.as_str().into();
            }
            if let Some(sni) = query.get("sni").filter(|v| !v.is_empty()) {
                node["sni"] = sni.as_str().into();
            }
            if query.contains_key("fec") {
                node["fec"] = query_bool(q("fec"), "fec")?.into();
            }
            if query.contains_key("paths") {
                node["paths"] = integer("paths")?.into();
            }
            if query.contains_key("pq") {
                node["pq"] = query_bool(q("pq"), "pq")?.into();
            }
            if let Some(hop) = query.get("hop").filter(|v| !v.is_empty()) {
                node["hop"] = hop.as_str().into();
            }
            if let Some(also) = query.get("also").filter(|v| !v.is_empty()) {
                let mut entries = Vec::new();
                for part in also.split(',') {
                    let part = part.trim();
                    let ok = !part.is_empty()
                        && (part.parse::<std::net::IpAddr>().is_ok()
                            || part
                                .parse::<std::net::SocketAddr>()
                                .is_ok_and(|a| a.port() != 0));
                    ensure!(
                        ok,
                        "Tsubasa also 参数格式无效（需为逗号分隔的 IP 或 IP:端口）: {part}"
                    );
                    entries.push(part);
                }
                node["also"] = json!(entries.join(","));
            }
        }
        "naive" => {
            if !user.is_empty() {
                node["username"] = json!(user);
                node["password"] = json!(pass);
            }
            // naive+quic or ?quic=1 switches the outbound to HTTP/3.
            let quic_query = query_bool(q("quic"), "quic")?;
            let protocol_quic = q("protocol").eq_ignore_ascii_case("quic")
                || q("proto").eq_ignore_ascii_case("quic");
            let quic = u.scheme() == "naive+quic" || quic_query || protocol_quic;
            if quic {
                node["quic"] = json!(true);
                let cc = if !q("quic_congestion_control").is_empty() {
                    q("quic_congestion_control")
                } else {
                    q("congestion_control")
                };
                if !cc.is_empty() {
                    node["quic_congestion_control"] = json!(cc);
                }
                if !q("quic_session_receive_window").is_empty() {
                    node["quic_session_receive_window"] = json!(q("quic_session_receive_window"));
                }
            }
            if query.contains_key("insecure_concurrency") {
                node["insecure_concurrency"] = integer("insecure_concurrency")?.into();
            }
            if !q("stream_receive_window").is_empty() {
                node["stream_receive_window"] = json!(q("stream_receive_window"));
            }
            if !q("extra_headers").is_empty() {
                let parsed: Value = serde_json::from_str(q("extra_headers"))
                    .context("Naive extra_headers 须为 JSON 对象")?;
                ensure!(parsed.is_object(), "Naive extra_headers 须为 JSON 对象");
                node["extra_headers"] = parsed;
            }
        }
        "socks" | "http" => {
            if !user.is_empty() {
                node["username"] = json!(user);
                node["password"] = json!(pass);
            }
            if typ == "http" {
                if query.contains_key("version") {
                    node["version"] = integer("version")?.into();
                }
                if let Some(value) = query.get("disable_version_fallback") {
                    node["disable_version_fallback"] =
                        query_bool(value, "disable_version_fallback")?.into();
                }
                if let Some(path) = query.get("path") {
                    node["path"] = path.as_str().into();
                } else if !u.path().is_empty() && u.path() != "/" {
                    node["path"] = u.path().into();
                }
            } else if let Some(version) = query.get("version") {
                ensure!(matches!(version.as_str(), "" | "5"), "SOCKS 仅支持 SOCKS5");
            }
        }
        _ => {}
    }
    if let Some(network) = query.get("network") {
        node["network"] = network.as_str().into();
    }
    if matches!(typ, "shadowsocks" | "socks" | "naive" | "anytls")
        && (query.contains_key("udp_over_tcp") || query.contains_key("udp_over_tcp_version"))
    {
        let enabled = match query.get("udp_over_tcp").map(String::as_str) {
            None | Some("2") => true,
            Some(value) => query_bool(value, "udp_over_tcp")?,
        };
        node["udp_over_tcp"] = if enabled && query.contains_key("udp_over_tcp_version") {
            ensure!(
                q("udp_over_tcp") != "2",
                "节点链接重复设置 udp_over_tcp_version"
            );
            json!({"enabled": true, "version": integer("udp_over_tcp_version")?})
        } else {
            enabled.into()
        };
    }
    let security = q("security");
    ensure!(
        matches!(security, "" | "none" | "tls" | "reality"),
        "不支持的 security 参数"
    );
    if ["trojan", "hysteria2", "tuic", "anytls", "naive"].contains(&typ)
        || u.scheme() == "https"
        || ["tls", "reality"].contains(&security)
    {
        let mut tls_obj = json!({"enabled": true});
        if query.contains_key("handshake_timeout") {
            tls_obj["handshake_timeout"] = q("handshake_timeout").into();
        }
        if !q("sni").is_empty() {
            tls_obj["server_name"] = json!(q("sni"));
        }
        if query.contains_key("disable_sni") {
            tls_obj["disable_sni"] = query_bool(q("disable_sni"), "disable_sni")?.into();
        }
        let insecure = query_bool(q("insecure"), "insecure")?;
        let allow_insecure = query_bool(q("allowInsecure"), "allowInsecure")?;
        if insecure || allow_insecure {
            tls_obj["insecure"] = json!(true);
        }
        if !q("alpn").is_empty() {
            tls_obj["alpn"] = json!(q("alpn").split(',').collect::<Vec<_>>());
        }
        if !q("fp").is_empty() {
            tls_obj["utls"] = json!({"enabled": true, "fingerprint": q("fp")});
        }
        for field in ["min_version", "max_version"] {
            if !q(field).is_empty() {
                tls_obj[field] = q(field).into();
            }
        }
        for field in [
            "cipher_suites",
            "curve_preferences",
            "certificate_sha256",
            "certificate_chain_sha256",
            "certificate_public_key_sha256",
        ] {
            if !q(field).is_empty() {
                let items: Vec<&str> = q(field)
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                if items.len() == 1 {
                    tls_obj[field] = items[0].into();
                } else if !items.is_empty() {
                    tls_obj[field] = json!(items);
                }
            }
        }
        if q("security") == "reality" {
            tls_obj["reality"] =
                json!({"enabled": true, "public_key": q("pbk"), "short_id": q("sid")});
        }
        let mut optional = json!({});
        for field in tls::link_fields() {
            if query.contains_key(field) {
                optional[field] = q(field).into();
            }
        }
        tls::link(&optional, &mut tls_obj, true)?;
        node["tls"] = tls_obj;
    }
    match q("type") {
        "" | "tcp" => {}
        "ws" => {
            let mut transport = link_transport("ws", q("path"), q("host"));
            if query.contains_key("max_early_data") {
                transport["max_early_data"] = integer("max_early_data")?.into();
            }
            if !q("early_data_header_name").is_empty() {
                transport["early_data_header_name"] = q("early_data_header_name").into();
            }
            node["transport"] = transport;
        }
        "grpc" => node["transport"] = json!({"type": "grpc", "service_name": q("serviceName")}),
        "httpupgrade" => node["transport"] = link_transport("httpupgrade", q("path"), q("host")),
        "http" | "h2" => node["transport"] = link_transport("http", q("path"), q("host")),
        "xhttp" => {
            node["transport"] = xhttp::link(
                q("path"),
                q("host"),
                q("mode"),
                q("http_version"),
                q("extra"),
            )?
        }
        "quic" => node["transport"] = json!({"type": "quic"}),
        other => bail!("不支持的传输方式: {other}"),
    }
    for key in DIAL_FIELDS {
        if query.contains_key(key) {
            node[key] = if matches!(
                key,
                "disable_tcp_keep_alive" | "tcp_fast_open" | "tcp_multi_path" | "udp_fragment"
            ) {
                query_bool(q(key), key)?.into()
            } else if matches!(key, "network_type" | "fallback_network_type") {
                let items: Vec<&str> = q(key)
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                if items.len() == 1 {
                    items[0].into()
                } else {
                    json!(items)
                }
            } else {
                q(key).into()
            };
        }
    }
    let mut keepalive = json!({});
    for (alias, field) in TRANSPORT_KEEPALIVE_FIELDS {
        if query.contains_key(alias) {
            if typ == "http" && field != "permit_without_stream" {
                ensure!(node.get(field).is_none(), "节点链接重复设置 {field}");
                node[field] = q(alias).into();
                continue;
            }
            keepalive[alias] = if field == "permit_without_stream" {
                query_bool(q(alias), alias)?.into()
            } else {
                q(alias).into()
            };
        }
    }
    if !keepalive.as_object().unwrap().is_empty() {
        transport_keepalive(&keepalive, &mut node["transport"], "节点链接")?;
    }
    validate_server(&node)?;
    Ok(node)
}
