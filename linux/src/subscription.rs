use anyhow::{Context, Result, bail, ensure};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use url::Url;
mod quic;
mod ss_plugin;
mod tls;
mod xhttp;

/// Subscription format negotiation follows FlClash's Linux request identifier.
pub(crate) const USER_AGENT: &str = "FlClash/v0.9.4 clash-verge Platform/linux";

const DIAL_FIELDS: [&str; 8] = [
    "tcp_fast_open",
    "tcp_multi_path",
    "udp_fragment",
    "bind_interface",
    "connect_timeout",
    "disable_tcp_keep_alive",
    "tcp_keep_alive",
    "tcp_keep_alive_interval",
];

const TRANSPORT_KEEPALIVE_FIELDS: [(&str, &str); 8] = [
    ("idle_timeout", "idle_timeout"),
    ("idle-timeout", "idle_timeout"),
    ("ping_timeout", "ping_timeout"),
    ("ping-timeout", "ping_timeout"),
    ("permit_without_stream", "permit_without_stream"),
    ("permit-without-stream", "permit_without_stream"),
    ("grpc_permit_without_stream", "permit_without_stream"),
    ("grpc-permit-without-stream", "permit_without_stream"),
];

fn transport_keepalive(source: &Value, transport: &mut Value, context: &str) -> Result<()> {
    for (alias, field) in TRANSPORT_KEEPALIVE_FIELDS {
        if let Some(value) = source.get(alias) {
            ensure!(
                transport["type"] == "grpc"
                    || (transport["type"] == "http" && field != "permit_without_stream"),
                "{context} 的 {alias} 需要 HTTP/2 或 gRPC 传输（permit_without_stream 仅限 gRPC）"
            );
            ensure!(transport.get(field).is_none(), "{context} 重复设置 {field}");
            transport[field] = value.clone();
        }
    }
    Ok(())
}

// Share links often omit these fields or serialize their defaults as empty
// strings. Leave them absent so the transport uses `/` and the server authority.
fn link_transport(kind: &str, path: &str, host: &str) -> Value {
    let mut transport = json!({"type":kind});
    if !path.is_empty() {
        transport["path"] = path.into();
    }
    if !host.is_empty() {
        if kind == "ws" {
            transport["headers"] = json!({"Host":host});
        } else {
            transport["host"] = host.into();
        }
    }
    transport
}

fn single_transport_text<'a>(value: &'a Value, field: &str) -> Result<&'a str> {
    value
        .as_str()
        .or_else(|| {
            let values = value.as_array()?;
            (values.len() == 1).then(|| values[0].as_str()).flatten()
        })
        .with_context(|| format!("{field} 须为文本或仅含一个文本的列表"))
}

fn http_host_strings(value: &Value, field: &str) -> Result<Vec<String>> {
    match value {
        Value::String(value) => Ok(if value.is_empty() {
            vec![]
        } else {
            vec![value.clone()]
        }),
        Value::Array(values) => values
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .map(str::to_owned)
                    .with_context(|| format!("{field} 须为文本或文本列表"))
            })
            .collect(),
        _ => bail!("{field} 须为文本或文本列表"),
    }
}

fn http_hosts(transport: &mut Value, value: &Value) -> Result<()> {
    let hosts = http_host_strings(value, "Clash HTTP host")?;
    if !hosts.is_empty() {
        if let Some(existing) = transport.get("host") {
            ensure!(
                http_host_strings(existing, "Clash HTTP host")? == hosts,
                "Clash HTTP host 与 headers.Host 不能设置不同的服务器名"
            );
        }
        transport["host"] = if hosts.len() == 1 {
            hosts[0].clone().into()
        } else {
            hosts.into()
        };
    }
    Ok(())
}

fn decode(text: &str) -> Result<String> {
    let text: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    for e in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        if let Ok(b) = e.decode(&text) {
            return Ok(String::from_utf8(b)?);
        }
    }
    bail!("无效的 Base64 订阅")
}
fn unescape(text: &str) -> String {
    percent_encoding::percent_decode_str(text)
        .decode_utf8_lossy()
        .into_owned()
}
fn number(v: &Value) -> u64 {
    v.as_u64()
        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        .unwrap_or(0)
}

fn node_error(node: &Value, error: anyhow::Error) -> String {
    let message = redact_node_error(node, &format!("{error:#}"));
    if let Some(name) = node
        .get("name")
        .or_else(|| node.get("tag"))
        .and_then(Value::as_str)
    {
        if message.starts_with("节点「") {
            message
        } else {
            format!("节点「{name}」：{message}")
        }
    } else {
        message
    }
}

fn redact_node_error(node: &Value, message: &str) -> String {
    fn secrets(value: &Value, sensitive: bool, output: &mut Vec<String>) {
        match value {
            Value::Object(fields) => {
                for (key, value) in fields {
                    let key = key.to_ascii_lowercase();
                    secrets(
                        value,
                        sensitive
                            || key.contains("password")
                            || key.contains("secret")
                            || key.contains("key")
                            || key.contains("certificate")
                            || matches!(key.as_str(), "uuid" | "id" | "server" | "add" | "source"),
                        output,
                    );
                }
            }
            Value::Array(values) => {
                for value in values {
                    secrets(value, sensitive, output);
                }
            }
            Value::String(value) if sensitive && !value.is_empty() => output.push(value.clone()),
            _ => {}
        }
    }
    let mut values = Vec::new();
    secrets(node, false, &mut values);
    values.sort_by_key(|value| std::cmp::Reverse(value.len()));
    let mut message = message.to_owned();
    for value in values {
        if value.len() >= 4 {
            message = message.replace(&value, "[已隐藏]");
        } else {
            for quoted in [
                format!("\"{value}\""),
                format!("'{value}'"),
                format!("`{value}`"),
            ] {
                message = message.replace(&quoted, "[已隐藏]");
            }
        }
    }
    message
        .chars()
        .filter(|c| !c.is_control())
        .take(500)
        .collect()
}

fn query_bool(value: &str, key: &str) -> Result<bool> {
    match value {
        "" | "0" | "false" => Ok(false),
        "1" | "true" => Ok(true),
        _ => bail!("节点链接的 {key} 参数须为 0、1、false 或 true"),
    }
}

pub fn parse(body: &str) -> Result<Vec<Value>> {
    parse_inner(body, false).map(|(nodes, _)| nodes)
}

/// Subscription downloads and scheduled refreshes keep every usable node and
/// report the rest. This mirrors the Android app: one exotic proxy should not
/// discard an otherwise usable subscription.
pub fn parse_with_skips(body: &str) -> Result<(Vec<Value>, Vec<String>)> {
    parse_inner(body, true)
}

fn parse_inner(body: &str, tolerant: bool) -> Result<(Vec<Value>, Vec<String>)> {
    let body = body.trim_start_matches('\u{feff}').trim();
    let mut skipped = vec![];
    if let Ok(value) = serde_yaml::from_str::<Value>(body)
        && let Some(items) = value
            .as_array()
            .or_else(|| value["outbounds"].as_array())
            .or_else(|| value["proxies"].as_array())
    {
        let mut nodes = vec![];
        for (index, v) in items.iter().enumerate() {
            if matches!(
                v["type"].as_str(),
                Some("selector" | "urltest" | "direct" | "block" | "dns" | "reject")
            ) {
                continue;
            }
            let result = if v.get("name").is_some() {
                clash(v)
            } else {
                Ok(v.clone())
            }
            .and_then(|node| {
                crate::protocol::validate(&node)?;
                Ok(node)
            });
            match result {
                Ok(node) => nodes.push(node),
                Err(error) if tolerant => skipped.push(format!(
                    "第 {} 项（{}）：{}",
                    index + 1,
                    protocol_label(v["type"].as_str().unwrap_or("未知")),
                    node_error(v, error)
                )),
                Err(error) => bail!("{}", node_error(v, error)),
            }
        }
        return finish_nodes(nodes, skipped, tolerant);
    }
    let decoded = (!body.contains("://")).then(|| decode(body)).transpose()?;
    let mut nodes = vec![];
    for (index, line) in decoded
        .as_deref()
        .unwrap_or(body)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .enumerate()
    {
        match uri(line).and_then(|node| {
            crate::protocol::validate(&node)?;
            Ok(node)
        }) {
            Ok(node) => nodes.push(node),
            Err(error) => {
                let error = uri_error(line, error);
                if tolerant {
                    skipped.push(format!(
                        "第 {} 项（{}）：{error}",
                        index + 1,
                        protocol_label(
                            line.split_once("://")
                                .map(|(kind, _)| kind)
                                .unwrap_or("未知")
                        )
                    ));
                } else {
                    bail!("第 {} 个节点：{error}", index + 1);
                }
            }
        }
    }
    finish_nodes(nodes, skipped, tolerant)
}

fn finish_nodes(
    mut nodes: Vec<Value>,
    skipped: Vec<String>,
    tolerant: bool,
) -> Result<(Vec<Value>, Vec<String>)> {
    ensure!(
        !nodes.is_empty(),
        "订阅没有可用的节点{}",
        skip_hint(&skipped)
    );
    // Each node has already passed protocol validation. Reserve every original
    // name before numbering duplicates, so "Paris (2)" keeps its own name.
    let mut suffixes = HashMap::with_capacity(nodes.len());
    let mut duplicates = Vec::new();
    for (index, node) in nodes.iter().enumerate() {
        let tag = node["tag"].as_str().context("节点缺少名称")?;
        if suffixes.insert(tag, 2usize).is_some() {
            ensure!(tolerant, "节点名称为空或重复: {tag}");
            duplicates.push((index, tag));
        }
    }
    let mut renamed = Vec::with_capacity(duplicates.len());
    for (index, tag) in duplicates {
        let mut suffix = suffixes[tag];
        loop {
            let name = format!("{tag} ({suffix})");
            suffix += 1;
            if !suffixes.contains_key(name.as_str()) {
                suffixes.insert(tag, suffix);
                renamed.push((index, name));
                break;
            }
        }
    }
    for (index, name) in renamed {
        nodes[index]["tag"] = name.into();
    }
    Ok((nodes, skipped))
}

fn protocol_label(kind: &str) -> String {
    kind.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '+'))
        .take(24)
        .collect()
}

fn uri_error(line: &str, error: anyhow::Error) -> String {
    let mut message = format!("{error:#}");
    if let Some(body) = line.strip_prefix("vmess://") {
        if let Ok(body) = decode(body)
            && let Ok(node) = serde_json::from_str::<Value>(&body)
        {
            message = redact_node_error(&node, &message);
        }
    } else if let Ok(url) = Url::parse(line) {
        let node = json!({"username_secret":unescape(url.username()), "password":url.password().map(unescape), "server":url.host_str(), "source":line, "query_secret":url.query_pairs().map(|(_,value)|value.into_owned()).collect::<Vec<_>>()});
        message = redact_node_error(&node, &message);
    }
    message
        .chars()
        .filter(|c| !c.is_control())
        .take(500)
        .collect()
}

fn skip_hint(skipped: &[String]) -> String {
    if skipped.is_empty() {
        return String::new();
    }
    format!("（{}）", skipped_summary(skipped))
}

/// A bounded report shared by all-failed imports and partial-update logs.
/// Keep field names and explanations after ':'; group equivalent errors even
/// when they name different nodes.
pub fn skipped_summary(skipped: &[String]) -> String {
    if skipped.is_empty() {
        return String::new();
    }
    let mut seen = HashSet::new();
    let mut examples = Vec::new();
    for message in skipped {
        let key = message
            .strip_prefix("节点「")
            .and_then(|message| message.split_once('」').map(|(_, rest)| rest))
            .unwrap_or(message)
            .trim_start_matches(['：', ':', ' ']);
        if seen.insert(key) {
            let mut excerpt: String = message
                .chars()
                .filter(|c| !c.is_control())
                .take(200)
                .collect();
            if message.chars().count() > 200 {
                excerpt.push('…');
            }
            examples.push(excerpt);
            if examples.len() == 3 {
                break;
            }
        }
    }
    format!("跳过 {} 个节点：{}", skipped.len(), examples.join("；"))
}
/// User-triggered URL, app share link or node content; never a clipboard path.
pub fn import_input(input: &str) -> Result<crate::model::Subscription> {
    let input = input.trim_start_matches('\u{feff}').trim();
    ensure!(!input.is_empty(), "请粘贴订阅链接或节点内容");
    let mut source = input.to_owned();
    let mut name = None;
    if let Some(wrapped) = input.strip_prefix("hiddify://import/") {
        source = if wrapped.starts_with("http://") || wrapped.starts_with("https://") {
            wrapped.to_owned()
        } else {
            unescape(wrapped)
        };
    } else if input.starts_with("sing-box://import-remote-profile")
        || input.starts_with("clash://install-config")
    {
        let wrapped = Url::parse(input).context("导入链接无效")?;
        source = wrapped
            .query_pairs()
            .find(|(k, _)| k == "url")
            .map(|(_, v)| v.into_owned())
            .context("导入链接缺少订阅地址")?;
        name = wrapped
            .query_pairs()
            .find(|(k, _)| k == "name")
            .map(|(_, v)| v.into_owned());
        if name.is_none() {
            name = wrapped.fragment().map(unescape);
        }
    }
    if source.starts_with("http://") || source.starts_with("https://") {
        let mut url = Url::parse(&source).context("订阅地址无效")?;
        ensure!(
            url.host().is_some() && !source.contains(['\n', '\r']),
            "订阅地址无效"
        );
        if name.is_none() {
            name = url.fragment().map(unescape);
        }
        url.set_fragment(None);
        Ok(crate::model::Subscription {
            name: name
                .filter(|n| !n.trim().is_empty())
                .unwrap_or_else(|| "新订阅".into()),
            source: url.to_string(),
            ..Default::default()
        })
    } else {
        ensure!(source == input, "导入链接须指向 HTTP 或 HTTPS 订阅");
        let (nodes, import_issues) = parse_with_skips(input)?;
        let name = if nodes.len() == 1 {
            nodes[0]["tag"].as_str().unwrap_or("本地订阅").to_owned()
        } else {
            "本地订阅".into()
        };
        Ok(crate::model::Subscription {
            name,
            nodes,
            import_issues,
            auto_update: false,
            updated: crate::model::now(),
            ..Default::default()
        })
    }
}

pub fn uri(input: &str) -> Result<Value> {
    if let Some(v) = input.strip_prefix("vmess://") {
        let v: Value = serde_json::from_str(&decode(v)?)?;
        v.as_object().context("VMess 链接须为对象")?;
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
        let mut node = json!({"type":"vmess","tag":v["ps"].as_str().unwrap_or("VMess"),"server":v["add"],"server_port":number(&v["port"]),"uuid":v["id"],"security":v["scy"].as_str().filter(|value| !value.is_empty()).unwrap_or("auto")});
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
            node["tls"] = json!({"enabled":true,"server_name":v["sni"].as_str().unwrap_or("")});
            if let Some(alpn) = v["alpn"].as_str().filter(|v| !v.is_empty()) {
                node["tls"]["alpn"] = json!(alpn.split(',').collect::<Vec<_>>());
            }
            if let Some(fingerprint) = v["fp"].as_str().filter(|value| !value.is_empty()) {
                node["tls"]["utls"] = json!({"enabled":true,"fingerprint":fingerprint});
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
                node["transport"] = json!({"type":"quic"});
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
                )
            }
            "grpc" => {
                ensure!(
                    v.get("path").is_none_or(Value::is_string),
                    "VMess path 须为文本"
                );
                node["transport"] =
                    json!({"type":"grpc","service_name":v["path"].as_str().unwrap_or("")})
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
                )
            }
            other => bail!("不支持 VMess 传输: {other}"),
        };
        if TRANSPORT_KEEPALIVE_FIELDS
            .iter()
            .any(|(alias, _)| v.get(alias).is_some())
        {
            transport_keepalive(&v, &mut node["transport"], "VMess 链接")?;
        }
        validate_server(&node)?;
        return Ok(node);
    }
    let mut raw = input.to_string();
    if let Some(ss) = input.strip_prefix("ss://") {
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
            )
        }
    }
    let u = Url::parse(&raw)?;
    let typ = match u.scheme() {
        "ss" => "shadowsocks",
        "hy2" => "hysteria2",
        "socks5" => "socks",
        "https" => "http",
        // Naive is exposed as plain HTTPS/QUIC over HTTP/2 or HTTP/3.
        "naive+https" | "naive" => "naive",
        "naive+quic" => "naive",
        other => other,
    };
    ensure!(
        [
            "shadowsocks",
            "vmess",
            "vless",
            "trojan",
            "hysteria2",
            "tuic",
            "tsubasa",
            "anytls",
            "naive",
            "socks",
            "http"
        ]
        .contains(&typ),
        "不支持的节点协议: {typ}"
    );
    let server = u
        .host_str()
        .context("节点缺少服务器")?
        .trim_matches(['[', ']']);
    let port = u.port_or_known_default().unwrap_or(443);
    let tag = unescape(u.fragment().unwrap_or(server));
    let mut node = json!({"type":typ,"tag":tag,"server":server,"server_port":port});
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
            "http_version" | "http-version" if typ == "http" => "version",
            "disable-version-fallback" => "disable_version_fallback",
            "obfs-mode" => "obfs_mode",
            key => key,
        };
        ensure!(
            query.insert(key.to_owned(), value.into_owned()).is_none(),
            "节点链接包含重复参数"
        );
    }
    let q = |key: &str| query.get(key).map(String::as_str).unwrap_or_default();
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
                node["flow"] = json!(q("flow"))
            }
        }
        "trojan" | "hysteria2" => {
            node["password"] = json!(if pass.is_empty() {
                user
            } else {
                format!("{user}:{pass}")
            });
            if !q("obfs").is_empty() {
                node["obfs"] = json!({"type":q("obfs"),"password":q("obfs-password")});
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
                if let Some(ports) = query.get("mport") {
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
                node["congestion_control"] = json!(q("congestion_control"))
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
            if query.contains_key("obfs") {
                node["obfs"] = query_bool(q("obfs"), "obfs")?.into();
            }
            if let Some(mode) = query.get("obfs_mode").filter(|v| !v.is_empty()) {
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
        }
        "naive" => {
            if !user.is_empty() {
                node["username"] = json!(user);
                node["password"] = json!(pass)
            };
            // naive+quic or ?quic=1 switches the outbound to HTTP/3.
            let quic_query = query_bool(q("quic"), "quic")?;
            let quic = u.scheme() == "naive+quic" || quic_query;
            if quic {
                node["quic"] = json!(true);
                if !q("congestion_control").is_empty() {
                    node["quic_congestion_control"] = json!(q("congestion_control"))
                }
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
            json!({"enabled":true, "version":integer("udp_over_tcp_version")?})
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
        let mut tls = json!({"enabled":true});
        if query.contains_key("handshake_timeout") {
            tls["handshake_timeout"] = q("handshake_timeout").into();
        }
        if !q("sni").is_empty() {
            tls["server_name"] = json!(q("sni"))
        };
        let insecure = query_bool(q("insecure"), "insecure")?;
        let allow_insecure = query_bool(q("allowInsecure"), "allowInsecure")?;
        if insecure || allow_insecure {
            tls["insecure"] = json!(true)
        }
        if !q("alpn").is_empty() {
            tls["alpn"] = json!(q("alpn").split(',').collect::<Vec<_>>())
        };
        if !q("fp").is_empty() {
            tls["utls"] = json!({"enabled":true,"fingerprint":q("fp")})
        }
        if q("security") == "reality" {
            tls["reality"] = json!({"enabled":true,"public_key":q("pbk"),"short_id":q("sid")})
        };
        let mut optional = json!({});
        for field in tls::link_fields() {
            if query.contains_key(field) {
                optional[field] = q(field).into();
            }
        }
        tls::link(&optional, &mut tls, true)?;
        node["tls"] = tls;
    }
    match q("type") {
        "" | "tcp" => {}
        "ws" => node["transport"] = link_transport("ws", q("path"), q("host")),
        "grpc" => node["transport"] = json!({"type":"grpc","service_name":q("serviceName")}),
        "httpupgrade" => node["transport"] = link_transport("httpupgrade", q("path"), q("host")),
        "http" | "h2" => node["transport"] = link_transport("http", q("path"), q("host")),
        "xhttp" => node["transport"] = xhttp::link(q("path"), q("host"), q("mode"), q("extra"))?,
        "quic" => node["transport"] = json!({"type":"quic"}),
        other => bail!("不支持的传输方式: {other}"),
    }
    for key in DIAL_FIELDS {
        if query.contains_key(key) {
            node[key] = if matches!(
                key,
                "disable_tcp_keep_alive" | "tcp_fast_open" | "tcp_multi_path" | "udp_fragment"
            ) {
                query_bool(q(key), key)?.into()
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
fn validate_server(node: &Value) -> Result<()> {
    ensure!(
        node["server"].as_str().is_some_and(|s| !s.is_empty()),
        "节点服务器为空"
    );
    ensure!(crate::protocol::server_port(node).is_some(), "节点端口无效");
    Ok(())
}

fn clash(v: &Value) -> Result<Value> {
    v.as_object().context("Clash 节点 须为对象")?;
    let typ = match v["type"].as_str().unwrap_or("") {
        "ss" | "shadowsocks" => "shadowsocks",
        "socks5" => "socks",
        "hy2" => "hysteria2",
        "naive+https" | "naive+quic" => "naive",
        "https" => "http",
        t => t,
    };
    ensure!(
        [
            "shadowsocks",
            "vmess",
            "vless",
            "trojan",
            "hysteria2",
            "tuic",
            "tsubasa",
            "anytls",
            "naive",
            "socks",
            "http"
        ]
        .contains(&typ),
        "不支持的 Clash 协议: {typ}"
    );
    const DIAL_ALIASES: [(&str, &str); 6] = [
        ("udp-fragment", "udp_fragment"),
        ("interface-name", "bind_interface"),
        ("connect-timeout", "connect_timeout"),
        ("disable-tcp-keep-alive", "disable_tcp_keep_alive"),
        ("tcp-keep-alive", "tcp_keep_alive"),
        ("tcp-keep-alive-interval", "tcp_keep_alive_interval"),
    ];
    let tls_enabled = v["tls"] == true
        || v["type"] == "https"
        || ["trojan", "hysteria2", "tuic", "anytls", "naive"].contains(&typ);
    ensure!(
        v.get("tls").is_none_or(Value::is_boolean),
        "Clash tls 参数须为开关"
    );
    ensure!(
        v.get("udp").is_none_or(Value::is_boolean),
        "Clash udp 参数须为开关"
    );
    ensure!(
        v.get("network").is_none_or(Value::is_string),
        "Clash network 参数须为文本"
    );
    if typ == "naive" {
        ensure!(
            v.get("quic").is_none_or(Value::is_boolean),
            "Clash quic 参数须为开关"
        );
    }
    let mut n = json!({"type":typ,"tag":v["name"]});
    if typ == "shadowsocks" {
        ss_plugin::clash(v, &mut n)?;
    }
    n["server"] = v["server"].clone();
    n["server_port"] = json!(number(&v["port"]));
    quic::clash(v, typ, &mut n)?;
    if typ == "socks"
        && let Some(version) = v.get("version")
    {
        ensure!(
            matches!(version, Value::Number(n) if n.as_u64() == Some(5))
                || matches!(version.as_str(), Some("" | "5")),
            "SOCKS 仅支持 SOCKS5"
        );
    }
    if typ == "http" {
        for (source, target) in [
            ("http-version", "version"),
            ("disable-version-fallback", "disable_version_fallback"),
            ("headers", "headers"),
            ("path", "path"),
            ("idle-timeout", "idle_timeout"),
            ("ping-timeout", "ping_timeout"),
        ] {
            if let Some(value) = v.get(source) {
                n[target] = value.clone();
            }
        }
    }
    for (alias, field) in [("tfo", "tcp_fast_open"), ("mptcp", "tcp_multi_path")] {
        ensure!(
            v.get(alias).is_none() || v.get(field).is_none(),
            "Clash 节点重复设置 {field}"
        );
        if let Some(value) = v.get(alias).or_else(|| v.get(field)) {
            ensure!(value.is_boolean(), "Clash {alias} 须为开关");
            n[field] = value.clone();
        }
    }
    if typ == "hysteria2"
        && let Some(disabled) = v.get("disable-loss-compensation")
    {
        n["disable_loss_compensation"] = disabled.clone();
    }
    if typ == "vless"
        && let Some(encryption) = v.get("encryption")
    {
        n["encryption"] = encryption.clone();
    }
    if typ == "anytls" {
        if let Some(disable_reuse) = v.get("disable-reuse") {
            n["disable_reuse"] = disable_reuse.clone();
        }
        if let Some(metadata) = v.get("client-metadata") {
            n["client_metadata"] = metadata.clone();
        }
        for (source, target) in [
            ("idle-session-check-interval", "idle_session_check_interval"),
            ("idle-session-timeout", "idle_session_timeout"),
            ("min-idle-session", "min_idle_session"),
        ] {
            if let Some(value) = v.get(source) {
                n[target] = if target == "min_idle_session" {
                    value.clone()
                } else {
                    let seconds = value
                        .as_u64()
                        .with_context(|| format!("Clash {source} 须为非负整数秒"))?;
                    format!("{seconds}s").into()
                };
            }
        }
    }
    for (alias, field) in DIAL_ALIASES {
        ensure!(
            v.get(alias).is_none() || v.get(field).is_none(),
            "Clash 节点重复设置 {field}"
        );
        if let Some(value) = v.get(alias).or_else(|| v.get(field)) {
            n[field] = value.clone();
        }
    }
    if typ == "naive" {
        // Naive is HTTP/2 by default; `quic: true` switches it to HTTP/3.
        let quic = v["quic"] == true || v["type"] == "naive+quic";
        if quic {
            n["quic"] = json!(true)
        }
        if let Some(window) = v.get("quic-session-receive-window") {
            n["quic_session_receive_window"] = window.clone()
        }
        if let Some(window) = v.get("stream-receive-window") {
            n["stream_receive_window"] = window.clone()
        }
        if let Some(concurrency) = v.get("insecure-concurrency") {
            n["insecure_concurrency"] = concurrency.clone()
        }
    }
    if matches!(
        typ,
        "shadowsocks"
            | "trojan"
            | "anytls"
            | "hysteria2"
            | "tuic"
            | "tsubasa"
            | "naive"
            | "socks"
            | "http"
    ) && let Some(value) = v.get("password")
    {
        n["password"] = value.clone();
    }
    if typ == "tsubasa" {
        if let Some(obfs) = v.get("obfs") {
            ensure!(obfs.is_boolean(), "Clash obfs 参数须为开关");
            n["obfs"] = obfs.clone();
        }
        ensure!(
            v.get("obfs-mode").is_none() || v.get("obfs_mode").is_none(),
            "Clash 节点重复设置 obfs_mode"
        );
        if let Some(mode) = v.get("obfs-mode").or_else(|| v.get("obfs_mode")) {
            n["obfs_mode"] = mode.clone();
        }
        if let Some(look) = v.get("look") {
            n["look"] = look.clone();
        }
        if let Some(sni) = v.get("sni").or_else(|| v.get("servername")) {
            n["sni"] = sni.clone();
        }
        if let Some(fec) = v.get("fec") {
            ensure!(fec.is_boolean(), "Clash fec 参数须为开关");
            n["fec"] = fec.clone();
        }
        if let Some(paths) = v.get("paths") {
            n["paths"] = paths.clone();
        }
        if let Some(pq) = v.get("pq") {
            ensure!(pq.is_boolean(), "Clash pq 参数须为开关");
            n["pq"] = pq.clone();
        }
        if let Some(hop) = v.get("hop").or_else(|| v.get("hop-interval")) {
            n["hop"] = hop.clone();
        }
    }
    if matches!(typ, "naive" | "socks" | "http")
        && let Some(value) = v.get("username")
    {
        n["username"] = value.clone();
    }
    if matches!(typ, "vmess" | "vless" | "tuic")
        && let Some(value) = v.get("uuid")
    {
        n["uuid"] = value.clone();
    }
    if typ == "vless"
        && let Some(value) = v.get("flow")
    {
        n["flow"] = value.clone();
    }
    if matches!(typ, "hysteria2" | "tuic" | "naive")
        && let Some(value) = v.get("congestion-controller")
    {
        n["congestion_control"] = value.clone();
    }
    if typ == "tuic"
        && let Some(value) = v.get("udp-relay-mode")
    {
        n["udp_relay_mode"] = value.clone();
    }
    if matches!(typ, "vmess" | "vless") {
        for from in ["packet-encoding", "packet_encoding"] {
            if let Some(value) = v.get(from) {
                ensure!(
                    n.get("packet_encoding").is_none(),
                    "Clash 节点重复设置 UDP 编码"
                );
                n["packet_encoding"] = value.clone();
            }
        }
    }
    if typ == "vmess" {
        for (from, to) in [
            ("global-padding", "global_padding"),
            ("authenticated-length", "authenticated_length"),
        ] {
            if let Some(value) = v.get(from) {
                n[to] = value.clone();
            }
        }
    }
    if typ == "shadowsocks" {
        n["method"] = v["cipher"].clone();
    }
    if matches!(typ, "shadowsocks" | "anytls" | "socks" | "naive") {
        ensure!(
            v.get("udp-over-tcp").is_none() || v.get("udp_over_tcp").is_none(),
            "Clash 节点重复设置 udp-over-tcp"
        );
        let uot = v.get("udp-over-tcp").or_else(|| v.get("udp_over_tcp"));
        if let Some(uot) = uot {
            let enabled = match uot {
                Value::Bool(enabled) => *enabled,
                Value::Object(options) => match options.get("enabled") {
                    Some(value) => value
                        .as_bool()
                        .context("Clash udp-over-tcp.enabled 须为开关")?,
                    None => options.contains_key("version"),
                },
                _ => bail!("Clash udp-over-tcp 须为开关或对象"),
            };
            if enabled {
                let version = uot.get("version");
                let separate = v.get("udp-over-tcp-version");
                ensure!(
                    version.is_none() || separate.is_none(),
                    "Clash 节点重复设置 udp-over-tcp version"
                );
                n["udp_over_tcp"] = match version.or(separate) {
                    Some(version) => json!({"enabled":true, "version":version}),
                    None => true.into(),
                };
            } else if uot == false || uot["enabled"] == false {
                n["udp_over_tcp"] = false.into();
            }
        }
    };
    if matches!(typ, "shadowsocks" | "vmess" | "vless" | "trojan")
        && let Some(mux) = v.get("smux")
    {
        mux.as_object().context("Clash smux 须为对象")?;
        let mut options = json!({});
        for (from, to) in [
            ("enabled", "enabled"),
            ("protocol", "protocol"),
            ("max-connections", "max_connections"),
            ("min-streams", "min_streams"),
            ("max-streams", "max_streams"),
            ("padding", "padding"),
        ] {
            if let Some(value) = mux.get(from) {
                options[to] = value.clone();
            }
        }
        n["multiplex"] = options;
    }
    if v["udp"] == false {
        n["network"] = json!("tcp");
    }
    if typ == "vmess" {
        if let Some(cipher) = v.get("cipher") {
            ensure!(cipher.is_string(), "Clash cipher 须为文本");
        }
        n["security"] = json!(
            v["cipher"]
                .as_str()
                .filter(|v| !v.is_empty())
                .unwrap_or("auto")
        )
    }
    if tls_enabled {
        ensure!(
            v.get("skip-cert-verify").is_none_or(Value::is_boolean),
            "Clash skip-cert-verify 须为开关"
        );
        for field in ["servername", "sni", "client-fingerprint"] {
            ensure!(
                v.get(field).is_none_or(Value::is_string),
                "Clash {field} 须为文本"
            );
        }
        let mut tls = json!({"enabled":true});
        if let Some(value) = v.get("handshake-timeout") {
            tls["handshake_timeout"] = if let Some(seconds) = value.as_u64() {
                format!("{seconds}s").into()
            } else {
                value.clone()
            };
        }
        if typ == "tuic"
            && let Some(value) = v.get("disable-sni")
        {
            ensure!(value.is_boolean(), "Clash disable-sni 须为开关");
            tls["disable_sni"] = value.clone();
        }
        for (from, to) in [
            ("servername", "server_name"),
            ("sni", "server_name"),
            ("skip-cert-verify", "insecure"),
            ("alpn", "alpn"),
        ] {
            if let Some(value) = v.get(from) {
                if to == "server_name" {
                    if value == "" {
                        continue;
                    }
                    ensure!(
                        tls.get(to).is_none_or(|previous| previous == value),
                        "Clash servername 与 sni 不能设置不同的服务器名"
                    );
                }
                tls[to] = value.clone()
            }
        }
        tls::copy_optional(v, &mut tls, false, "Clash 节点")?;
        tls::clash(v, &mut tls)?;
        if let Some(ech) = v.get("ech-opts") {
            ech.as_object().context("Clash ech-opts 须为对象")?;
            let mut options = json!({"enabled":ech.get("enable").cloned().unwrap_or(json!(false))});
            for (from, to) in [
                ("config", "config"),
                ("config-path", "config_path"),
                ("query-server-name", "query_server_name"),
            ] {
                if let Some(value) = ech.get(from) {
                    options[to] = if from == "config" {
                        let text = value
                            .as_str()
                            .context("Clash ech-opts.config 须为 Base64 文本")?;
                        tls::config_pem(text, "Clash ech-opts.config")?.into()
                    } else {
                        value.clone()
                    };
                }
            }
            tls["ech"] = options;
        }
        if let Some(fp) = v.get("client-fingerprint").filter(|value| *value != "") {
            tls["utls"] = json!({"enabled":true,"fingerprint":fp})
        };
        if let Some(r) = v.get("reality-opts") {
            r.as_object().context("Clash reality-opts 须为对象")?;
            tls["reality"] = json!({"enabled":true,"public_key":r["public-key"]});
            if let Some(short_id) = r.get("short-id") {
                tls["reality"]["short_id"] = short_id.clone();
            }
        };
        n["tls"] = tls
    }
    match v["network"].as_str().unwrap_or("") {
        "" | "tcp" => {}
        "ws" => {
            if let Some(options) = v.get("ws-opts") {
                options.as_object().context("Clash ws-opts 须为对象")?;
            }
            n["transport"] = json!({"type":"ws"});
            if let Some(path) = v["ws-opts"].get("path") {
                let path = path.as_str().context("Clash ws-opts.path 须为文本")?;
                if !path.is_empty() {
                    n["transport"]["path"] = path.into();
                }
            }
            if let Some(h) = v["ws-opts"].get("headers") {
                n["transport"]["headers"] = h.clone()
            }
            for (from, to) in [
                ("max-early-data", "max_early_data"),
                ("early-data-header-name", "early_data_header_name"),
            ] {
                if let Some(value) = v["ws-opts"].get(from) {
                    n["transport"][to] = value.clone();
                }
            }
        }
        "grpc" => {
            if let Some(options) = v.get("grpc-opts") {
                options.as_object().context("Clash grpc-opts 须为对象")?;
            }
            let mut transport = json!({"type":"grpc"});
            if let Some(service_name) = v["grpc-opts"].get("grpc-service-name") {
                transport["service_name"] = service_name.clone();
            }
            transport_keepalive(&v["grpc-opts"], &mut transport, "Clash grpc-opts")?;
            transport_keepalive(v, &mut transport, "Clash 节点")?;
            n["transport"] = transport;
        }
        network @ ("http" | "h2") => {
            let mut transport = json!({"type":"http"});
            let options = &v[if network == "h2" {
                "h2-opts"
            } else {
                "http-opts"
            }];
            if !options.is_null() {
                options.as_object().context("Clash HTTP 传输 须为对象")?;
            }
            if let Some(path) = options.get("path") {
                let path = single_transport_text(path, "Clash HTTP path")?;
                if !path.is_empty() {
                    transport["path"] = json!(path);
                }
            }
            if let Some(method) = options.get("method") {
                let method = method.as_str().context("Clash HTTP method 须为文本")?;
                if !method.is_empty() {
                    transport["method"] = method.into();
                }
            }
            if network == "http" && transport.get("method").is_none() {
                transport["method"] = "GET".into();
            }
            if let Some(headers) = options.get("headers") {
                let headers = headers.as_object().context("Clash HTTP headers 须为对象")?;
                let mut extra = headers.clone();
                // The transport exposes Host separately from other headers.
                for (name, value) in headers {
                    if name.eq_ignore_ascii_case("host") {
                        http_hosts(&mut transport, value)?;
                        extra.remove(name);
                    }
                }
                if !extra.is_empty() {
                    transport["headers"] = json!(extra);
                }
            }
            if let Some(host) = options.get("host") {
                http_hosts(&mut transport, host)?;
            }
            transport_keepalive(options, &mut transport, "Clash HTTP 传输")?;
            n["transport"] = transport
        }
        "httpupgrade" => {
            if let Some(options) = v.get("http-opts") {
                options.as_object().context("Clash HTTPUpgrade 须为对象")?;
                if let Some(headers) = options.get("headers") {
                    headers
                        .as_object()
                        .context("Clash HTTPUpgrade headers 须为对象")?;
                }
            }
            let mut transport = json!({"type":"httpupgrade"});
            if let Some(path) = v["http-opts"].get("path") {
                let path = single_transport_text(path, "Clash HTTPUpgrade path")?;
                if !path.is_empty() {
                    transport["path"] = path.into();
                }
            }
            if let Some(host) = v["http-opts"]["headers"].get("Host") {
                let host = single_transport_text(host, "Clash HTTPUpgrade Host")?;
                if !host.is_empty() {
                    transport["host"] = host.into();
                }
            }
            n["transport"] = transport
        }
        "xhttp" => n["transport"] = xhttp::clash(&v["xhttp-opts"])?,
        "quic" => n["transport"] = json!({"type":"quic"}),
        other => bail!("不支持的 Clash 传输: {other}"),
    }
    if typ == "hysteria2" {
        let mut obfs = serde_json::Map::new();
        for (key, field) in [
            ("obfs", "type"),
            ("obfs-password", "password"),
            ("obfs-min-packet-size", "min_packet_size"),
            ("obfs-max-packet-size", "max_packet_size"),
        ] {
            if let Some(value) = v.get(key) {
                obfs.insert(field.into(), value.clone());
            }
        }
        if !obfs.is_empty() {
            n["obfs"] = obfs.into();
        }
    }
    validate_server(&n)?;
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn clash_http_and_h2_keep_host_path_and_headers() {
        let nodes = parse(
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
        assert!(parse(&source.to_string()).is_err());
        let (nodes, skipped) = parse_with_skips(&source.to_string()).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0]["tag"], "plain");
        assert_eq!(skipped.len(), 1);
        assert!(skipped[0].contains("plugin"));
    }

    #[test]
    fn import_links_and_local_content_keep_their_meaning() {
        for input in [
            "https://example.com/sub?token=x%2Fy#%E8%AE%A2%E9%98%85",
            "hiddify://import/https://example.com/sub?token=x%2Fy#%E8%AE%A2%E9%98%85",
            "hiddify://import/https%3A%2F%2Fexample.com%2Fsub%3Ftoken%3Dx%252Fy%23%E8%AE%A2%E9%98%85",
            "sing-box://import-remote-profile?url=https%3A%2F%2Fexample.com%2Fsub%3Ftoken%3Dx%252Fy&name=%E8%AE%A2%E9%98%85",
        ] {
            let sub = import_input(input).unwrap();
            assert_eq!(sub.name, "订阅");
            assert_eq!(sub.source, "https://example.com/sub?token=x%2Fy");
            assert!(sub.auto_update);
        }
        let local = import_input("\u{feff}{\"outbounds\":[{\"type\":\"socks\",\"tag\":\"本地\",\"server\":\"127.0.0.1\",\"server_port\":1080}]}").unwrap();
        assert!(local.source.is_empty() && !local.auto_update);
        assert_eq!(local.nodes.len(), 1);
        for invalid in [
            "",
            "[]",
            "/etc/passwd",
            "hiddify://import/file:///etc/passwd",
            "sing-box://import-remote-profile?url=file%3A%2F%2F%2Fetc%2Fpasswd",
            "https://example.com/a\nhttps://example.com/b",
        ] {
            assert!(import_input(invalid).is_err(), "accepted {invalid}");
        }
    }
    #[test]
    fn formats() {
        for text in [
            r#"{"outbounds":[{"type":"socks","tag":"local","server":"127.0.0.1","server_port":1080},{"type":"direct","tag":"direct"}]}"#,
            "proxies:\n- name: test\n  type: ss\n  server: example.com\n  port: 443\n  cipher: aes-128-gcm\n  password: secret",
            "vless://00000000-0000-4000-8000-000000000001@example.com:443?security=tls&sni=example.com#demo",
        ] {
            assert_eq!(parse(text).unwrap().len(), 1)
        }
    }
    #[test]
    fn base64_and_auth() {
        let link = format!(
            "ss://{}@example.com:443#node",
            STANDARD_NO_PAD.encode("aes-128-gcm:p:a:ss")
        );
        let p = parse(&STANDARD.encode(link)).unwrap();
        assert_eq!(p[0]["password"], "p:a:ss");
    }
    #[test]
    fn rejects_bad_nodes() {
        assert!(parse("fake://x@host:1").is_err());
        assert!(parse(r#"[{"type":"direct","tag":"a"},{"type":"direct","tag":"a"}]"#).is_err())
    }
}

#[cfg(test)]
mod protocol_tests {
    use super::*;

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
    fn reality_uses_default_firefox_without_changing_authentication() {
        let node = uri("vless://00000000-0000-4000-8000-000000000001@example.com:443?security=reality&pbk=CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk&sid=ab#R").unwrap();
        assert_eq!(
            node["tls"]["reality"]["public_key"],
            "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk"
        );
        crate::protocol::validate(&node).unwrap();
        let converted = crate::protocol::convert_outbound(node, "fixture").unwrap();
        let reality = &converted["client_chains"][0]["chain"][0]["protocol"];
        assert_eq!(reality["fingerprint"], "firefox");
        assert_eq!(reality["short_id"], "ab");
    }

    #[test]
    fn vmess_and_vless_support_the_documented_transports() {
        let h2 = uri("vless://00000000-0000-4000-8000-000000000001@example.com:443?type=h2&host=example.com&path=%2Fh2#V").unwrap();
        crate::protocol::validate(&h2).unwrap();
        assert_eq!(h2["transport"]["type"], "http");
        assert_eq!(h2["transport"]["path"], "/h2");

        let unsupported = uri("vless://uuid@example.com:443?type=kcp#V").unwrap_err();
        assert!(unsupported.to_string().contains("传输"));
    }

    #[test]
    fn clash_anytls_naive_and_new_fields_convert() {
        let source = json!({"proxies":[
            {"name":"any","type":"anytls","server":"a.example.com","port":443,"password":"p","sni":"a.example.com"},
            {"name":"n2","type":"naive","server":"n.example.com","port":443,"username":"u","password":"p","sni":"n.example.com"},
            {"name":"n3","type":"naive+quic","server":"n.example.com","port":443,"username":"u","password":"p","congestion-controller":"bbr"},
            {"name":"v","type":"vless","server":"v.example.com","port":443,"uuid":"00000000-0000-4000-8000-000000000001","network":"h2","tls":true,"h2-opts":{"host":"v.example.com","path":"/h2"},"packet-encoding":"xudp"}
        ]});
        let nodes = parse(&source.to_string()).unwrap();
        assert_eq!(nodes[0]["type"], "anytls");
        assert_eq!(nodes[1]["type"], "naive");
        assert_eq!(nodes[1]["tls"]["enabled"], true);
        assert_eq!(nodes[2]["quic"], true);
        assert_eq!(nodes[2]["congestion_control"], "bbr");
        assert_eq!(nodes[3]["packet_encoding"], "xudp");
        assert_eq!(nodes[3]["transport"]["type"], "http");
    }

    #[test]
    fn unsupported_lines_are_skipped_with_a_report() {
        let body = [
            "ss://YWVzLTEyOC1nY206c2VjcmV0@example.com:8388#SS",
            "ssh://user:pass@example.com:22#SSH",
            "trojan://secret@example.com:443?sni=example.com#Trojan",
        ]
        .join("\n");
        // Downloads keep the two usable nodes and report the rest.
        let (nodes, skipped) = parse_with_skips(&body).unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(skipped.len(), 1);
        // Manual editing stays strict so a typo is not silently dropped.
        let error = format!("{:#}", parse(&body).unwrap_err());
        assert!(error.contains("不支持的节点协议"), "{error}");
    }

    #[test]
    fn a_subscription_with_no_usable_nodes_explains_why() {
        let error = parse_with_skips("ssh://user:pass@example.com:22#SSH\nssh://b@c:22#D")
            .unwrap_err()
            .to_string();
        assert!(error.contains("跳过 2 个"), "{error}");
    }

    #[test]
    fn protocols_outside_the_android_app_are_rejected() {
        for link in [
            "shadowtls://p@example.com:443?version=3#ST",
            "snell://p@example.com:443?version=6#S",
            "ssh://user:pass@example.com:22#S",
            "hysteria://secret@example.com:443#H",
            "wireguard://key@example.com:51820?publickey=x&address=10.0.0.2%2F32#W",
        ] {
            assert!(uri(link).is_err(), "accepted {link}");
        }
    }
}

#[cfg(test)]
mod native_validation_tests {
    use super::*;
    #[test]
    fn rejects_raw_json_unsupported_options_too() {
        let source = json!({"outbounds":[{"type":"vless","tag":"invalid-fingerprint","server":"example.com","server_port":443,"uuid":"00000000-0000-4000-8000-000000000001","tls":{"enabled":true,"utls":{"enabled":true,"fingerprint":true}}},{"type":"socks","tag":"local","server":"127.0.0.1","server_port":1080}]});
        assert!(parse(&source.to_string()).is_err());
        let (nodes, skipped) = parse_with_skips(&source.to_string()).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(skipped.len(), 1);
        assert!(skipped[0].contains("fingerprint"));
    }
}

#[cfg(test)]
mod import_boundary_tests {
    use super::*;

    #[test]
    fn unsupported_plugin_options_are_reported_without_silent_expansion() {
        let plain = "ss://YWVzLTEyOC1nY206c2VjcmV0@example.com:8388#plain";
        for plugin in ["shadow-tls", "obfs-local", "v2ray-plugin", "unknown-plugin"] {
            let link = format!(
                "ss://YWVzLTEyOC1nY206c2VjcmV0@example.com:443?plugin={plugin}%3Bhost%3Dfront.example%3Bpassword%3Dsecret%3Bversion%3D3#plugin"
            );
            assert!(uri(&link).unwrap_err().to_string().contains("plugin"));
            let (nodes, skipped) = parse_with_skips(&format!("{link}\n{plain}")).unwrap();
            assert_eq!(nodes.len(), 1);
            assert_eq!(nodes[0]["tag"], "plain");
            assert_eq!(skipped.len(), 1);
            assert!(skipped[0].contains("plugin"));
            let clash = json!({"proxies":[
                {"type":"ss","name":"plugin","server":"example.com","port":443,"cipher":"aes-128-gcm","password":"secret","plugin":plugin,"plugin-opts":{"host":"front.example","password":"secret","version":3}},
                {"type":"ss","name":"plain","server":"example.com","port":443,"cipher":"aes-128-gcm","password":"secret"}
            ]});
            assert!(parse(&clash.to_string()).is_err());
            let (nodes, skipped) = parse_with_skips(&clash.to_string()).unwrap();
            assert_eq!(nodes.len(), 1);
            assert_eq!(nodes[0]["tag"], "plain");
            assert!(nodes[0].get("detour").is_none());
            assert_eq!(skipped.len(), 1);
        }
    }

    #[test]
    fn uri_conversion_ignores_extra_parameters_and_rejects_invalid_used_values() {
        for query in [
            "unknown_option=1",
            "type=grpc&path=ignored",
            "type=tcp&host=ignored",
            "plugin_opts=ignored",
            "alterId=0&cipher=auto",
        ] {
            let link = format!(
                "vless://00000000-0000-4000-8000-000000000001@example.com:443?{query}#lenient"
            );
            assert!(uri(&link).is_ok(), "rejected harmless parameters: {query}");
        }
        for query in [
            "security=unimplemented",
            "security=tls&insecure=maybe",
            "type=ws&type=tcp",
        ] {
            let link = format!(
                "vless://00000000-0000-4000-8000-000000000001@example.com:443?{query}#strict"
            );
            assert!(uri(&link).is_err(), "accepted invalid parameters: {query}");
        }
        let mut vmess = json!({"v":"2","ps":"VMess","add":"example.com","port":"443","id":"00000000-0000-4000-8000-000000000001","net":"tcp","type":"none","host":"","path":"","tls":"","scy":"aes-128-gcm"});
        let link = |v: &Value| format!("vmess://{}", STANDARD.encode(v.to_string()));
        assert_eq!(parse(&link(&vmess)).unwrap()[0]["security"], "aes-128-gcm");
        vmess["aid"] = json!("0");
        vmess["extra_unused_field"] = json!(true);
        assert_eq!(parse(&link(&vmess)).unwrap()[0]["security"], "aes-128-gcm");
    }

    #[test]
    fn clash_ignores_unused_fields_and_keeps_validating_used_fields() {
        let base = json!({
            "type": "vless",
            "name": "vless-extra",
            "server": "example.com",
            "port": 443,
            "uuid": "00000000-0000-4000-8000-000000000001",
            "tls": true,
            "servername": "example.com"
        });
        for (field, value) in [
            ("cipher", json!("auto")),
            ("alterId", json!(0)),
            ("alterid", json!(0)),
            ("alter-id", json!(0)),
            ("alter_id", json!(0)),
            ("unknown_option", json!(true)),
            ("xudp", json!(true)),
            ("dialer-proxy", json!("relay")),
            ("detour", json!("discarded-node")),
            ("password", json!("unused-on-vless")),
            ("ws-opts", json!({"path": "/ignored-on-tcp"})),
        ] {
            let mut node = base.clone();
            node[field] = value;
            let parsed = parse(&json!({"proxies": [node]}).to_string())
                .unwrap_or_else(|err| panic!("rejected Clash VLESS {field}: {err:#}"));
            assert_eq!(parsed.len(), 1);
            assert_eq!(parsed[0]["type"], "vless");
            assert!(parsed[0].get(field).is_none());
        }
        let mut http_extra = base.clone();
        http_extra["network"] = json!("http");
        http_extra["http-opts"] = json!({"path": "/a", "unknown_transport_option": true});
        assert!(parse(&json!({"proxies": [http_extra]}).to_string()).is_ok());

        for (field, value) in [
            ("client-fingerprint", json!(true)),
            ("network", json!("kcp")),
            ("udp", json!("not a boolean")),
        ] {
            let mut node = base.clone();
            node[field] = value;
            assert!(
                parse(&json!({"proxies": [node]}).to_string()).is_err(),
                "accepted invalid {field}"
            );
        }
        let mut bad_http = base.clone();
        bad_http["network"] = json!("http");
        bad_http["http-opts"] = json!({"path": ["/a", "/b"]});
        assert!(parse(&json!({"proxies": [bad_http]}).to_string()).is_err());

        for protocol in ["shadowtls", "snell"] {
            let mut node = base.clone();
            node["type"] = protocol.into();
            assert!(parse(&json!({"proxies": [node]}).to_string()).is_err());
        }
    }

    #[test]
    fn tsubasa_uri_clash_and_json_roundtrip_and_validate() {
        let link = "tsubasa://my%3Apass@example.com:8443?obfs=1&obfs-mode=plain&fec=true&paths=4&pq=0#Tsubasa%20Demo";
        let from_uri = parse(link).unwrap();
        assert_eq!(from_uri.len(), 1);
        assert_eq!(from_uri[0]["type"], "tsubasa");
        assert_eq!(from_uri[0]["tag"], "Tsubasa Demo");
        assert_eq!(from_uri[0]["password"], "my:pass");
        assert_eq!(from_uri[0]["obfs"], true);
        assert_eq!(from_uri[0]["obfs_mode"], "plain");
        assert_eq!(from_uri[0]["fec"], true);
        assert_eq!(from_uri[0]["paths"], 4);
        assert_eq!(from_uri[0]["pq"], false);

        let clash_doc = json!({"proxies": [{
            "name": "Tsubasa Clash",
            "type": "tsubasa",
            "server": "example.com",
            "port": 443,
            "password": "secret",
            "obfs": true,
            "obfs-mode": "tls",
            "fec": true,
            "paths": 2,
            "pq": true,
            "udp": false
        }]});
        let from_clash = parse(&clash_doc.to_string()).unwrap();
        assert_eq!(from_clash.len(), 1);
        assert_eq!(from_clash[0]["type"], "tsubasa");
        assert_eq!(from_clash[0]["network"], "tcp");
        assert_eq!(from_clash[0]["obfs_mode"], "tls");
        assert_eq!(from_clash[0]["paths"], 2);

        let json_doc = json!({"outbounds": [{
            "type": "tsubasa",
            "tag": "Tsubasa JSON",
            "server": "example.com",
            "server_port": 443,
            "password": "secret",
            "obfs": false,
            "fec": false,
            "paths": 1,
            "pq": true
        }]});
        let from_json = parse(&json_doc.to_string()).unwrap();
        assert_eq!(from_json.len(), 1);
        assert_eq!(from_json[0]["type"], "tsubasa");

        let quic_link = "tsubasa://secret@example.com:443?look=quic&sni=www.bing.com&hop=10m&paths=2#Tsubasa%20QUIC";
        let from_quic = parse(quic_link).unwrap();
        assert_eq!(from_quic.len(), 1);
        assert_eq!(from_quic[0]["look"], "quic");
        assert_eq!(from_quic[0]["sni"], "www.bing.com");
        assert_eq!(from_quic[0]["hop"], "10m");

        assert!(parse("tsubasa://secret@example.com:443?paths=17#BadPaths").is_err());
        assert!(parse("tsubasa://secret@example.com:443?obfs_mode=quic#BadMode").is_err());
        assert!(parse("tsubasa://secret@example.com:443?look=quic&obfs=1#BadCombo").is_err());
        assert!(parse("tsubasa://secret@example.com:443?look=quic&pq=0#BadPq").is_err());
        assert!(parse("tsubasa://secret@example.com:443?sni=www.bing.com#SniNoLook").is_err());
        assert!(parse("tsubasa://secret@example.com:443?hop=5s#HopTooShort").is_err());
        assert!(parse("tsubasa://secret@example.com:443?security=tls#BadTls").is_err());
    }
}
