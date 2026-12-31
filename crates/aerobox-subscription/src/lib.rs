//! Shared subscription parser for AeroBox Linux and Android.
//!
//! Translates Clash/Mihomo YAML, sing-box JSON, SIP008 Shadowsocks JSON,
//! Base64-wrapped documents, and proxy share URIs into canonical sing-box JSON
//! outbounds validated against `aerobox-config` and the caller's runtime check.
#![forbid(unsafe_code)]

mod clash;
pub mod info;
pub mod metadata;
mod quic;
mod ss_plugin;
mod tls;
mod uri;
mod xhttp;

use anyhow::{Context, Result, bail, ensure};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use url::Url;

pub use uri::uri;

/// Subscription format negotiation follows FlClash's request identifier.
pub const USER_AGENT: &str = "FlClash/v0.9.4 clash-verge Platform/linux";

pub const SUPPORTED_PROTOCOLS: &[&str] = &[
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
    "http",
];

pub(crate) const DIAL_FIELDS: [&str; 12] = [
    "tcp_fast_open",
    "tcp_multi_path",
    "udp_fragment",
    "bind_interface",
    "connect_timeout",
    "disable_tcp_keep_alive",
    "tcp_keep_alive",
    "tcp_keep_alive_interval",
    "network_strategy",
    "network_type",
    "fallback_network_type",
    "fallback_delay",
];

pub(crate) const TRANSPORT_KEEPALIVE_FIELDS: [(&str, &str); 8] = [
    ("idle_timeout", "idle_timeout"),
    ("idle-timeout", "idle_timeout"),
    ("ping_timeout", "ping_timeout"),
    ("ping-timeout", "ping_timeout"),
    ("permit_without_stream", "permit_without_stream"),
    ("permit-without-stream", "permit_without_stream"),
    ("grpc_permit_without_stream", "permit_without_stream"),
    ("grpc-permit-without-stream", "permit_without_stream"),
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SkippedNode {
    pub index: usize,
    pub protocol: String,
    pub reason: String,
}

impl SkippedNode {
    pub fn format_message(&self) -> String {
        format!("第 {} 项（{}）：{}", self.index, self.protocol, self.reason)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ParseOutcome {
    pub nodes: Vec<Value>,
    pub skipped: Vec<SkippedNode>,
}

/// Strip local filesystem paths from untrusted subscription nodes so remote
/// subscriptions, QR codes, or deep links cannot point the core at local files.
pub fn strip_untrusted_local_paths(node: &mut Value) {
    let Some(obj) = node.as_object_mut() else {
        return;
    };
    if let Some(tls) = obj.get_mut("tls").and_then(Value::as_object_mut) {
        tls.remove("certificate_path");
        tls.remove("client_certificate_path");
        tls.remove("client_key_path");
        if let Some(ech) = tls.get_mut("ech").and_then(Value::as_object_mut) {
            ech.remove("config_path");
        }
    }
    let is_v2ray_plugin = obj
        .get("plugin")
        .and_then(Value::as_str)
        .is_some_and(|p| p.eq_ignore_ascii_case("v2ray-plugin"));
    if is_v2ray_plugin && let Some(opts) = obj.get("plugin_opts").and_then(Value::as_str) {
        let mut entries = Vec::new();
        let mut current = String::new();
        let mut escaped = false;
        for ch in opts.chars() {
            if escaped {
                current.push('\\');
                current.push(ch);
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == ';' {
                entries.push(std::mem::take(&mut current));
            } else {
                current.push(ch);
            }
        }
        if escaped {
            current.push('\\');
        }
        if !current.is_empty() {
            entries.push(current);
        }
        let filtered: Vec<_> = entries
            .into_iter()
            .filter(|entry| {
                let key = entry.split('=').next().unwrap_or("").trim();
                !key.eq_ignore_ascii_case("cert")
            })
            .collect();
        if filtered.is_empty() {
            obj.remove("plugin_opts");
        } else {
            obj.insert("plugin_opts".into(), Value::String(filtered.join(";")));
        }
    }
}

/// Convert an imported node once so each host can run its native client validator.
pub fn convert_subscription_outbound(node: &Value) -> Result<Value> {
    ensure!(
        node.get("domain_resolver").is_none(),
        "节点域名解析由设置中的直连 DNS 控制，不支持单节点 domain_resolver"
    );
    let kind = node["type"].as_str().unwrap_or_default();
    ensure!(
        SUPPORTED_PROTOCOLS.contains(&kind),
        "不支持的节点协议：{kind}"
    );
    let name = node["tag"].as_str().unwrap_or("未命名节点");
    Ok(aerobox_config::convert_outbound(
        node.clone(),
        &format!("节点「{name}」"),
    )?)
}

/// Structural validator for callers without a native client validator.
pub fn validate_outbound(node: &Value) -> Result<()> {
    convert_subscription_outbound(node).map(drop)
}

/// Strict parser for manual editing and exact validation: fails on the first
/// invalid node, duplicate tags, or empty result.
pub fn parse<F>(body: &str, validate: F) -> Result<Vec<Value>>
where
    F: Fn(&Value) -> Result<()>,
{
    let outcome = parse_inner(body, false, &validate)?;
    finish_nodes(outcome.nodes, outcome.skipped, false).map(|(nodes, _)| nodes)
}

/// Tolerant parser for subscription downloads: keeps every valid node,
/// disambiguates duplicate tags, and returns formatted skip reasons.
pub fn parse_with_skips<F>(body: &str, validate: F) -> Result<(Vec<Value>, Vec<String>)>
where
    F: Fn(&Value) -> Result<()>,
{
    let outcome = parse_inner(body, true, &validate)?;
    finish_nodes(outcome.nodes, outcome.skipped, true)
}

/// Tolerant parser returning raw validated outbounds and structured skip
/// diagnostics without renaming duplicate tags or failing on zero valid nodes.
pub fn parse_tolerant<F>(body: &str, validate: F) -> Result<ParseOutcome>
where
    F: Fn(&Value) -> Result<()>,
{
    let trimmed = body.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Ok(ParseOutcome {
            nodes: Vec::new(),
            skipped: Vec::new(),
        });
    }
    match parse_inner(trimmed, true, &validate) {
        Ok(outcome) => Ok(outcome),
        Err(error) => Ok(ParseOutcome {
            nodes: Vec::new(),
            skipped: vec![SkippedNode {
                index: 1,
                protocol: "未知".into(),
                reason: format!("{error:#}")
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(500)
                    .collect(),
            }],
        }),
    }
}

enum StructuredFormat {
    Clash,
    Json,
    Sip008,
    Mixed,
}

fn parse_structured(body: &str) -> Option<(StructuredFormat, Vec<Value>)> {
    let value = serde_yaml::from_str::<Value>(body).ok()?;
    if let Some(items) = value.as_array() {
        return Some((StructuredFormat::Mixed, items.clone()));
    }
    let object = value.as_object()?;
    if let Some(items) = object.get("proxies").and_then(Value::as_array) {
        return Some((StructuredFormat::Clash, items.clone()));
    }
    if let Some(items) = object.get("outbounds").and_then(Value::as_array) {
        return Some((StructuredFormat::Json, items.clone()));
    }
    if let Some(items) = object.get("servers").and_then(Value::as_array) {
        return Some((StructuredFormat::Sip008, items.clone()));
    }
    if object.get("type").is_some()
        && !object.contains_key("proxies")
        && !object.contains_key("outbounds")
        && !object.contains_key("servers")
    {
        return Some((StructuredFormat::Mixed, vec![value]));
    }
    None
}

fn parse_inner<F>(body: &str, tolerant: bool, validate: &F) -> Result<ParseOutcome>
where
    F: Fn(&Value) -> Result<()>,
{
    let body = body.trim_start_matches('\u{feff}').trim();
    if let Some((format, items)) = parse_structured(body) {
        return parse_structured_items(format, items, tolerant, validate);
    }
    let decoded = (!body.contains("://")).then(|| decode(body)).transpose()?;
    let content = decoded
        .as_deref()
        .unwrap_or(body)
        .trim_start_matches('\u{feff}')
        .trim();
    if decoded.is_some()
        && let Some((format, items)) = parse_structured(content)
    {
        return parse_structured_items(format, items, tolerant, validate);
    }
    let mut nodes = Vec::new();
    let mut skipped = Vec::new();
    for (index, line) in content
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .enumerate()
    {
        match uri(line).and_then(|node| {
            validate(&node)?;
            Ok(node)
        }) {
            Ok(node) => nodes.push(node),
            Err(error) => {
                let reason = uri_error(line, error);
                if tolerant {
                    skipped.push(SkippedNode {
                        index: index + 1,
                        protocol: protocol_label(
                            line.split_once("://")
                                .map(|(kind, _)| kind)
                                .unwrap_or("未知"),
                        ),
                        reason,
                    });
                } else {
                    bail!("第 {} 个节点：{reason}", index + 1);
                }
            }
        }
    }
    Ok(ParseOutcome { nodes, skipped })
}

fn parse_structured_items<F>(
    format: StructuredFormat,
    items: Vec<Value>,
    tolerant: bool,
    validate: &F,
) -> Result<ParseOutcome>
where
    F: Fn(&Value) -> Result<()>,
{
    let mut nodes = Vec::new();
    let mut skipped = Vec::new();
    for (index, v) in items.iter().enumerate() {
        if matches!(
            v["type"].as_str(),
            Some("selector" | "urltest" | "direct" | "block" | "dns" | "reject")
        ) {
            continue;
        }
        let result = match format {
            StructuredFormat::Clash => clash::parse(v),
            StructuredFormat::Sip008 => normalize_sip008(v),
            StructuredFormat::Json | StructuredFormat::Mixed => {
                if v.get("name").is_some()
                    && v.get("tag").is_none()
                    && v.get("server_port").is_none()
                {
                    clash::parse(v)
                } else {
                    normalize_json(v)
                }
            }
        }
        .and_then(|node| {
            validate(&node)?;
            Ok(node)
        });
        match result {
            Ok(node) => nodes.push(node),
            Err(error) if tolerant => skipped.push(SkippedNode {
                index: index + 1,
                protocol: protocol_label(v["type"].as_str().unwrap_or(
                    if matches!(format, StructuredFormat::Sip008) {
                        "shadowsocks"
                    } else {
                        "未知"
                    },
                )),
                reason: node_error(v, error),
            }),
            Err(error) => bail!("{}", node_error(v, error)),
        }
    }
    Ok(ParseOutcome { nodes, skipped })
}

fn normalize_json(v: &Value) -> Result<Value> {
    let mut obj = v.as_object().context("节点须为对象")?.clone();
    if let Some(detour) = obj.get("detour") {
        ensure!(
            detour.as_str().is_some_and(str::is_empty),
            "不支持代理链 detour"
        );
        obj.remove("detour");
    }
    if let Some(kind) = obj.get("type").and_then(Value::as_str).map(str::to_owned) {
        match kind.as_str() {
            "ss" => {
                obj.insert("type".into(), "shadowsocks".into());
            }
            "hy2" => {
                obj.insert("type".into(), "hysteria2".into());
            }
            "socks5" => {
                obj.insert("type".into(), "socks".into());
            }
            "https" => {
                obj.insert("type".into(), "http".into());
                if !obj.contains_key("tls") {
                    obj.insert("tls".into(), json!({"enabled": true}));
                }
            }
            "naive+https" => {
                obj.insert("type".into(), "naive".into());
            }
            "naive+quic" => {
                obj.insert("type".into(), "naive".into());
                obj.entry("quic").or_insert(json!(true));
            }
            _ => {}
        }
    }
    let kind = obj
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    if kind == "socks"
        && let Some(version) = obj.remove("version")
    {
        ensure!(
            matches!(&version, Value::Number(n) if n.as_u64() == Some(5))
                || matches!(version.as_str(), Some("" | "5")),
            "SOCKS 仅支持 SOCKS5"
        );
    }
    if kind == "shadowsocks"
        && let Some(opts) = obj.get("plugin_opts")
        && opts.is_object()
    {
        let plugin = obj
            .get("plugin")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let encoded = ss_plugin::encode_object(plugin, opts)?;
        obj.insert("plugin_opts".into(), encoded.into());
    }
    if kind == "naive" && !obj.contains_key("server_port") && !obj.contains_key("port") {
        obj.insert("server_port".into(), json!(443));
    }
    Ok(Value::Object(obj))
}

fn normalize_sip008(v: &Value) -> Result<Value> {
    let source = v.as_object().context("SIP008 节点须为对象")?;
    let mut node = json!({
        "type": "shadowsocks",
        "tag": source
            .get("remarks")
            .or_else(|| source.get("tag"))
            .or_else(|| source.get("name"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .or_else(|| source.get("server").and_then(Value::as_str))
            .unwrap_or("Shadowsocks"),
        "server": source.get("server").cloned().unwrap_or(Value::Null),
        "server_port": source.get("server_port").cloned().unwrap_or(Value::Null),
        "method": source.get("method").cloned().unwrap_or(Value::Null),
        "password": source.get("password").cloned().unwrap_or(Value::Null),
    });
    if let Some(plugin) = source.get("plugin")
        && !plugin.is_null()
    {
        let plugin = plugin.as_str().context("SIP008 plugin 须为文本")?;
        if !plugin.is_empty() {
            let options = match source.get("plugin_opts") {
                None | Some(Value::Null) => String::new(),
                Some(Value::String(s)) => s.clone(),
                Some(other) if other.is_object() => ss_plugin::encode_object(plugin, other)?,
                Some(_) => bail!("SIP008 plugin_opts 须为文本或对象"),
            };
            ss_plugin::assign(plugin, &options, &mut node)?;
        }
    }
    validate_server(&node)?;
    Ok(node)
}

fn finish_nodes(
    mut nodes: Vec<Value>,
    skipped: Vec<SkippedNode>,
    tolerant: bool,
) -> Result<(Vec<Value>, Vec<String>)> {
    let skipped_messages: Vec<String> = skipped.iter().map(SkippedNode::format_message).collect();
    ensure!(
        !nodes.is_empty(),
        "订阅没有可用的节点{}",
        skip_hint(&skipped_messages)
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
    Ok((nodes, skipped_messages))
}

pub(crate) fn transport_keepalive(
    source: &Value,
    transport: &mut Value,
    context: &str,
) -> Result<()> {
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
pub(crate) fn link_transport(kind: &str, path: &str, host: &str) -> Value {
    let mut transport = json!({"type": kind});
    if !path.is_empty() {
        transport["path"] = path.into();
    }
    if !host.is_empty() {
        if kind == "ws" {
            transport["headers"] = json!({"Host": host});
        } else {
            transport["host"] = host.into();
        }
    }
    transport
}

pub(crate) fn decode(text: &str) -> Result<String> {
    let text: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    for e in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        if let Ok(b) = e.decode(&text) {
            return Ok(String::from_utf8(b)?);
        }
    }
    bail!("无效的 Base64 订阅")
}

pub fn unescape(text: &str) -> String {
    percent_encoding::percent_decode_str(text)
        .decode_utf8_lossy()
        .into_owned()
}

pub(crate) fn number(v: &Value) -> u64 {
    v.as_u64()
        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        .unwrap_or(0)
}

pub(crate) fn query_bool(value: &str, key: &str) -> Result<bool> {
    match value {
        "" | "0" | "false" => Ok(false),
        "1" | "true" => Ok(true),
        _ => bail!("节点链接的 {key} 参数须为 0、1、false 或 true"),
    }
}

pub(crate) fn validate_server(node: &Value) -> Result<()> {
    ensure!(
        node["server"].as_str().is_some_and(|s| !s.is_empty()),
        "节点服务器为空"
    );
    ensure!(aerobox_config::server_port(node).is_some(), "节点端口无效");
    Ok(())
}

fn node_error(node: &Value, error: anyhow::Error) -> String {
    let message = redact_node_error(node, &format!("{error:#}"));
    if let Some(name) = node
        .get("name")
        .or_else(|| node.get("tag"))
        .or_else(|| node.get("remarks"))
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

fn protocol_label(kind: &str) -> String {
    kind.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '+'))
        .take(24)
        .collect()
}

fn uri_error(line: &str, error: anyhow::Error) -> String {
    let mut message = format!("{error:#}");
    if let Some(body) = uri::strip_scheme_prefix(line, "vmess://") {
        if let Ok(body) = decode(body)
            && let Ok(node) = serde_json::from_str::<Value>(&body)
        {
            message = redact_node_error(&node, &message);
        }
    } else if let Ok(url) = Url::parse(line) {
        let node = json!({
            "username_secret": unescape(url.username()),
            "password": url.password().map(unescape),
            "server": url.host_str(),
            "source": line,
            "query_secret": url.query_pairs().map(|(_, value)| value.into_owned()).collect::<Vec<_>>()
        });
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
