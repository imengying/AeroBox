//! Stream transport (WebSocket, gRPC, HTTP/2, HTTPUpgrade, XHTTP, QUIC) and HTTP header
//! serialization for [`FlatNode`].

use super::{put_bool, put_i32, put_non_blank};
use crate::flat_node::{FlatNode, FlatNodeError, non_blank};
use serde_json::{Map, Value, json};

pub(super) fn build_transport(
    node: &FlatNode,
    transport_type: &str,
) -> Result<Value, FlatNodeError> {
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

pub(super) fn build_header_object(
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

fn first_transport_host(node: &FlatNode) -> Option<&str> {
    non_blank(node.transport_host.as_deref()).or_else(|| non_blank(node.sni.as_deref()))
}

pub(super) fn normalized_transport_path(path: Option<&str>) -> Option<String> {
    let value = path.map(str::trim).filter(|s| !s.is_empty())?;
    if value.starts_with('/') {
        Some(value.to_owned())
    } else {
        Some(format!("/{value}"))
    }
}
