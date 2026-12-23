use crate::{Fields, Result, error};
use serde_json::{Value, json};

pub(super) fn convert(
    value: Value,
    protocol: Value,
    tls: Option<&Value>,
    path: &str,
) -> Result<(Value, bool)> {
    let mut f = Fields::new(value, &format!("{path}.transport"))?;
    let kind = f.text("type")?;
    if kind == "xhttp" {
        return crate::xhttp::convert(f, protocol, tls, path);
    }
    let tls = tls.is_some_and(|tls| tls["enabled"] == true);
    if kind != "grpc" {
        f.default_only("service_name", &[json!("")])?;
    }
    if kind == "quic" {
        if !tls {
            return Err(error(&f.path, "QUIC requires TLS"));
        }
        f.finish()?;
        return Ok((protocol, true));
    }
    if kind == "grpc" {
        f.default_only("path", &[json!(""), json!("/")])?;
        f.default_only("method", &[json!(""), json!("POST")])?;
    } else if kind == "httpupgrade" {
        f.default_only("method", &[json!(""), json!("GET")])?;
    }
    let mut out = if kind == "ws" {
        json!({"type":"websocket", "protocol":protocol})
    } else {
        json!({"type":"stream_transport", "kind":match kind.as_str() {"grpc"=>"grpc", "httpupgrade"=>"http_upgrade", "http" if tls=>"http2", "http"=>"http1", _=>return Err(error(format!("{}.type",f.path),"unsupported transport"))}, "protocol":protocol})
    };
    if kind == "ws" {
        f.copy("path", &mut out, "matching_path");
        if let Some(mut headers) = f.take("headers") {
            if let Some(map) = headers.as_object_mut() {
                map.retain(|key, value| !(key.eq_ignore_ascii_case("host") && value == ""));
            }
            out["matching_headers"] = headers;
        }
        f.copy("max_early_data", &mut out, "max_early_data");
        f.copy("early_data_header_name", &mut out, "early_data_header_name");
    } else {
        for key in ["path", "method"] {
            if let Some(value) = f.take(key).filter(|value| value != "") {
                out[key] = value;
            }
        }
        for key in ["headers", "service_name"] {
            f.copy(key, &mut out, key);
        }
        if let Some(host) = f.take("host") {
            if !host.is_string()
                && !host
                    .as_array()
                    .is_some_and(|v| v.iter().all(Value::is_string))
            {
                return Err(error(
                    format!("{}.host", f.path),
                    "expected a host or an array of hosts",
                ));
            }
            if host != "" {
                out["host"] = host;
            }
        }
        if kind == "grpc" || kind == "http" {
            for key in ["idle_timeout", "ping_timeout"] {
                if let Some(value) = f.string(key)? {
                    if value.is_empty() {
                        continue;
                    }
                    let duration =
                        crate::duration::nanos(&json!(value), &format!("{}.{}", f.path, key))?;
                    if kind == "http" && !tls && duration != 0 {
                        return Err(error(
                            format!("{}.{}", f.path, key),
                            "HTTP/2 timeout requires TLS for HTTP stream transport",
                        ));
                    }
                    out[key] = value.into();
                }
            }
        }
        if kind == "grpc" {
            out["permit_without_stream"] = f.boolean("permit_without_stream", false)?.into();
        }
    }
    f.finish()?;
    Ok((out, false))
}
