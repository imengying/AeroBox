use crate::{Fields, Result, error};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

/// Map any supported XHTTP extra option spelling (snake_case, kebab-case, or
/// camelCase) to its canonical snake_case key.
pub fn canonical_extra_key(raw: &str) -> Option<&'static str> {
    let normalized = raw.trim().to_ascii_lowercase().replace('-', "_");
    match normalized.as_str() {
        "x_padding_bytes" | "xpaddingbytes" => Some("x_padding_bytes"),
        "sc_max_each_post_bytes" | "scmaxeachpostbytes" => Some("sc_max_each_post_bytes"),
        "sc_min_posts_interval_ms" | "scminpostsintervalms" => Some("sc_min_posts_interval_ms"),
        "no_grpc_header" | "nogrpcheader" => Some("no_grpc_header"),
        "download_idle_timeout_secs" | "downloadidletimeoutsecs" => {
            Some("download_idle_timeout_secs")
        }
        "packet_pipeline_depth" | "packetpipelinedepth" => Some("packet_pipeline_depth"),
        "limits" => Some("limits"),
        "pool" => Some("pool"),
        "session_id_placement" | "sessionidplacement" => Some("session_id_placement"),
        "session_id_key" | "sessionidkey" => Some("session_id_key"),
        "seq_placement" | "seqplacement" => Some("seq_placement"),
        "seq_key" | "seqkey" => Some("seq_key"),
        "uplink_http_method" | "uplinkhttpmethod" => Some("uplink_http_method"),
        _ => None,
    }
}

/// Normalize a nested XHTTP object (`limits` or `pool`) by converting keys to
/// snake_case, skipping null entries, and rejecting non-objects or duplicate
/// normalized keys.
pub fn normalize_nested_object(key: &str, value: &Value, path: &str) -> Result<Value> {
    let Some(map) = value.as_object() else {
        return Err(error(path, format!("XHTTP {key} must be an object")));
    };
    normalize_object_keys(map, key, path)
}

fn normalize_object_keys(map: &Map<String, Value>, section: &str, path: &str) -> Result<Value> {
    let mut out = BTreeMap::new();
    for (raw_key, child) in map {
        if child.is_null() {
            continue;
        }
        let normalized = raw_key.trim().to_ascii_lowercase().replace('-', "_");
        if out.contains_key(&normalized) {
            return Err(error(
                path,
                format!("Duplicate XHTTP {section} option: {normalized}"),
            ));
        }
        let value = match child {
            Value::Object(nested) => normalize_object_keys(nested, section, path)?,
            Value::Array(items) => Value::Array(
                items
                    .iter()
                    .filter(|item| !item.is_null())
                    .map(|item| match item {
                        Value::Object(nested) => normalize_object_keys(nested, section, path),
                        other => Ok(other.clone()),
                    })
                    .collect::<Result<Vec<_>>>()?,
            ),
            other => other.clone(),
        };
        out.insert(normalized, value);
    }
    Ok(Value::Object(out.into_iter().collect()))
}

/// Extract and canonicalize XHTTP extra options from a JSON object.
///
/// When `strict` is true, unrecognized keys return an error; when false, only
/// known extra options are extracted (skipping transport-level fields such as
/// `type`, `path`, `host`, `mode`, `http_version`, and `headers`).
pub fn normalize_extra_value(value: &Value, strict: bool, path: &str) -> Result<Option<Value>> {
    let Some(map) = value.as_object() else {
        return Err(error(path, "XHTTP extra must be a JSON object"));
    };
    let mut out = BTreeMap::new();
    for (raw_key, child) in map {
        if child.is_null() {
            continue;
        }
        let Some(target) = canonical_extra_key(raw_key) else {
            if strict {
                return Err(error(
                    path,
                    format!("Unsupported XHTTP extra option: {raw_key}"),
                ));
            }
            continue;
        };
        if out.contains_key(target) {
            return Err(error(
                path,
                format!("Duplicate XHTTP extra option: {target}"),
            ));
        }
        let normalized = if matches!(target, "limits" | "pool") {
            normalize_nested_object(target, child, path)?
        } else {
            child.clone()
        };
        out.insert(target.to_owned(), normalized);
    }
    if out.is_empty() {
        Ok(None)
    } else {
        Ok(Some(Value::Object(out.into_iter().collect())))
    }
}

/// Parse and canonicalize a JSON string containing XHTTP extra options.
pub fn parse_extra_json(raw: &str, strict: bool) -> Result<Option<Value>> {
    let text = raw.trim();
    if text.is_empty() {
        return Ok(None);
    }
    if !text.starts_with('{') {
        return Err(error("xhttp.extra", "XHTTP extra must be a JSON object"));
    }
    let parsed: Value = serde_json::from_str(text)
        .map_err(|err| error("xhttp.extra", format!("invalid XHTTP extra JSON: {err}")))?;
    normalize_extra_value(&parsed, strict, "xhttp.extra")
}

pub(crate) fn convert(
    mut fields: Fields,
    protocol: Value,
    tls: Option<&Value>,
    path: &str,
) -> Result<(Value, bool)> {
    let enabled = tls.is_some_and(|tls| tls["enabled"] == true);
    let alpn = tls
        .and_then(|tls| tls.get("alpn"))
        .filter(|value| *value != &json!([]))
        .map(|value| crate::singbox::strings(value.clone(), &format!("{path}.tls.alpn")))
        .transpose()?
        .unwrap_or_default();
    let mut version = fields.string("http_version")?.unwrap_or_default();
    if version.is_empty() {
        version = "auto".into();
    }
    if version == "auto" && alpn == ["h3"] {
        version = "h3".into();
    }
    let quic = version == "h3";
    if quic && !enabled {
        return Err(error(&fields.path, "XHTTP HTTP/3 requires TLS"));
    }
    let mut out = json!({"type":"xhttp", "http_version":version, "protocol":protocol});
    for key in ["path", "host", "mode"] {
        if let Some(value) = fields.string(key)?.filter(|value| !value.is_empty()) {
            out[key] = value.into();
        }
    }
    for key in [
        "headers",
        "x_padding_bytes",
        "sc_max_each_post_bytes",
        "sc_min_posts_interval_ms",
        "no_grpc_header",
        "download_idle_timeout_secs",
        "packet_pipeline_depth",
        "limits",
        "pool",
    ] {
        fields.copy(key, &mut out, key);
    }
    let mut request_options = json!({});
    for key in [
        "session_id_placement",
        "session_id_key",
        "seq_placement",
        "seq_key",
        "uplink_http_method",
    ] {
        fields.copy(key, &mut request_options, key);
    }
    out["request_options"] = request_options;
    fields.finish()?;
    Ok((out, quic))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalizes_extra_aliases_and_nested_sections() {
        let parsed = parse_extra_json(
            r#"{"xPaddingBytes":"100-500","noGRPCHeader":true,"pool":{"max-connections":2,"idle-timeout-secs":60}}"#,
            true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            serde_json::to_string(&parsed).unwrap(),
            r#"{"no_grpc_header":true,"pool":{"idle_timeout_secs":60,"max_connections":2},"x_padding_bytes":"100-500"}"#
        );
    }

    #[test]
    fn rejects_unknown_and_duplicate_extra_options() {
        assert!(parse_extra_json(r#"{"unknown_key":1}"#, true).is_err());
        assert!(parse_extra_json(r#"{"xPaddingBytes":"1","x_padding_bytes":"2"}"#, true).is_err());
        assert!(parse_extra_json(r#"{"pool":"bad"}"#, true).is_err());
        assert!(
            parse_extra_json(
                r#"{"pool":{"max-connections":1,"max_connections":2}}"#,
                true
            )
            .is_err()
        );
        assert_eq!(
            parse_extra_json(r#"{"type":"xhttp","path":"/a","mode":"auto"}"#, false).unwrap(),
            None
        );
    }
}
