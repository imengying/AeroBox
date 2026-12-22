use anyhow::{Context, Result, ensure};
use serde_json::{Map, Value, json};

fn snake_case_keys(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (key, item) in map {
                out.insert(
                    key.trim().to_ascii_lowercase().replace('-', "_"),
                    snake_case_keys(item),
                );
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(snake_case_keys).collect()),
        other => other.clone(),
    }
}

/// Subscription spellings map to one transport representation before validation.
pub(crate) fn clash(options: &Value) -> Result<Value> {
    let mut transport = json!({"type": "xhttp"});
    if options.is_null() {
        return Ok(transport);
    }
    for (key, value) in options.as_object().context("Clash xhttp-opts 须为对象")? {
        let target = match key.as_str() {
            "path" | "host" | "mode" | "headers" => key.as_str(),
            "http-version" | "http_version" => "http_version",
            "x-padding-bytes" | "x_padding_bytes" => "x_padding_bytes",
            "sc-max-each-post-bytes" | "sc_max_each_post_bytes" => "sc_max_each_post_bytes",
            "sc-min-posts-interval-ms" | "sc_min_posts_interval_ms" => "sc_min_posts_interval_ms",
            "no-grpc-header" | "no_grpc_header" => "no_grpc_header",
            "download-idle-timeout-secs" | "download_idle_timeout_secs" => {
                "download_idle_timeout_secs"
            }
            "packet-pipeline-depth" | "packet_pipeline_depth" => "packet_pipeline_depth",
            "limits" => "limits",
            "pool" => "pool",
            "session-id-placement" | "session_id_placement" => "session_id_placement",
            "session-id-key" | "session_id_key" => "session_id_key",
            "seq-placement" | "seq_placement" => "seq_placement",
            "seq-key" | "seq_key" => "seq_key",
            "uplink-http-method" | "uplink_http_method" => "uplink_http_method",
            _ => continue,
        };
        ensure!(
            transport.get(target).is_none(),
            "Clash xhttp-opts 重复设置 {target}"
        );
        transport[target] = if matches!(target, "limits" | "pool") {
            snake_case_keys(value)
        } else {
            value.clone()
        };
    }
    Ok(transport)
}

pub(crate) fn link(
    path: &str,
    host: &str,
    mode: &str,
    http_version: &str,
    extra: &str,
) -> Result<Value> {
    let mut transport = crate::link_transport("xhttp", path, host);
    if !mode.is_empty() {
        transport["mode"] = mode.into();
    }
    if !http_version.is_empty() {
        transport["http_version"] = http_version.into();
    }
    if !extra.is_empty() {
        let extra: Value = serde_json::from_str(extra).context("XHTTP extra 须为 JSON 对象")?;
        for (key, value) in extra.as_object().context("XHTTP extra 须为 JSON 对象")? {
            let target = match key.as_str() {
                "headers" => "headers",
                "xPaddingBytes" | "x_padding_bytes" => "x_padding_bytes",
                "scMaxEachPostBytes" | "sc_max_each_post_bytes" => "sc_max_each_post_bytes",
                "scMinPostsIntervalMs" | "sc_min_posts_interval_ms" => "sc_min_posts_interval_ms",
                "noGRPCHeader" | "no_grpc_header" => "no_grpc_header",
                "downloadIdleTimeoutSecs" | "download_idle_timeout_secs" => {
                    "download_idle_timeout_secs"
                }
                "packetPipelineDepth" | "packet_pipeline_depth" => "packet_pipeline_depth",
                "limits" => "limits",
                "pool" => "pool",
                "sessionIDPlacement" | "session_id_placement" => "session_id_placement",
                "sessionIDKey" | "session_id_key" => "session_id_key",
                "seqPlacement" | "seq_placement" => "seq_placement",
                "seqKey" | "seq_key" => "seq_key",
                "uplinkHTTPMethod" | "uplink_http_method" => "uplink_http_method",
                _ => continue,
            };
            ensure!(
                transport.get(target).is_none(),
                "XHTTP extra 重复设置 {target}"
            );
            transport[target] = if matches!(target, "limits" | "pool") {
                snake_case_keys(value)
            } else {
                value.clone()
            };
        }
    }
    Ok(transport)
}
