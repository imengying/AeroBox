use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};

/// Subscription spellings map to one canonical transport representation before validation.
pub(crate) fn clash(options: &Value) -> Result<Value> {
    let mut transport = json!({"type": "xhttp"});
    if options.is_null() {
        return Ok(transport);
    }
    for (key, value) in options.as_object().context("Clash xhttp-opts 须为对象")? {
        let target = match key.as_str() {
            "path" | "host" | "mode" | "headers" => key.as_str(),
            "http-version" | "http_version" => "http_version",
            other => match aerobox_config::xhttp::canonical_extra_key(other) {
                Some(canonical) => canonical,
                None => continue,
            },
        };
        ensure!(
            transport.get(target).is_none(),
            "Clash xhttp-opts 重复设置 {target}"
        );
        transport[target] = if matches!(target, "limits" | "pool") {
            aerobox_config::xhttp::normalize_nested_object(target, value, "xhttp-opts")?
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
            let target = if key == "headers" {
                "headers"
            } else if let Some(canonical) = aerobox_config::xhttp::canonical_extra_key(key) {
                canonical
            } else {
                continue;
            };
            ensure!(
                transport.get(target).is_none(),
                "XHTTP extra 重复设置 {target}"
            );
            transport[target] = if matches!(target, "limits" | "pool") {
                aerobox_config::xhttp::normalize_nested_object(target, value, "xhttp.extra")?
            } else {
                value.clone()
            };
        }
    }
    Ok(transport)
}
