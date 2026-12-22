use crate::{Fields, Result, error};
use serde_json::{Value, json};

pub(crate) fn configure(fields: &mut Fields, client: &mut Value) -> Result<()> {
    let mut settings = json!({});
    for key in [
        "initial_packet_size",
        "max_concurrent_streams",
        "disable_path_mtu_discovery",
    ] {
        fields.copy(key, &mut settings, key);
    }
    for (field, target) in [
        ("idle_timeout", "idle_timeout_ms"),
        ("keep_alive_period", "keep_alive_period_ms"),
    ] {
        if let Some(value) = fields.take(field).filter(|value| value != "") {
            settings[target] =
                crate::duration::millis(&value, &format!("{}.{field}", fields.path))?.into();
        }
    }
    for field in ["stream_receive_window", "connection_receive_window"] {
        if let Some(value) = fields.take(field).filter(|value| value != "") {
            settings[field] = byte_size(value, &format!("{}.{field}", fields.path))?.into();
        }
    }
    if !settings.as_object().unwrap().is_empty() {
        client["quic_settings"]["transport"] = settings;
    }
    Ok(())
}

pub(crate) fn byte_size(value: Value, path: &str) -> Result<u32> {
    if let Some(n) = value.as_u64() {
        return u32::try_from(n).map_err(|_| error(path, "byte size overflow"));
    }
    let value = value
        .as_str()
        .ok_or_else(|| error(path, "expected byte count or size string"))?
        .trim();
    let split = value
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(value.len());
    let number: f64 = value[..split]
        .parse()
        .map_err(|_| error(path, "invalid byte size"))?;
    let unit = value[split..].trim().to_ascii_lowercase();
    let factor = match unit.as_str() {
        "" | "b" => 1.0,
        "k" | "kb" => 1000.0,
        "m" | "mb" => 1e6,
        "g" | "gb" => 1e9,
        "ki" | "kib" => 1024.0,
        "mi" | "mib" => 1048576.0,
        "gi" | "gib" => 1073741824.0,
        _ => return Err(error(path, "unknown byte size unit")),
    };
    let size = number * factor;
    if !size.is_finite() || size < 0.0 || size > u32::MAX as f64 {
        return Err(error(path, "byte size overflow"));
    }
    Ok(size as u32)
}
