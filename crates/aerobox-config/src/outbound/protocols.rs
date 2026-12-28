use crate::{Fields, Result, error, seconds};
use serde_json::{Value, json};

pub(super) struct ProtocolSpec {
    pub protocol: Value,
    pub vision: bool,
    pub vless_encrypted: bool,
}

pub(super) fn convert(kind: &str, f: &mut Fields, udp: bool, path: &str) -> Result<ProtocolSpec> {
    let mut vision = false;
    let mut vless_encrypted = false;
    let protocol = match kind {
        "direct" => json!({"type":"direct"}),
        "shadowsocks" => {
            let mut p = json!({"type":"shadowsocks", "cipher":f.text("method")?, "password":f.text("password")?});
            if let Some(plugin) = crate::ss_plugin::convert(f)? {
                p["plugin"] = plugin;
            }
            p
        }
        "vmess" => {
            let encoding = packet_encoding(f, false)?;
            let cipher = f.string("security")?.unwrap_or("auto".into());
            let cipher = if cipher == "auto" {
                "any".into()
            } else {
                cipher
            };
            let mut p = json!({"type":"vmess", "packet_encoding":encoding, "cipher":cipher, "user_id":f.text("uuid")?});
            f.copy("global_padding", &mut p, "global_padding");
            f.copy("authenticated_length", &mut p, "authenticated_length");
            p
        }
        "vless" => {
            let encoding = packet_encoding(f, true)?;
            let flow = f.string("flow")?.unwrap_or_default();
            if !["", "xtls-rprx-vision"].contains(&flow.as_str()) {
                return Err(error(format!("{path}.flow"), "unsupported VLESS flow"));
            }
            vision = flow == "xtls-rprx-vision";
            if vision && udp && encoding != "xudp" {
                return Err(error(
                    format!("{path}.packet_encoding"),
                    "VLESS Vision requires XUDP for UDP payloads",
                ));
            }
            let encryption = f.string("encryption")?.unwrap_or_default();
            vless_encrypted = !matches!(encryption.as_str(), "" | "none");
            // The native validator parses the complete key-chain format without
            // echoing credentials. Vision belongs to this layer when encrypted.
            json!({"type":"vless", "packet_encoding":encoding, "user_id":f.text("uuid")?, "vision":vision, "encryption":encryption})
        }
        "trojan" => json!({"type":"trojan", "password":f.text("password")?}),
        "anytls" => {
            let mut p = json!({"type":"anytls", "password":f.text("password")?});
            p["disable_reuse"] = f.boolean("disable_reuse", false)?.into();
            if let Some(uot) = f.take("udp_over_tcp") {
                let enabled = match uot {
                    Value::Bool(enabled) => enabled,
                    value => {
                        let mut options = Fields::new(value, &format!("{path}.udp_over_tcp"))?;
                        let enabled = options.boolean("enabled", false)?;
                        options.default_only("version", &[json!(2)])?;
                        options.finish()?;
                        enabled
                    }
                };
                if !enabled {
                    p["udp_enabled"] = false.into();
                }
            }
            if let Some(metadata) = f.string("client_metadata")? {
                const MAX_METADATA: usize = 65_479;
                if metadata.contains(['\r', '\n']) || metadata.len() > MAX_METADATA {
                    return Err(error(
                        format!("{path}.client_metadata"),
                        "expected at most 65479 UTF-8 bytes without line breaks",
                    ));
                }
                p["client_metadata"] = metadata.into();
            }
            for (src, dst) in [
                (
                    "idle_session_check_interval",
                    "idle_session_check_interval_secs",
                ),
                ("idle_session_timeout", "idle_session_timeout_secs"),
            ] {
                if let Some(v) = f.take(src).filter(|value| value != "") {
                    let interval = seconds(v, &format!("{path}.{src}"))?;
                    if !(6..=u32::MAX as u64).contains(&interval) {
                        return Err(error(
                            format!("{path}.{src}"),
                            "expected a whole-second duration between 6s and 4294967295s",
                        ));
                    }
                    p[dst] = interval.into();
                }
            }
            if let Some(value) = f.take("min_idle_session") {
                let count = value
                    .as_u64()
                    .filter(|value| *value <= i32::MAX as u64)
                    .ok_or_else(|| {
                        error(
                            format!("{path}.min_idle_session"),
                            "expected an integer in 0..2147483647",
                        )
                    })?;
                p["min_idle_session"] = count.into();
            }
            p
        }
        "hysteria2" => {
            let mut p = json!({"type":"hysteria2", "password":f.text("password")?});
            if let Some(value) = f.take("obfs") {
                let mut obfs = Fields::new(value, &format!("{path}.obfs"))?;
                let kind = obfs.text("type")?;
                if !["salamander", "gecko"].contains(&kind.as_str()) {
                    return Err(error(
                        format!("{}.type", obfs.path),
                        "expected salamander or gecko",
                    ));
                }
                let password = obfs.text("password")?;
                if password.len() < 4 {
                    return Err(error(
                        format!("{}.password", obfs.path),
                        "must contain at least 4 UTF-8 bytes",
                    ));
                }
                let mut settings = json!({"type":kind, "password":password});
                if kind == "gecko" {
                    let mut sizes = [512, 1200];
                    for (index, key) in ["min_packet_size", "max_packet_size"]
                        .into_iter()
                        .enumerate()
                    {
                        if let Some(value) = obfs.take(key) {
                            let size =
                                value.as_u64().filter(|size| *size <= 2048).ok_or_else(|| {
                                    error(
                                        format!("{}.{key}", obfs.path),
                                        "expected an integer in 0..2048 (zero uses the default)",
                                    )
                                })?;
                            if size != 0 {
                                sizes[index] = size;
                            }
                            settings[key] = size.into();
                        }
                    }
                    if sizes[0] > sizes[1] {
                        return Err(error(
                            format!("{}.max_packet_size", obfs.path),
                            "must be at least min_packet_size after applying defaults (512/1200)",
                        ));
                    }
                }
                obfs.finish()?;
                p["obfs"] = settings;
            }
            p["disable_loss_compensation"] = f.boolean("disable_loss_compensation", false)?.into();
            if let Some(congestion) = f.string("congestion_control")? {
                if !["", "bbr", "reno"].contains(&congestion.as_str()) {
                    return Err(error(
                        format!("{path}.congestion_control"),
                        "HY2 congestion control must be bbr or reno",
                    ));
                }
                if !congestion.is_empty() {
                    p["congestion_control"] = congestion.into();
                }
            }
            for key in ["up_mbps", "down_mbps"] {
                f.copy(key, &mut p, key);
            }
            let interval = f
                .take("hop_interval")
                .filter(|v| v != "" && v != "0")
                .map(|v| seconds(v, &format!("{path}.hop_interval")))
                .transpose()?
                .filter(|v| *v != 0);
            let max = f
                .take("hop_interval_max")
                .filter(|v| v != "" && v != "0")
                .map(|v| seconds(v, &format!("{path}.hop_interval_max")))
                .transpose()?
                .filter(|v| *v != 0);
            let ports = f
                .take("server_ports")
                .filter(|ports| ports != &json!([]) && ports != "");
            if let Some(ports) = ports {
                let values = crate::singbox::strings(ports, &format!("{path}.server_ports"))?;
                let ports = values
                    .into_iter()
                    .map(|s| s.replace(':', "-"))
                    .collect::<Vec<_>>()
                    .join(",");
                let mut hopping = json!({"ports":ports});
                if interval.is_some_and(|value| value < 5) {
                    return Err(error(
                        format!("{path}.hop_interval"),
                        "hopping requires at least 5 seconds",
                    ));
                }
                if let Some(max) = max {
                    let min = interval.unwrap_or(30);
                    if max < min {
                        return Err(error(
                            format!("{path}.hop_interval_max"),
                            "maximum hopping interval must be at least the minimum",
                        ));
                    }
                    hopping["min_interval_secs"] = min.into();
                    hopping["max_interval_secs"] = max.into();
                } else if let Some(interval) = interval {
                    hopping["interval_secs"] = interval.into();
                }
                p["hopping"] = hopping;
            } else if interval.is_some() || max.is_some() {
                return Err(error(
                    format!(
                        "{path}.{}",
                        if interval.is_some() {
                            "hop_interval"
                        } else {
                            "hop_interval_max"
                        }
                    ),
                    "requires server_ports",
                ));
            }
            p
        }
        "tuic" => {
            let mut p =
                json!({"type":"tuic", "uuid":f.text("uuid")?, "password":f.text("password")?});
            let udp_over_stream = f.boolean("udp_over_stream", false)?;
            let relay_mode = f.string("udp_relay_mode")?.filter(|mode| !mode.is_empty());
            if udp_over_stream && relay_mode.is_some() {
                return Err(error(
                    format!("{path}.udp_over_stream"),
                    "conflicts with an explicit udp_relay_mode",
                ));
            }
            if let Some(mode) = relay_mode {
                if !matches!(mode.as_str(), "native" | "quic") {
                    return Err(error(
                        format!("{path}.udp_relay_mode"),
                        "expected native or quic",
                    ));
                }
                p["udp_relay_mode"] = mode.into();
            }
            if udp_over_stream {
                p["udp_over_stream"] = true.into();
            }
            if let Some(v) = f.take("heartbeat").filter(|value| value != "") {
                let interval = crate::duration::millis(&v, &format!("{path}.heartbeat"))?;
                if interval != 0 {
                    p["heartbeat_interval_ms"] = interval.into();
                }
            }
            p["zero_rtt_handshake"] = f.boolean("zero_rtt_handshake", false)?.into();
            if let Some(value) = f
                .string("congestion_control")?
                .filter(|value| !value.is_empty())
            {
                p["congestion_control"] = value.into();
            }
            p
        }
        "tsubasa" => {
            let password = f.text("password")?;
            if password.is_empty() {
                return Err(error(format!("{path}.password"), "must not be empty"));
            }
            let look = f
                .string("look")?
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty() && s != "none");
            if let Some(ref l) = look
                && l != "quic"
            {
                return Err(error(format!("{path}.look"), "expected quic"));
            }
            let obfs = f.boolean("obfs", false)?;
            let obfs_mode = f.string("obfs_mode")?.unwrap_or_else(|| "tls".into());
            if !matches!(obfs_mode.as_str(), "plain" | "tls") {
                return Err(error(format!("{path}.obfs_mode"), "expected plain or tls"));
            }
            let sni = f
                .string("sni")?
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let fec = f.boolean("fec", false)?;
            let paths = match f.take("paths") {
                None => 1u64,
                Some(v) => v.as_u64().filter(|n| (1..=16).contains(n)).ok_or_else(|| {
                    error(format!("{path}.paths"), "expected an integer in 1..=16")
                })?,
            };
            let pq = f.boolean("pq", true)?;
            let hop_secs = match f.take("hop") {
                None => 0u64,
                Some(v) => {
                    let ms = crate::duration::millis(&v, &format!("{path}.hop"))?;
                    if ms == 0 {
                        0
                    } else if ms % 1000 != 0 || !(30_000..=86_400_000).contains(&ms) {
                        return Err(error(
                            format!("{path}.hop"),
                            "expected 0 or a whole-second duration between 30s and 24h",
                        ));
                    } else {
                        u64::from(ms / 1000)
                    }
                }
            };
            if look.as_deref() == Some("quic") {
                if obfs {
                    return Err(error(
                        format!("{path}.obfs"),
                        "cannot be enabled when look is quic",
                    ));
                }
                if !pq {
                    return Err(error(
                        format!("{path}.pq"),
                        "cannot be disabled when look is quic",
                    ));
                }
            } else if sni.is_some() {
                return Err(error(format!("{path}.sni"), "requires look: quic"));
            }
            let mut p = json!({
                "type": "tsubasa",
                "password": password,
                "obfs": obfs,
                "obfs_mode": obfs_mode,
                "fec": fec,
                "paths": paths,
                "pq": pq,
            });
            if let Some(l) = look {
                p["look"] = l.into();
            }
            if let Some(s) = sni {
                p["sni"] = s.into();
            }
            if hop_secs > 0 {
                p["hop_secs"] = hop_secs.into();
            }
            if let Some(also_val) = f.take("also") {
                let mut items: Vec<String> = Vec::new();
                match also_val {
                    Value::String(text) => {
                        for part in text.split(',') {
                            let part = part.trim();
                            if !part.is_empty() {
                                items.push(part.to_string());
                            }
                        }
                    }
                    Value::Array(arr) => {
                        for item in arr {
                            let s = item.as_str().map(str::trim).ok_or_else(|| {
                                error(format!("{path}.also"), "expected IP or IP:port strings")
                            })?;
                            if !s.is_empty() {
                                items.push(s.to_string());
                            }
                        }
                    }
                    _ => {
                        return Err(error(
                            format!("{path}.also"),
                            "expected comma-separated string or string array of IP / IP:port",
                        ));
                    }
                }
                for entry in &items {
                    let valid = entry.parse::<std::net::IpAddr>().is_ok()
                        || entry
                            .parse::<std::net::SocketAddr>()
                            .is_ok_and(|a| a.port() != 0);
                    if !valid {
                        return Err(error(
                            format!("{path}.also"),
                            format!("invalid address (expected IP or IP:port): {entry}"),
                        ));
                    }
                }
                if !items.is_empty() {
                    p["also"] = json!(items);
                }
            }
            p
        }
        "naive" => {
            let quic = f.boolean("quic", false)?;
            let mut settings = json!({"quic": quic});
            if let Some(headers) = f.take("extra_headers") {
                settings["extra_headers"] =
                    naive_extra_headers(headers, &format!("{path}.extra_headers"))?;
            }
            for key in ["congestion_control", "quic_congestion_control"] {
                if let Some(value) = f.string(key)?.filter(|value| !value.is_empty()) {
                    if settings.get("quic_congestion_control").is_some() {
                        return Err(error(
                            format!("{path}.{key}"),
                            "congestion control specified twice",
                        ));
                    }
                    settings["quic_congestion_control"] = value.into();
                }
            }
            f.copy(
                "insecure_concurrency",
                &mut settings,
                "insecure_concurrency",
            );
            crate::naive_windows::apply(f, &mut settings, quic)?;
            json!({"type":"naiveproxy", "settings":settings, "username":f.string("username")?.unwrap_or_default(), "password":f.string("password")?.unwrap_or_default()})
        }
        "socks" | "http" => {
            let mut p = json!({"type":kind});
            f.copy("username", &mut p, "username");
            f.copy("password", &mut p, "password");
            if ["username", "password"].iter().all(|field| {
                p.get(field)
                    .is_none_or(|value| value.is_null() || value == "")
            }) {
                // Empty credentials exported by subscription clients mean no
                // authentication, not an explicit empty username/password pair.
                let values = p.as_object_mut().unwrap();
                values.remove("username");
                values.remove("password");
            }
            if kind == "socks" {
                if p.get("username").is_some() || p.get("password").is_some() {
                    for field in ["username", "password"] {
                        if !p[field]
                            .as_str()
                            .is_some_and(|value| (1..=255).contains(&value.len()))
                        {
                            return Err(error(
                                format!("{path}.{field}"),
                                "SOCKS5 authentication requires 1–255 UTF-8 bytes for each credential",
                            ));
                        }
                    }
                }
            } else {
                let mut settings = json!({});
                for key in ["path", "headers"] {
                    f.copy(key, &mut settings, key);
                }
                let path_option = settings["path"]
                    .as_str()
                    .is_some_and(|path| !path.is_empty());
                let host_option = settings["headers"].as_object().is_some_and(|headers| {
                    headers.keys().any(|name| name.eq_ignore_ascii_case("host"))
                });
                let tls = f
                    .values
                    .get("tls")
                    .is_some_and(|tls| tls["enabled"] == true);
                let version = match f.take("version").unwrap_or(json!(0)).as_u64() {
                    Some(0) => {
                        if path_option || host_option || !tls {
                            1
                        } else {
                            2
                        }
                    }
                    Some(version @ (1 | 2)) => version,
                    _ => {
                        return Err(error(
                            format!("{path}.version"),
                            "expected HTTP version 0, 1 or 2",
                        ));
                    }
                };
                if version == 2 && (path_option || host_option) {
                    return Err(error(
                        format!("{path}.{}", if path_option { "path" } else { "headers" }),
                        "HTTP/2 CONNECT cannot carry a path or Host header",
                    ));
                }
                let disable_fallback = f.boolean("disable_version_fallback", false)?;
                settings["alpn_fallback"] = (version == 2 && tls && !disable_fallback).into();
                p["http_version"] = if version == 1 { "h1" } else { "h2" }.into();
                for key in ["idle_timeout", "ping_timeout"] {
                    if let Some(value) = f.string(key)?
                        && !value.is_empty()
                    {
                        let duration =
                            crate::duration::nanos(&json!(value), &format!("{path}.{key}"))?;
                        if version == 1 && duration != 0 {
                            return Err(error(
                                format!("{path}.{key}"),
                                "HTTP/2 timeout requires HTTP version 2",
                            ));
                        }
                        settings[key] = value.into();
                    }
                }
                p["settings"] = settings;
            }
            p
        }
        _ => {
            return Err(error(
                format!("{path}.type"),
                "unsupported outbound protocol",
            ));
        }
    };

    Ok(ProtocolSpec {
        protocol,
        vision,
        vless_encrypted,
    })
}

fn packet_encoding(f: &mut Fields, xudp: bool) -> Result<String> {
    let encoding = f
        .string("packet_encoding")?
        .unwrap_or(if xudp { "xudp" } else { "none" }.into());
    if !["", "none", "xudp", "packetaddr"].contains(&encoding.as_str()) {
        return Err(error(
            format!("{}.packet_encoding", f.path),
            "expected none, xudp or packetaddr",
        ));
    }
    Ok(if encoding.is_empty() {
        "none".into()
    } else {
        encoding
    })
}

fn naive_extra_headers(value: Value, path: &str) -> Result<Value> {
    let Value::Object(ref headers) = value else {
        return Err(error(path, "expected an object"));
    };
    for (name, value) in headers {
        let field = format!("{path}.{name}");
        match value {
            Value::String(_) => {}
            Value::Array(values) => {
                for (index, value) in values.iter().enumerate() {
                    if !value.is_string() {
                        return Err(error(format!("{field}[{index}]"), "expected a string"));
                    }
                }
            }
            _ => return Err(error(field, "expected a string or array of strings")),
        }
    }
    Ok(value)
}
