use crate::{Fields, Result, error};
use serde_json::{Value, json};

pub(super) fn convert(
    value: Value,
    mut protocol: Value,
    quic: bool,
    kind: &str,
    path: &str,
) -> Result<(Value, Option<Value>)> {
    let mut f = Fields::new(value, &format!("{path}.tls"))?;
    if !f.boolean("enabled", false)? {
        f.finish()?;
        return Ok((protocol, None));
    }
    let encrypted = protocol
        .get("encryption")
        .and_then(Value::as_str)
        .is_some_and(|value| !matches!(value, "" | "none"));
    let vision = !encrypted
        && protocol
            .get("vision")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    if vision {
        // Without VLESS encryption, flow selects Vision on the TLS/REALITY
        // carrier. Remove the inner flag to avoid selecting two Vision layers.
        protocol.as_object_mut().unwrap().remove("vision");
    }
    if kind == "naive" {
        for key in ["disable_sni", "fragment", "record_fragment"] {
            f.default_only(key, &[json!(false)])?;
        }
        for key in [
            "min_version",
            "max_version",
            "client_certificate_path",
            "client_key_path",
        ] {
            f.default_only(key, &[json!("")])?;
        }
        for key in [
            "alpn",
            "cipher_suites",
            "curve_preferences",
            "client_certificate",
            "client_key",
        ] {
            f.default_only(key, &[json!([]), json!("")])?;
        }
        for key in ["utls", "reality"] {
            if f.values
                .get(key)
                .and_then(|v| v.get("enabled"))
                .and_then(Value::as_bool)
                == Some(true)
            {
                return Err(error(
                    format!("{path}.tls.{key}"),
                    "Naive uses its own TLS handshake profile",
                ));
            }
        }
    }
    let mut out =
        json!({"type":"tls", "protocol":protocol, "verify":!f.boolean("insecure", false)?});
    if let Some(server_name) = f.string("server_name")?.filter(|name| !name.is_empty()) {
        out["sni_hostname"] = server_name.into();
    }
    if let Some(pins) = f.take("certificate_sha256").filter(|pins| pins != "") {
        let pins = if pins.is_string() {
            vec![pins]
        } else {
            pins.as_array().cloned().ok_or_else(|| {
                error(
                    format!("{}.certificate_sha256", f.path),
                    "expected a SHA256 fingerprint or list",
                )
            })?
        };
        for pin in &pins {
            let valid = pin.as_str().is_some_and(|value| {
                let hex = value.replace([':', ' '], "");
                hex.len() == 64 && hex.bytes().all(|byte| byte.is_ascii_hexdigit())
            });
            if !valid {
                return Err(error(
                    format!("{}.certificate_sha256", f.path),
                    "expected a 32-byte SHA256 fingerprint in hexadecimal",
                ));
            }
        }
        if !pins.is_empty() {
            out["server_fingerprints"] = pins.into();
            out["verify"] = false.into();
        }
    }
    let mut options = json!({});
    for key in ["kernel_tx", "kernel_rx"] {
        if f.boolean(key, false)? {
            if quic || vision {
                return Err(error(
                    format!("{}.{}", f.path, key),
                    "kTLS requires ordinary stream TLS without legacy Vision",
                ));
            }
            options[key] = true.into();
        }
    }
    if let Some(value) = f.take("handshake_timeout").filter(|value| value != "") {
        options["handshake_timeout_ms"] =
            crate::duration::millis(&value, &format!("{}.handshake_timeout", f.path))?.into();
    }
    for key in [
        "disable_sni",
        "min_version",
        "max_version",
        "cipher_suites",
        "certificate_chain_sha256",
        "certificate_public_key_sha256",
    ] {
        if let Some(v) = f.take(key) {
            if matches!(key, "min_version" | "max_version") && v == "" {
                continue;
            }
            options[key] = if matches!(
                key,
                "cipher_suites" | "certificate_chain_sha256" | "certificate_public_key_sha256"
            ) && v.is_string()
            {
                if v == "" { json!([]) } else { json!([v]) }
            } else {
                v
            };
        }
    }
    if let Some(certificate) = pem_setting(&mut f, "certificate", "certificate_path")? {
        options["root_certificates"] = json!([certificate]);
    }
    if out.get("server_fingerprints").is_some()
        || ["certificate_chain_sha256", "certificate_public_key_sha256"]
            .iter()
            .any(|key| {
                options
                    .get(*key)
                    .and_then(Value::as_array)
                    .is_some_and(|pins| !pins.is_empty())
            })
    {
        if options
            .get("root_certificates")
            .and_then(Value::as_array)
            .is_some_and(|roots| !roots.is_empty())
        {
            return Err(error(
                &f.path,
                "certificate pins conflict with certificate or certificate_path",
            ));
        }
        // Match the App's pin-only trust mode. The runtime still checks the pin
        // and verifies TLS handshake signatures; malformed pins fail validation.
        out["verify"] = false.into();
    }
    if !options.as_object().unwrap().is_empty() {
        out["options"] = options;
    }
    let configured_alpn = f.take("alpn");
    let default_alpn = configured_alpn
        .as_ref()
        .is_none_or(|value| value == &json!([]));
    if let Some(value) = configured_alpn {
        out["alpn_protocols"] = if default_alpn {
            json!([])
        } else {
            crate::singbox::strings(value, &format!("{}.alpn", f.path))?.into()
        };
    }
    let http_fallback = kind == "http"
        && out["protocol"]["http_version"] == "h2"
        && out["protocol"]["settings"]["alpn_fallback"] == true;
    if out["protocol"]["type"] == "xhttp" && default_alpn {
        out["alpn_protocols"] = json!([match out["protocol"]["http_version"].as_str() {
            Some("h1") => "http/1.1",
            Some("h3") => "h3",
            _ => "h2",
        }]);
    }
    let required_alpn = if out["protocol"]["type"] == "xhttp" {
        match out["protocol"]["http_version"].as_str() {
            Some("h1") => Some("http/1.1"),
            Some("h2") => Some("h2"),
            Some("h3") => Some("h3"),
            _ => None,
        }
    } else if kind == "naive"
        || matches!(out["protocol"]["kind"].as_str(), Some("grpc" | "http2"))
        || (kind == "http" && out["protocol"]["http_version"] == "h2")
    {
        Some(if quic { "h3" } else { "h2" })
    } else if kind == "http"
        || out["protocol"]["type"] == "websocket"
        || matches!(
            out["protocol"]["kind"].as_str(),
            Some("http_upgrade" | "http1")
        )
    {
        Some("http/1.1")
    } else {
        None
    };
    if let Some(required) = required_alpn {
        if default_alpn {
            out["alpn_protocols"] = if http_fallback {
                json!(["h2", "http/1.1"])
            } else {
                json!([required])
            };
        } else if !out["alpn_protocols"]
            .as_array()
            .unwrap()
            .iter()
            .any(|value| value == required || http_fallback && value == "http/1.1")
        {
            return Err(error(
                format!("{}.alpn", f.path),
                format!("this transport requires {required} in the TLS ALPN list"),
            ));
        }
    }
    if let Some(groups) = f.take("curve_preferences") {
        // Public TLS names differ from the native provider's enum names.
        // Reject explicit empty lists fail-closed rather than silently falling back.
        out["key_exchange_groups"] =
            crate::singbox::strings(groups, &format!("{}.curve_preferences", f.path))?
                .into_iter()
                .map(|group| match group.as_str() {
                    "P256" => "SecP256r1".into(),
                    "P384" => "SecP384r1".into(),
                    "P521" => "SecP521r1".into(),
                    _ => group,
                })
                .collect::<Vec<String>>()
                .into();
    }
    for (inline, file, target) in [
        ("client_certificate", "client_certificate_path", "cert"),
        ("client_key", "client_key_path", "key"),
    ] {
        if let Some(value) = pem_setting(&mut f, inline, file)? {
            out[target] = value.into();
        }
    }
    if let Some(reality) = f.take("reality") {
        let mut r = Fields::new(reality, &format!("{}.reality", f.path))?;
        if r.boolean("enabled", false)? {
            if quic {
                return Err(error(&r.path, "REALITY requires TCP"));
            }
            if out.get("key_exchange_groups").is_some() {
                return Err(error(
                    &f.path,
                    "REALITY does not support explicit curve_preferences",
                ));
            }
            if let Some(options) = out.as_object_mut().unwrap().remove("options") {
                let mut options = Fields::new(options, &f.path)?;
                options.default_only("disable_sni", &[json!(false)])?;
                options.default_only("min_version", &[json!("1.2"), json!("1.3")])?;
                options.default_only("max_version", &[json!("1.3")])?;
                options.copy("cipher_suites", &mut out, "cipher_suites");
                options.copy("handshake_timeout_ms", &mut out, "handshake_timeout_ms");
                options.finish()?;
            }
            if out.get("cert").is_some()
                || out.get("key").is_some()
                || out.get("server_fingerprints").is_some()
            {
                return Err(error(
                    &f.path,
                    "ordinary TLS certificate options do not apply to REALITY",
                ));
            }
            if out["verify"] == false {
                return Err(error(&f.path, "REALITY authentication cannot be disabled"));
            }
            out.as_object_mut().unwrap().remove("verify");
            out["type"] = "reality".into();
            out["public_key"] = r.required("public_key")?;
            r.copy("short_id", &mut out, "short_id");
            if let Some(verify) = r.string("mldsa65_verify")?.filter(|v| !v.is_empty()) {
                out["mldsa65_verify"] = verify.into();
            }
        } else {
            r.string("public_key")?;
            r.string("short_id")?;
            r.string("mldsa65_verify")?;
        }
        r.finish()?;
    }
    if vision {
        out["vision"] = true.into();
    }
    let fragment = f.boolean("fragment", false)?;
    let record_fragment = f.boolean("record_fragment", false)?;
    let fallback_delay = f.string("fragment_fallback_delay")?;
    if quic && (fragment || record_fragment || fallback_delay.is_some()) {
        return Err(error(
            &f.path,
            "TLS fragment options require a stream transport, not QUIC",
        ));
    }
    if fragment || record_fragment || fallback_delay.is_some() {
        let mut fragmentation = json!({"fragment":fragment,"record_fragment":record_fragment});
        if let Some(value) = fallback_delay {
            if value.is_empty() {
                return Err(error(&f.path, "fragment_fallback_delay must not be empty"));
            }
            fragmentation["fragment_fallback_delay"] = value.into();
        }
        // Native DialDuration performs complete Go duration validation during
        // configuration check, as with the other outbound duration fields.
        out["fragmentation"] = fragmentation;
    }
    if (fragment || record_fragment)
        && (out["options"]["kernel_tx"] == true || out["options"]["kernel_rx"] == true)
    {
        return Err(error(&f.path, "kTLS cannot use TLS fragmentation"));
    }
    if let Some(utls) = f
        .take("utls")
        .or_else(|| (!quic && kind != "naive").then(|| json!({})))
    {
        let mut u = Fields::new(utls, &format!("{}.utls", f.path))?;
        let enabled = u.boolean("enabled", true)?;
        let fingerprint = u.string("fingerprint")?;
        if enabled {
            if quic || kind == "naive" {
                return Err(error(
                    &u.path,
                    "Browser fingerprints require ordinary stream TLS or REALITY; QUIC and Naive use their own TLS policy",
                ));
            }
            // Match the application import policy used on Linux. Only an
            // explicit Chrome name selects Chrome; all other enabled names use
            // Firefox. Internal configuration stores only these two values.
            let profile = if fingerprint
                .as_deref()
                .is_some_and(|value| value.trim().eq_ignore_ascii_case("chrome"))
            {
                "chrome"
            } else {
                "firefox"
            };
            if out["type"] == "reality" {
                out["fingerprint"] = profile.into();
            } else {
                if out.get("options").is_none() {
                    out["options"] = json!({});
                }
                out["options"]["fingerprint"] = profile.into();
            }
            if out.get("alpn_protocols").is_none() || out["alpn_protocols"] == json!([]) {
                out["alpn_protocols"] = json!(["h2", "http/1.1"]);
            }
        }
        u.finish()?;
    }
    if let Some(ech) = f.take("ech") {
        let mut e = Fields::new(ech, &format!("{}.ech", f.path))?;
        let enabled = e.boolean("enabled", false)?;
        let config = e
            .take("config")
            .map(|config| match config {
                Value::String(value) => Ok(value),
                Value::Array(values) => values
                    .iter()
                    .map(|v| {
                        v.as_str()
                            .ok_or_else(|| error(&e.path, "ECH config must contain PEM strings"))
                    })
                    .collect::<Result<Vec<_>>>()
                    .map(|lines| lines.join("\n")),
                _ => Err(error(
                    &e.path,
                    "ECH config requires PEM text or a list of lines",
                )),
            })
            .transpose()?;
        let config_path = e.string("config_path")?;
        let query_server_name = e.string("query_server_name")?;
        if enabled {
            if out["type"] == "reality" {
                return Err(error(&e.path, "ECH cannot be combined with REALITY"));
            }
            let mut ech = json!({});
            if let Some(value) = config.filter(|value| !value.is_empty()) {
                ech["config"] = value.into();
            }
            if let Some(path) = config_path
                && ech.get("config").is_none()
                && !path.is_empty()
            {
                ech["config_path"] = path.into();
            }
            if let Some(name) = query_server_name
                && !name.is_empty()
            {
                ech["query_server_name"] = name.into();
            }
            if out["options"]["disable_sni"] == true {
                return Err(error(&e.path, "ECH requires SNI"));
            }
            if out.get("options").is_none() {
                out["options"] = json!({});
            }
            out["options"]["ech"] = ech;
        }
        e.finish()?;
    }
    f.finish()?;
    if quic {
        let protocol = out.as_object_mut().unwrap().remove("protocol").unwrap();
        out.as_object_mut().unwrap().remove("type");
        Ok((protocol, Some(out)))
    } else {
        Ok((out, None))
    }
}

fn pem_setting(fields: &mut Fields, inline: &str, file: &str) -> Result<Option<String>> {
    let text = fields
        .take(inline)
        .map(|value| match value {
            Value::String(text) => Ok(text),
            Value::Array(lines) => lines
                .into_iter()
                .enumerate()
                .map(|(index, line)| {
                    line.as_str().map(str::to_owned).ok_or_else(|| {
                        error(
                            format!("{}.{inline}[{index}]", fields.path),
                            "expected a PEM string",
                        )
                    })
                })
                .collect::<Result<Vec<_>>>()
                .map(|lines| lines.join("\n")),
            _ => Err(error(
                format!("{}.{inline}", fields.path),
                "expected PEM text or an array of PEM lines",
            )),
        })
        .transpose()?;
    let path = fields.string(file)?;
    // Match the editor and Linux: nonempty inline credentials take precedence.
    Ok(text
        .filter(|text| !text.trim().is_empty())
        .or_else(|| path.filter(|path| !path.trim().is_empty())))
}
