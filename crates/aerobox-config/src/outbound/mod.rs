mod protocols;
mod tls;
mod transport;

use crate::{Fields, Result, address, error};
use serde_json::{Value, json};

/// Hysteria2 hopping ports supersede its single port. Use the same endpoint
/// test for import, selection and runtime conversion.
pub fn server_port(node: &Value) -> Option<u16> {
    let port = if node["type"] == "hysteria2"
        && let Some(ports) = node.get("server_ports")
        && ports != ""
        && ports.as_array().is_none_or(|ports| !ports.is_empty())
    {
        ports
            .as_array()
            .map_or(Some(ports), |ports| ports.first())?
            .as_str()?
            .split(':')
            .next()?
            .parse()
            .ok()?
    } else {
        u16::try_from(node["server_port"].as_u64()?).ok()?
    };
    (port != 0).then_some(port)
}

/// Convert a single AeroBox/sing-box outbound into a named Rust client group.
/// Returns an error for every field that cannot be represented faithfully.
pub fn convert_outbound(value: Value, path: &str) -> Result<Value> {
    let resolved_port = server_port(&value);
    let mut f = Fields::new(value, path)?;
    let kind = f.text("type")?;
    let tag = f.text("tag")?;
    if tag.is_empty() {
        return Err(error(format!("{path}.tag"), "must not be empty"));
    }
    // The outbound tag names its group. Reusing it on the inline client
    // collides when latency probes enable the control catalog; the catalog
    // assigns internal client identities while routes keep the group tag.
    let mut client = json!({});
    if kind == "direct" {
        // Android's direct group is remapped to __aerobox_direct. Keep its
        // configured client distinct from the catalog's built-in DIRECT.
        client["name"] = tag.clone().into();
    }
    if kind != "direct" {
        let server = f.text("server")?;
        f.take("server_port");
        let port = resolved_port
            .ok_or_else(|| error(format!("{path}.server_port"), "required port in 1..65535"))?;
        client["address"] = address(&server, u64::from(port), path)?.into();
    }
    f.copy("bind_interface", &mut client, "bind_interface");
    f.copy("domain_resolver", &mut client, "domain_resolver");
    let udp = match f.string("network")?.as_deref() {
        None | Some("" | "tcp,udp" | "udp,tcp") => true,
        Some("tcp") => false,
        Some("udp") if kind == "http" => {
            return Err(error(
                format!("{path}.network"),
                "HTTP CONNECT requires TCP",
            ));
        }
        Some("udp") => {
            client["tcp_enabled"] = false.into();
            true
        }
        Some(_) => {
            return Err(error(
                format!("{path}.network"),
                "expected tcp, udp, or tcp,udp",
            ));
        }
    };
    let protocols::ProtocolSpec {
        mut protocol,
        vision,
        vless_encrypted,
    } = protocols::convert(&kind, &mut f, udp, path)?;
    if !udp && !matches!(kind.as_str(), "direct" | "http") {
        protocol["udp_enabled"] = false.into();
    }
    if let Some(v) = f.take("multiplex") {
        let mut mux = Fields::new(v, &format!("{path}.multiplex"))?;
        if mux.boolean("enabled", false)? {
            if vision {
                return Err(error(&mux.path, "VLESS Vision does not support multiplex"));
            }
            if !["shadowsocks", "vmess", "vless", "trojan"].contains(&kind.as_str()) {
                return Err(error(
                    &mux.path,
                    "multiplex requires Shadowsocks, VMess, VLESS or Trojan",
                ));
            }
            let mut out = json!({});
            if let Some(name) = mux.string("protocol")? {
                if !["smux", "yamux", "h2mux"].contains(&name.as_str()) {
                    return Err(error(
                        format!("{}.protocol", mux.path),
                        "multiplex protocol must be smux, yamux or h2mux",
                    ));
                }
                out["protocol"] = name.into();
            }
            for key in ["max_connections", "min_streams", "max_streams", "padding"] {
                mux.copy(key, &mut out, key);
            }
            if let Some(value) = mux.take("brutal") {
                out["brutal"] = crate::brutal::convert(value, &format!("{}.brutal", mux.path))?;
            }
            if kind == "shadowsocks" {
                protocol = json!({"type":"multiplex","settings":out,"protocol":protocol});
            } else {
                protocol["h2mux"] = out;
            }
            mux.finish()?;
        } else {
            mux.default_only(
                "protocol",
                &[json!(""), json!("smux"), json!("yamux"), json!("h2mux")],
            )?;
            for key in [
                "max_connections",
                "min_streams",
                "max_streams",
                "padding",
                "brutal",
            ] {
                mux.take(key);
            }
            mux.finish()?;
        }
    }
    let tls = f.take("tls");
    let has_tls = tls
        .as_ref()
        .and_then(|v| v.get("enabled"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if vision && !vless_encrypted && !has_tls {
        return Err(error(
            format!("{path}.flow"),
            "VLESS Vision requires TLS or REALITY",
        ));
    }
    if ["anytls", "trojan", "naive", "tuic", "hysteria2"].contains(&kind.as_str()) && !has_tls {
        return Err(error(
            format!("{path}.tls.enabled"),
            "this protocol requires TLS",
        ));
    }
    if kind == "tsubasa" && has_tls {
        return Err(error(
            format!("{path}.tls.enabled"),
            "Tsubasa uses its own built-in encryption and cannot use outer TLS",
        ));
    }
    let native_quic = ["hysteria2", "tuic"].contains(&kind.as_str())
        || (kind == "naive" && protocol["settings"]["quic"] == true);
    let plugin_quic = crate::ss_plugin::uses_quic(&protocol);
    if plugin_quic && (has_tls || f.values.contains_key("transport")) {
        return Err(error(
            path,
            "v2ray-plugin QUIC configures its own transport and TLS through plugin_opts",
        ));
    }
    let mut quic_transport = native_quic || plugin_quic;
    if let Some(v) = f.take("transport") {
        if matches!(kind.as_str(), "tsubasa" | "socks") {
            return Err(error(
                format!("{path}.transport"),
                "this protocol does not support stream transports",
            ));
        }
        if vision && !vless_encrypted {
            return Err(error(
                format!("{path}.transport"),
                "VLESS Vision requires TCP without an additional stream transport",
            ));
        }
        let (wrapped, quic) = transport::convert(v, protocol, tls.as_ref(), path)?;
        protocol = wrapped;
        quic_transport |= quic;
    }
    if let Some(tls) = tls {
        let (wrapped, quic) = tls::convert(tls, protocol, quic_transport, &kind, path)?;
        protocol = wrapped;
        if let Some(quic) = quic {
            client["quic_settings"] = quic;
        }
    }
    if quic_transport {
        client["transport"] = "quic".into();
    } else if kind == "tsubasa" {
        client["transport"] = "udp".into();
    }
    if matches!(kind.as_str(), "hysteria2" | "tuic") {
        crate::quic::configure(&mut f, &mut client)?;
    }
    crate::dial_fields::convert(
        &mut f,
        &mut client,
        &kind,
        quic_transport || kind == "tsubasa",
    )?;
    if let Some(uot) = f.take("udp_over_tcp") {
        let (enabled, version) = match uot {
            Value::Bool(enabled) => (enabled, 2),
            value => {
                let mut u = Fields::new(value, &format!("{path}.udp_over_tcp"))?;
                let enabled = u.boolean("enabled", true)?;
                let version = u
                    .take("version")
                    .unwrap_or(json!(2))
                    .as_u64()
                    .ok_or_else(|| error(&u.path, "invalid UoT version"))?;
                u.finish()?;
                (enabled, version)
            }
        };
        if !matches!(version, 1 | 2) {
            return Err(error(
                format!("{path}.udp_over_tcp.version"),
                "expected 1 or 2",
            ));
        }
        if enabled {
            if !["shadowsocks", "socks", "naive"].contains(&kind.as_str()) {
                return Err(error(
                    format!("{path}.udp_over_tcp"),
                    "UoT is not configurable for this protocol",
                ));
            }
            if kind == "naive" && native_quic {
                protocol["settings"]["udp_over_tcp"] = version.into();
            } else {
                protocol = json!({"type":"udp_over_tcp","version":version,"protocol":protocol});
            }
        }
    }
    client["protocol"] = protocol;
    f.finish()?;
    Ok(json!({"client_group":tag, "client_chains":[{"chain":[client]}]}))
}
