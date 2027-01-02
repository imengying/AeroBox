//! Tsubasa client settings shared by node conversion and the runtime.
use std::net::{IpAddr, SocketAddr};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{Fields, Result, error};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TsubasaObfsMode {
    Plain,
    #[default]
    Tls,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TsubasaLookMode {
    #[default]
    None,
    Quic,
}

impl TsubasaLookMode {
    pub fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }
}

fn default_paths() -> u8 {
    1
}

fn default_true() -> bool {
    true
}

fn is_true(value: &bool) -> bool {
    *value
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TsubasaClientConfig {
    pub password: String,
    #[serde(default)]
    pub obfs: bool,
    #[serde(default)]
    pub obfs_mode: TsubasaObfsMode,
    #[serde(default, skip_serializing_if = "TsubasaLookMode::is_none")]
    pub look: TsubasaLookMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(default)]
    pub fec: bool,
    #[serde(default = "default_paths")]
    pub paths: u8,
    #[serde(default = "default_true")]
    pub pq: bool,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub hop_secs: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub also: Vec<AdditionalAddress>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<u16>,
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub udp_enabled: bool,
}

pub const MAX_CONFIG_PORTS: usize = 8;

/// A bare IP uses the ports advertised by the server. An explicit port must be nonzero.
#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(try_from = "String", into = "String")]
pub struct AdditionalAddress(SocketAddr);

impl AdditionalAddress {
    pub fn socket_addr(self) -> SocketAddr {
        self.0
    }
}

impl std::str::FromStr for AdditionalAddress {
    type Err = &'static str;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        let addr = value.trim();
        if let Ok(ip) = addr.parse::<IpAddr>() {
            return Ok(Self(SocketAddr::new(ip, 0)));
        }
        addr.parse::<SocketAddr>()
            .ok()
            .filter(|a| a.port() != 0)
            .map(Self)
            .ok_or("expected an IP address or IP:port with a nonzero port")
    }
}

impl TryFrom<String> for AdditionalAddress {
    type Error = &'static str;

    fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
        value.parse()
    }
}

impl From<AdditionalAddress> for String {
    fn from(value: AdditionalAddress) -> String {
        if value.0.port() == 0 {
            value.0.ip().to_string()
        } else {
            value.0.to_string()
        }
    }
}

fn parse_also(value: &Value) -> Result<Vec<AdditionalAddress>> {
    let parse = |s: &str| s.parse().map_err(|msg: &'static str| error("also", msg));
    match value {
        Value::String(s) if s.trim().is_empty() => Ok(Vec::new()),
        Value::String(s) => s.split(',').map(parse).collect(),
        Value::Array(list) => list
            .iter()
            .map(|item| {
                parse(
                    item.as_str()
                        .ok_or_else(|| error("also", "expected an address string"))?,
                )
            })
            .collect(),
        _ => Err(error(
            "also",
            "expected comma-separated addresses or a string array",
        )),
    }
}

/// Text representation for subscription imports and the Android node editor.
pub fn also_text(value: &Value) -> Result<String> {
    Ok(parse_also(value)?
        .into_iter()
        .map(String::from)
        .collect::<Vec<_>>()
        .join(","))
}

fn parse_port_item(raw: &str) -> Result<u16> {
    let port: u16 = raw
        .trim()
        .parse()
        .map_err(|_| error("ports", "expected UDP ports in 1..=65535"))?;
    if port == 0 {
        return Err(error("ports", "expected UDP ports in 1..=65535"));
    }
    Ok(port)
}

fn parse_ports(value: &Value) -> Result<Vec<u16>> {
    let mut out = Vec::new();
    match value {
        Value::String(s) if s.trim().is_empty() => return Ok(out),
        Value::String(s) => {
            for item in s.split(',') {
                out.push(parse_port_item(item)?);
            }
        }
        Value::Array(list) => {
            for item in list {
                let port = if let Some(n) = item.as_u64() {
                    u16::try_from(n)
                        .ok()
                        .filter(|&p| p != 0)
                        .ok_or_else(|| error("ports", "expected UDP ports in 1..=65535"))?
                } else if let Some(s) = item.as_str() {
                    parse_port_item(s)?
                } else {
                    return Err(error(
                        "ports",
                        "expected comma-separated ports or a port array",
                    ));
                };
                out.push(port);
            }
        }
        Value::Number(n) => {
            let port = n
                .as_u64()
                .and_then(|v| u16::try_from(v).ok())
                .filter(|&p| p != 0)
                .ok_or_else(|| error("ports", "expected UDP ports in 1..=65535"))?;
            out.push(port);
        }
        _ => {
            return Err(error(
                "ports",
                "expected comma-separated ports or a port array",
            ));
        }
    }
    validate_ports(&out)?;
    Ok(out)
}

fn validate_ports(ports: &[u16]) -> Result<()> {
    if ports.len() > MAX_CONFIG_PORTS {
        return Err(error("ports", "at most 8 ports are allowed"));
    }
    for (idx, &port) in ports.iter().enumerate() {
        if port == 0 {
            return Err(error("ports", "expected UDP ports in 1..=65535"));
        }
        if ports[..idx].contains(&port) {
            return Err(error("ports", "duplicate port"));
        }
    }
    Ok(())
}

/// Text representation of Tsubasa `ports=` for subscription imports and the Android node editor.
pub fn ports_text(value: &Value) -> Result<String> {
    Ok(parse_ports(value)?
        .into_iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(","))
}

impl TsubasaClientConfig {
    pub fn validate(&self) -> Result<()> {
        if self.password.is_empty() {
            return Err(error("password", "must not be empty"));
        }
        if !(1..=16).contains(&self.paths) {
            return Err(error("paths", "expected an integer in 1..=16"));
        }
        if self.look == TsubasaLookMode::Quic {
            if self.obfs {
                return Err(error("obfs", "cannot be enabled when look is quic"));
            }
            if !self.pq {
                return Err(error("pq", "cannot be disabled when look is quic"));
            }
        } else if self.sni.as_deref().is_some_and(|s| !s.trim().is_empty()) {
            return Err(error("sni", "requires look: quic"));
        }
        if self.hop_secs != 0 && !(30..=86_400).contains(&self.hop_secs) {
            return Err(error(
                "hop_secs",
                "expected 0 or a duration between 30s and 24h",
            ));
        }
        validate_ports(&self.ports)?;
        Ok(())
    }
}

pub(crate) fn convert(f: &mut Fields, path: &str) -> Result<Value> {
    let look = match f.string("look")?.as_deref().map(str::trim) {
        None | Some("") => TsubasaLookMode::None,
        Some(s) if s.eq_ignore_ascii_case("none") => TsubasaLookMode::None,
        Some(s) if s.eq_ignore_ascii_case("quic") => TsubasaLookMode::Quic,
        _ => return Err(error(format!("{path}.look"), "expected quic or none")),
    };
    let obfs_mode = match f.string("obfs_mode")?.as_deref() {
        None | Some("tls") => TsubasaObfsMode::Tls,
        Some("plain") => TsubasaObfsMode::Plain,
        _ => return Err(error(format!("{path}.obfs_mode"), "expected plain or tls")),
    };
    let paths = match f.take("paths") {
        None => default_paths(),
        Some(v) => v
            .as_u64()
            .and_then(|n| u8::try_from(n).ok())
            .ok_or_else(|| error(format!("{path}.paths"), "expected an integer in 1..=16"))?,
    };
    let hop_secs = match f.take("hop") {
        None => 0,
        Some(v) => {
            let nanos = crate::duration::nanos(&v, &format!("{path}.hop"))?;
            if !nanos.is_multiple_of(1_000_000_000) {
                return Err(error(format!("{path}.hop"), "expected whole seconds"));
            }
            nanos / 1_000_000_000
        }
    };
    let at_node = |e: crate::Error| {
        let field = if e.path == "hop_secs" { "hop" } else { &e.path };
        error(format!("{path}.{field}"), e.message)
    };
    let settings = TsubasaClientConfig {
        password: f.text("password")?,
        obfs: f.boolean("obfs", false)?,
        obfs_mode,
        look,
        sni: f
            .string("sni")?
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        fec: f.boolean("fec", false)?,
        paths,
        pq: f.boolean("pq", true)?,
        hop_secs,
        also: f
            .take("also")
            .as_ref()
            .map(parse_also)
            .transpose()
            .map_err(at_node)?
            .unwrap_or_default(),
        ports: f
            .take("ports")
            .as_ref()
            .map(parse_ports)
            .transpose()
            .map_err(at_node)?
            .unwrap_or_default(),
        udp_enabled: true,
    };
    settings.validate().map_err(at_node)?;
    let mut protocol = serde_json::to_value(settings).map_err(|e| error(path, e.to_string()))?;
    protocol["type"] = "tsubasa".into();
    Ok(protocol)
}
