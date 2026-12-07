use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::json;
use shadowsocks_service::shadowsocks::{
    ServerConfig,
    config::{Mode, ServerUser, ServerUserManager},
    crypto::CipherKind,
};
use shoes::{config::Config, dial_options::DialDuration};
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    #[serde(default)]
    log: Log,
    inbounds: Vec<Inbound>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Log {
    #[serde(default)]
    disabled: bool,
    level: Option<String>,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum Inbound {
    Vless {
        tag: Option<String>,
        listen: Option<IpAddr>,
        listen_port: u16,
        users: Vec<VlessUser>,
        tls: Option<Box<Tls>>,
        decryption: Option<String>,
    },
    Shadowsocks {
        tag: Option<String>,
        listen: Option<IpAddr>,
        listen_port: u16,
        method: String,
        password: String,
        #[serde(default)]
        users: Vec<SsUser>,
        network: Option<Network>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VlessUser {
    #[serde(rename = "name")]
    _name: Option<String>,
    uuid: Uuid,
    flow: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Tls {
    #[serde(default)]
    enabled: bool,
    certificate: Option<Pem>,
    certificate_path: Option<PathBuf>,
    key: Option<Pem>,
    key_path: Option<PathBuf>,
    #[serde(default)]
    alpn: Vec<String>,
    server_name: Option<String>,
    reality: Option<Reality>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Pem {
    Text(String),
    Lines(Vec<String>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reality {
    enabled: bool,
    private_key: String,
    short_id: ShortIds,
    handshake: Handshake,
    max_time_difference: Option<DialDuration>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ShortIds {
    One(String),
    Many(Vec<String>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Handshake {
    server: String,
    server_port: u16,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SsUser {
    name: String,
    password: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Network {
    Tcp,
    Udp,
}

pub struct Listeners {
    pub log_level: log::LevelFilter,
    pub vless: Vec<Config>,
    pub shadowsocks: Vec<ServerConfig>,
}

impl Listeners {
    pub fn load(path: &Path) -> Result<Self> {
        let file =
            std::fs::File::open(path).with_context(|| format!("读取配置 {}", path.display()))?;
        let doc: Document = serde_json::from_reader(file).context("解析服务端 JSON")?;
        ensure!(!doc.inbounds.is_empty(), "inbounds 至少需要一个入站");
        let level = shoes::logging::parse_log_level(doc.log.level.as_deref().unwrap_or("error"))
            .context("未知日志级别")?;
        let mut listeners = Self {
            log_level: if doc.log.disabled {
                log::LevelFilter::Off
            } else {
                level
            },
            vless: Vec::new(),
            shadowsocks: Vec::new(),
        };
        let mut bindings = Vec::new();
        let mut tags = HashSet::new();
        for inbound in doc.inbounds {
            let (tag, ip, port, tcp, udp) = match &inbound {
                Inbound::Vless {
                    tag,
                    listen,
                    listen_port,
                    ..
                } => (tag, listen, listen_port, true, false),
                Inbound::Shadowsocks {
                    tag,
                    listen,
                    listen_port,
                    network,
                    ..
                } => (
                    tag,
                    listen,
                    listen_port,
                    !matches!(network, Some(Network::Udp)),
                    !matches!(network, Some(Network::Tcp)),
                ),
            };
            if let Some(tag) = tag {
                ensure!(
                    !tag.is_empty() && tags.insert(tag.clone()),
                    "入站 tag 不能为空或重复"
                );
            }
            ensure!(*port > 0, "listen_port 不能为 0");
            let address = SocketAddr::new(ip.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST)), *port);
            for (enabled, transport) in [(tcp, "tcp"), (udp, "udp")] {
                if enabled {
                    ensure!(
                        !bindings.iter().any(|&(other, kind)| {
                            transport == kind && overlaps(address, other)
                        }),
                        "监听地址冲突 {address}/{transport}"
                    );
                    bindings.push((address, transport));
                }
            }
            match inbound {
                Inbound::Vless {
                    tag,
                    users,
                    tls,
                    decryption,
                    ..
                } => listeners.vless.push(vless(
                    address,
                    tag,
                    users,
                    tls.map(|tls| *tls),
                    decryption,
                    path.parent().unwrap_or(Path::new(".")),
                )?),
                Inbound::Shadowsocks {
                    method,
                    password,
                    users,
                    network,
                    ..
                } => listeners
                    .shadowsocks
                    .push(shadowsocks(address, &method, password, users, network)?),
            }
        }
        if !listeners.vless.is_empty() {
            listeners.vless.insert(
                0,
                Config::GlobalSettings(shoes::config::GlobalSettings {
                    limits: shoes::config::GlobalLimits {
                        max_connections: Some(4096),
                        max_connections_per_ip: Some(256),
                        max_streams: Some(16_384),
                        max_streams_per_connection: Some(256),
                        max_udp_destinations: Some(256),
                        ..shoes::config::GlobalLimits::default()
                    },
                    ..shoes::config::GlobalSettings::default()
                }),
            );
        }
        Ok(listeners)
    }
}

fn vless(
    address: SocketAddr,
    name: Option<String>,
    users: Vec<VlessUser>,
    tls: Option<Tls>,
    decryption: Option<String>,
    directory: &Path,
) -> Result<Config> {
    let first = users.first().context("VLESS 入站至少需要一个用户")?;
    let flow = first.flow.as_deref().unwrap_or("");
    let vision = match flow {
        "" => false,
        "xtls-rprx-vision" => true,
        _ => anyhow::bail!("未知 VLESS flow"),
    };
    let mut ids = Vec::with_capacity(users.len());
    for user in &users {
        ensure!(
            user.flow.as_deref().unwrap_or("") == flow,
            "同一 VLESS 入站的用户需要使用相同的 flow"
        );
        ids.push(user.uuid);
    }
    let encrypted = decryption
        .as_deref()
        .is_some_and(|v| !matches!(v, "" | "none"));
    let mut protocol = json!({
        "type": "vless",
        "user_id": ids,
        "vision": vision && encrypted,
    });
    if encrypted {
        protocol["decryption"] = json!(decryption);
    }
    if let Some(tls) = tls {
        if tls.enabled {
            protocol = tls.wrap(protocol, vision && !encrypted, directory)?;
        } else {
            ensure!(
                tls.reality.is_none() && tls.cert_settings_empty() && tls.server_name.is_none(),
                "tls.enabled 为 false 时不能配置 TLS 参数"
            );
            ensure!(!vision || encrypted, "Vision 需要 TLS 或 VLESS decryption");
        }
    } else {
        ensure!(!vision || encrypted, "Vision 需要 TLS 或 VLESS decryption");
    }
    serde_json::from_value(json!({
        "name": name,
        "address": address.to_string(),
        "protocol": protocol,
    }))
    .context("构造 VLESS 入站")
}

impl Tls {
    fn cert_settings_empty(&self) -> bool {
        self.certificate.is_none()
            && self.certificate_path.is_none()
            && self.key.is_none()
            && self.key_path.is_none()
            && self.alpn.is_empty()
    }

    fn wrap(
        self,
        protocol: serde_json::Value,
        vision: bool,
        directory: &Path,
    ) -> Result<serde_json::Value> {
        if let Some(reality) = &self.reality {
            ensure!(
                reality.enabled && self.cert_settings_empty(),
                "REALITY 需要启用，且单独配置握手参数"
            );
            let host = &reality.handshake.server;
            let port = reality.handshake.server_port;
            ensure!(port > 0 && !host.is_empty(), "无效的 REALITY 握手地址");
            let dest = match host.parse::<IpAddr>() {
                Ok(ip) => SocketAddr::new(ip, port).to_string(),
                Err(_) => format!("{}:{port}", dns_name(host)?),
            };
            let name = dns_name(self.server_name.as_deref().unwrap_or(host))?;
            let ids = match &reality.short_id {
                ShortIds::One(id) => vec![id],
                ShortIds::Many(ids) => ids.iter().collect(),
            };
            ensure!(
                !ids.is_empty()
                    && ids.iter().all(|id| id.len() <= 16
                        && id.len() % 2 == 0
                        && id.bytes().all(|b| b.is_ascii_hexdigit())),
                "无效的 REALITY short_id"
            );
            // Preserve REALITY's safe 60s default window when omitted; only explicit "0"
            // disables timestamp checks. Non-zero values must be >= 1s (matching REALITY's
            // 32-bit Unix seconds timestamp granularity).
            let max_time_diff = match reality.max_time_difference {
                None => Some(60_000u64),
                Some(value) if value.0.is_zero() => None,
                Some(value) => {
                    ensure!(
                        value.0 >= std::time::Duration::from_secs(1) && value.0.subsec_nanos() == 0,
                        "max_time_difference 非零值需为至少 1 秒的整秒时长"
                    );
                    Some(
                        u64::try_from(value.0.as_millis())
                            .context("max_time_difference 超出范围")?,
                    )
                }
            };
            let target = json!({
                "private_key": reality.private_key,
                "dest": dest,
                "short_ids": ids,
                "max_time_diff": max_time_diff,
                "vision": vision,
                "protocol": protocol,
            });
            return Ok(json!({"type": "tls", "reality_targets": {name: target}}));
        }
        let cert = pem(
            self.certificate,
            self.certificate_path,
            directory,
            "certificate",
        )?;
        let key = pem(self.key, self.key_path, directory, "key")?;
        let target = json!({
            "cert": cert,
            "key": key,
            "alpn_protocols": self.alpn,
            "vision": vision,
            "protocol": protocol,
        });
        Ok(match self.server_name {
            Some(name) => json!({"type": "tls", "tls_targets": {(dns_name(&name)?): target}}),
            None => json!({"type": "tls", "default_tls_target": target}),
        })
    }
}

fn pem(
    inline: Option<Pem>,
    path: Option<PathBuf>,
    directory: &Path,
    field: &str,
) -> Result<String> {
    let text = match (inline, path) {
        (Some(Pem::Text(text)), None) => text,
        (Some(Pem::Lines(lines)), None) => lines.join("\n"),
        (None, Some(path)) if !path.as_os_str().is_empty() => {
            std::fs::read_to_string(directory.join(path))
                .with_context(|| format!("读取 TLS {field}_path 失败"))?
        }
        _ => anyhow::bail!("tls 需要且只能设置 {field} 或 {field}_path 之一"),
    };
    ensure!(!text.trim().is_empty(), "tls.{field} 不能为空");
    Ok(text)
}

fn overlaps(a: SocketAddr, b: SocketAddr) -> bool {
    if a.port() != b.port() {
        return false;
    }
    match (a.ip().to_canonical(), b.ip().to_canonical()) {
        (IpAddr::V4(a), IpAddr::V4(b)) => a == b || a.is_unspecified() || b.is_unspecified(),
        (IpAddr::V6(a), IpAddr::V6(b)) => a == b || a.is_unspecified() || b.is_unspecified(),
        (IpAddr::V6(v6), IpAddr::V4(_)) | (IpAddr::V4(_), IpAddr::V6(v6)) => v6.is_unspecified(),
    }
}

fn dns_name(value: &str) -> Result<String> {
    let name = rustls_pki_types::DnsName::try_from(value).context("无效的 TLS 或 REALITY 域名")?;
    Ok(name.as_ref().to_ascii_lowercase())
}

fn shadowsocks(
    address: SocketAddr,
    method: &str,
    password: String,
    users: Vec<SsUser>,
    network: Option<Network>,
) -> Result<ServerConfig> {
    ensure!(
        matches!(
            method,
            "2022-blake3-aes-128-gcm" | "2022-blake3-aes-256-gcm" | "2022-blake3-chacha20-poly1305"
        ),
        "只支持 Shadowsocks 2022 加密方法"
    );
    ensure!(
        !password.contains(':'),
        "服务端 password 需要单个 Base64 密钥"
    );
    let cipher: CipherKind = method
        .parse()
        .map_err(|_| anyhow::anyhow!("无法加载 SS2022 加密方法"))?;
    let mut config = ServerConfig::new(address, password, cipher)
        .map_err(|_| anyhow::anyhow!("SS2022 密钥格式或长度不正确"))?;
    config.set_mode(match network {
        None => Mode::TcpAndUdp,
        Some(Network::Tcp) => Mode::TcpOnly,
        Some(Network::Udp) => Mode::UdpOnly,
    });
    if !users.is_empty() {
        ensure!(
            method != "2022-blake3-chacha20-poly1305",
            "SS2022 多用户需要 AES-GCM"
        );
        let mut manager = ServerUserManager::new();
        for user in users {
            let user = ServerUser::with_encoded_key(user.name, &user.password)
                .map_err(|_| anyhow::anyhow!("无效的 SS2022 用户密钥"))?;
            ensure!(
                user.key().len() == cipher.key_len(),
                "SS2022 用户密钥长度不正确"
            );
            ensure!(
                manager.get_user_by_hash(user.identity_hash()).is_none(),
                "重复的 SS2022 用户密钥"
            );
            manager.add_user(user);
        }
        config.set_user_manager(manager);
    }
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use shoes::config::ServerProxyConfig;

    #[test]
    fn reality_time_policy_defaults_to_safe_window_and_respects_explicit_zero() {
        for (input, expected) in [
            (None, Some(60_000)),
            (Some("0"), None),
            (Some("1m30s"), Some(90_000)),
        ] {
            let mut document = json!({
                "enabled": true,
                "server_name": "EXAMPLE.COM",
                "reality": {
                    "enabled": true,
                    "private_key": "test-key",
                    "short_id": "1234",
                    "handshake": {"server": "127.0.0.1", "server_port": 443}
                }
            });
            if let Some(input) = input {
                document["reality"]["max_time_difference"] = json!(input);
            }
            let tls: Tls = serde_json::from_value(document).unwrap();
            let user = VlessUser {
                _name: None,
                uuid: Uuid::new_v4(),
                flow: Some("xtls-rprx-vision".into()),
            };
            let Config::Server(server) = vless(
                "127.0.0.1:8443".parse().unwrap(),
                Some("node".into()),
                vec![user],
                Some(tls),
                None,
                Path::new("."),
            )
            .unwrap() else {
                panic!("expected a server");
            };
            assert_eq!(server.name.as_deref(), Some("node"));
            let ServerProxyConfig::Tls {
                reality_targets, ..
            } = server.protocol
            else {
                panic!("expected a REALITY listener");
            };
            let target = &reality_targets["example.com"];
            assert_eq!(target.max_time_diff, expected);
            assert!(target.vision);
        }
        // Sub-second non-zero values must be rejected instead of truncating to 0s.
        let subsecond: Tls = serde_json::from_value(json!({
            "enabled": true,
            "server_name": "EXAMPLE.COM",
            "reality": {
                "enabled": true,
                "private_key": "test-key",
                "short_id": "1234",
                "handshake": {"server": "127.0.0.1", "server_port": 443},
                "max_time_difference": "500ms"
            }
        }))
        .unwrap();
        let user = VlessUser {
            _name: None,
            uuid: Uuid::new_v4(),
            flow: None,
        };
        assert!(
            vless(
                "127.0.0.1:8443".parse().unwrap(),
                None,
                vec![user],
                Some(subsecond),
                None,
                Path::new("."),
            )
            .is_err()
        );
    }
}
