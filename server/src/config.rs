use std::{
    collections::HashSet,
    io::BufReader,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
};

use aerobox_tsubasa::{
    LookMode, ObfsMode, ServerConfig as TsubasaServerConfig, ServerUser as TsubasaServerUser,
};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use shadowsocks_service::shadowsocks::{
    ServerConfig,
    config::{Mode, ServerUser, ServerUserManager},
    crypto::CipherKind,
};
use shoes::{
    config::{
        self, Config, NetLocation, NoneOrSome, OneOrSome, RealityServerConfig, ServerProxyConfig,
        TlsServerConfig, vless::VlessEncryptionSetting,
    },
    dial_options::DialDuration,
};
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
    Tsubasa {
        tag: Option<String>,
        listen: Option<IpAddr>,
        listen_port: u16,
        #[serde(default)]
        listen_ports: Vec<u16>,
        password: Option<String>,
        #[serde(default)]
        users: Vec<TsubasaUser>,
        #[serde(default)]
        obfs: bool,
        obfs_mode: Option<String>,
        look: Option<String>,
        look_site: Option<String>,
        #[serde(default)]
        fec: bool,
        #[serde(default = "default_true")]
        pq: bool,
        max_rate: Option<String>,
    },
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TsubasaUser {
    name: String,
    password: String,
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
    short_id: OneOrSome<String>,
    handshake: Handshake,
    max_time_difference: Option<DialDuration>,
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
    pub tsubasa: Vec<TsubasaServerConfig>,
}

impl Listeners {
    pub fn load(path: &Path) -> Result<Self> {
        let file =
            std::fs::File::open(path).with_context(|| format!("读取配置 {}", path.display()))?;
        let doc: Document =
            serde_json::from_reader(BufReader::new(file)).context("解析服务端 JSON")?;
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
            tsubasa: Vec::new(),
        };
        let mut bindings = Vec::new();
        let mut tags = HashSet::new();
        for inbound in doc.inbounds {
            let (tag, ip, ports, tcp, udp) = match &inbound {
                Inbound::Vless {
                    tag,
                    listen,
                    listen_port,
                    ..
                } => (tag, listen, vec![*listen_port], true, false),
                Inbound::Shadowsocks {
                    tag,
                    listen,
                    listen_port,
                    network,
                    ..
                } => (
                    tag,
                    listen,
                    vec![*listen_port],
                    !matches!(network, Some(Network::Udp)),
                    !matches!(network, Some(Network::Tcp)),
                ),
                Inbound::Tsubasa {
                    tag,
                    listen,
                    listen_port,
                    listen_ports,
                    ..
                } => {
                    let mut all_ports = vec![*listen_port];
                    for &p in listen_ports {
                        if !all_ports.contains(&p) {
                            all_ports.push(p);
                        }
                    }
                    ensure!(
                        all_ports.len() <= aerobox_tsubasa::MAX_PORTS,
                        "Tsubasa 监听端口数量不能超过 {}",
                        aerobox_tsubasa::MAX_PORTS
                    );
                    (tag, listen, all_ports, false, true)
                }
            };
            if let Some(tag) = tag {
                ensure!(
                    !tag.is_empty() && tags.insert(tag.clone()),
                    "入站 tag 不能为空或重复"
                );
            }
            let bind_ip = ip.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
            let mut addresses = Vec::with_capacity(ports.len());
            for port in ports {
                ensure!(port > 0, "listen_port 不能为 0");
                let address = SocketAddr::new(bind_ip, port);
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
                addresses.push(address);
            }
            let address = addresses[0];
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
                Inbound::Tsubasa {
                    password,
                    users,
                    obfs,
                    obfs_mode,
                    look,
                    look_site,
                    fec,
                    pq,
                    max_rate,
                    ..
                } => listeners.tsubasa.push(tsubasa(
                    addresses, password, users, obfs, obfs_mode, look, look_site, fec, pq, max_rate,
                )?),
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
        ids.push(user.uuid.to_string());
    }
    let decryption = VlessEncryptionSetting::from(decryption.unwrap_or_default());
    let encrypted = !decryption.is_disabled();
    let mut protocol = ServerProxyConfig::Vless {
        user_id: OneOrSome::Some(ids),
        decryption,
        _invalid_encryption: (),
        vision: vision && encrypted,
        encryption_limits: None,
        udp_enabled: true,
        fallback: None,
    };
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
    Ok(Config::Server(config::ServerConfig {
        name,
        sniff: false,
        dns_hijack: false,
        bind_location: NetLocation::from_ip_addr(address.ip(), address.port()).into(),
        protocol,
        transport: config::Transport::Tcp,
        tcp_settings: None,
        quic_settings: None,
        rules: config::direct_allow_rule(),
        dns: None,
    }))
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
        protocol: ServerProxyConfig,
        vision: bool,
        directory: &Path,
    ) -> Result<ServerProxyConfig> {
        if let Some(reality) = &self.reality {
            ensure!(
                reality.enabled && self.cert_settings_empty(),
                "REALITY 需要启用，且单独配置握手参数"
            );
        }
        if let Some(reality) = self.reality {
            let host = &reality.handshake.server;
            let port = reality.handshake.server_port;
            ensure!(port > 0 && !host.is_empty(), "无效的 REALITY 握手地址");
            let dest = match host.parse::<IpAddr>() {
                Ok(ip) => NetLocation::from_ip_addr(ip, port),
                Err(_) => NetLocation::from_str(&dns_name(host)?, Some(port))?,
            };
            let name = dns_name(self.server_name.as_deref().unwrap_or(host))?;
            ensure!(
                reality.short_id.iter().all(|id| id.len() <= 16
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
            let target = RealityServerConfig {
                private_key: reality.private_key,
                dest,
                short_ids: reality.short_id,
                max_time_diff,
                vision,
                protocol,
                mldsa65_seed: None,
                min_client_version: None,
                max_client_version: None,
                cipher_suites: NoneOrSome::Unspecified,
                dest_client_chain: NoneOrSome::Unspecified,
                override_rules: NoneOrSome::Unspecified,
            };
            return Ok(ServerProxyConfig::Tls {
                reality_targets: [(name, target)].into(),
                tls_targets: Default::default(),
                default_tls_target: None,
                tls_buffer_size: None,
            });
        }
        let cert = pem(
            self.certificate,
            self.certificate_path,
            directory,
            "certificate",
        )?;
        let key = pem(self.key, self.key_path, directory, "key")?;
        let target = TlsServerConfig {
            cert,
            key,
            alpn_protocols: NoneOrSome::Some(self.alpn),
            vision,
            protocol,
            certificate_source: None,
            certificate_binding: None,
            key_exchange_groups: Default::default(),
            client_ca_certs: NoneOrSome::Unspecified,
            client_fingerprints: NoneOrSome::Unspecified,
            override_rules: NoneOrSome::Unspecified,
        };
        let (tls_targets, default_tls_target) = match self.server_name {
            Some(name) => ([(dns_name(&name)?, target)].into(), None),
            None => (Default::default(), Some(Box::new(target))),
        };
        Ok(ServerProxyConfig::Tls {
            tls_targets,
            default_tls_target,
            reality_targets: Default::default(),
            tls_buffer_size: None,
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

#[allow(clippy::too_many_arguments)]
fn tsubasa(
    listen_addrs: Vec<SocketAddr>,
    password: Option<String>,
    users: Vec<TsubasaUser>,
    obfs: bool,
    obfs_mode: Option<String>,
    look: Option<String>,
    look_site: Option<String>,
    fec: bool,
    pq: bool,
    max_rate: Option<String>,
) -> Result<TsubasaServerConfig> {
    let obfs_mode = match obfs_mode.as_deref() {
        None => ObfsMode::Tls,
        Some(raw) => {
            ObfsMode::parse(raw).context("无效的 Tsubasa obfs_mode（仅支持 plain 或 tls）")?
        }
    };
    let look = match look.as_deref() {
        None => LookMode::None,
        Some(raw) => LookMode::parse(raw).context("无效的 Tsubasa look（仅支持 quic 或留空）")?,
    };
    let look_site = look_site.and_then(|s| {
        let trimmed = s.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_string())
    });
    if look == LookMode::Quic {
        ensure!(!obfs, "Tsubasa look=quic 不能与 obfs 同时开启");
        ensure!(
            pq,
            "Tsubasa look=quic 始终使用 1-RTT 混合后量子握手，不能关闭 pq"
        );
        if let Some(site) = &look_site {
            let (host, port) = site
                .rsplit_once(':')
                .context("Tsubasa look_site 必须为 host:port 格式")?;
            let port: u16 = port.parse().context("无效的 Tsubasa look_site 端口")?;
            ensure!(
                !host.trim().is_empty() && port > 0,
                "无效的 Tsubasa look_site"
            );
        }
    } else {
        ensure!(
            look_site.is_none(),
            "Tsubasa look_site 仅在 look=quic 时生效"
        );
    }
    let max_rate = match max_rate.as_deref() {
        None => 0,
        Some(raw) => parse_tsubasa_rate(raw)?,
    };
    let mut resolved_users = Vec::new();
    let mut seen_passwords = HashSet::new();
    if let Some(password) = password {
        ensure!(!password.trim().is_empty(), "Tsubasa password 不能为空");
        seen_passwords.insert(password.clone());
        resolved_users.push(TsubasaServerUser {
            name: "default".to_string(),
            password,
            psk: None,
        });
    }
    for user in users {
        ensure!(
            !user.name.trim().is_empty() && !user.password.trim().is_empty(),
            "Tsubasa 用户的 name 和 password 不能为空"
        );
        ensure!(
            seen_passwords.insert(user.password.clone()),
            "Tsubasa 用户密码重复"
        );
        resolved_users.push(TsubasaServerUser {
            name: user.name,
            password: user.password,
            psk: None,
        });
    }
    ensure!(
        !resolved_users.is_empty(),
        "Tsubasa 入站需要设置 password 或至少一个用户"
    );
    Ok(TsubasaServerConfig {
        listen_addrs,
        users: resolved_users,
        obfs,
        obfs_mode,
        look,
        look_site,
        fec,
        pq,
        max_rate,
        max_wire: 0,
    })
}

/// Parses upstream `-max-rate` notation (e.g. `100M` / `100Mbps` = 100 Mbit/s, `10MB` = 10 MB/s,
/// or plain integer bytes/sec) into bytes per second.
fn parse_tsubasa_rate(raw: &str) -> Result<u64> {
    let s = raw.trim();
    ensure!(!s.is_empty(), "Tsubasa max_rate 不能为空");
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let num: u64 = s[..split].parse().context("无效的 Tsubasa max_rate 数值")?;
    ensure!(num > 0, "Tsubasa max_rate 必须大于 0");
    let unit = s[split..].trim();
    let bytes_per_sec = match unit {
        "" | "B" | "B/s" => Some(num),
        "b" | "bps" | "b/s" => Some(num / 8),
        "KB" | "kB" | "KB/s" => num.checked_mul(1_000),
        "MB" | "MB/s" => num.checked_mul(1_000_000),
        "GB" | "GB/s" => num.checked_mul(1_000_000_000),
        "K" | "k" | "Kbps" | "kbps" | "kbit" => num.checked_mul(1_000).map(|v| v / 8),
        "M" | "m" | "Mbps" | "mbps" | "mbit" => num.checked_mul(1_000_000).map(|v| v / 8),
        "G" | "g" | "Gbps" | "gbps" | "gbit" => num.checked_mul(1_000_000_000).map(|v| v / 8),
        _ => anyhow::bail!("无效的 Tsubasa max_rate 单位: {unit}"),
    }
    .context("Tsubasa max_rate 溢出")?;
    ensure!(bytes_per_sec > 0, "Tsubasa max_rate 必须大于 0");
    Ok(bytes_per_sec)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn typed_listeners_preserve_user_order_and_tls_defaults() {
        let ids = [Uuid::new_v4(), Uuid::new_v4()];
        let address = "[::1]:8443".parse().unwrap();
        for server_name in [None, Some("EXAMPLE.COM")] {
            let tls = serde_json::from_value(json!({
                "enabled": true,
                "server_name": server_name,
                "certificate": ["first", "second"],
                "key": "inline",
                "alpn": ["h2", "http/1.1"]
            }))
            .unwrap();
            let users = ids.map(|uuid| VlessUser {
                _name: None,
                uuid,
                flow: None,
            });
            let Config::Server(server) =
                vless(address, None, users.into(), Some(tls), None, Path::new(".")).unwrap()
            else {
                panic!("expected a listener")
            };
            assert!(server.name.is_none());
            let config::BindLocation::Address(bindings) = server.bind_location else {
                panic!("expected a socket address");
            };
            assert_eq!(bindings.into_vec()[0].to_socket_addrs().unwrap(), [address]);
            assert_eq!(server.transport, config::Transport::Tcp);
            assert_eq!(server.rules.len(), 1);
            let ServerProxyConfig::Tls {
                tls_targets,
                default_tls_target,
                ..
            } = server.protocol
            else {
                panic!("expected TLS")
            };
            let target = match server_name {
                Some(_) => &tls_targets["example.com"],
                None => default_tls_target.as_deref().unwrap(),
            };
            assert_eq!(target.cert, "first\nsecond");
            assert_eq!(target.alpn_protocols.clone().into_vec(), ["h2", "http/1.1"]);
            let ServerProxyConfig::Vless {
                user_id,
                decryption,
                udp_enabled,
                ..
            } = &target.protocol
            else {
                panic!("expected VLESS")
            };
            assert!(*udp_enabled && decryption.is_disabled());
            assert_eq!(user_id.clone().into_vec(), ids.map(|id| id.to_string()));
        }
    }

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

    #[test]
    fn parse_tsubasa_rate_distinguishes_bits_and_bytes() {
        assert_eq!(parse_tsubasa_rate("1000").unwrap(), 1_000);
        assert_eq!(parse_tsubasa_rate("1000B/s").unwrap(), 1_000);
        assert_eq!(parse_tsubasa_rate("800b/s").unwrap(), 100);
        assert_eq!(parse_tsubasa_rate("800bps").unwrap(), 100);
        assert_eq!(parse_tsubasa_rate("100M").unwrap(), 12_500_000);
        assert_eq!(parse_tsubasa_rate("10MB").unwrap(), 10_000_000);
        assert!(parse_tsubasa_rate("4b/s").is_err());
        assert!(parse_tsubasa_rate("0").is_err());
    }
}
