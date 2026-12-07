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
use shoes::config::Config;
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
        tls: Option<Tls>,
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
    certificate_path: Option<PathBuf>,
    key_path: Option<PathBuf>,
    #[serde(default)]
    alpn: Vec<String>,
    server_name: Option<String>,
    reality: Option<Reality>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reality {
    enabled: bool,
    private_key: String,
    short_id: ShortIds,
    handshake: Handshake,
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
        let mut bindings = HashSet::new();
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
                ensure!(
                    !enabled || bindings.insert((address, transport)),
                    "重复的监听地址 {address}/{transport}"
                );
            }
            match inbound {
                Inbound::Vless {
                    users,
                    tls,
                    decryption,
                    ..
                } => listeners.vless.push(vless(
                    address,
                    users,
                    tls,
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
        Ok(listeners)
    }
}

fn vless(
    address: SocketAddr,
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
        "address": address.to_string(),
        "protocol": protocol,
    }))
    .context("构造 VLESS 入站")
}

impl Tls {
    fn cert_settings_empty(&self) -> bool {
        self.certificate_path.is_none() && self.key_path.is_none() && self.alpn.is_empty()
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
            let target = json!({
                "private_key": reality.private_key,
                "dest": dest,
                "short_ids": ids,
                "vision": vision,
                "protocol": protocol,
            });
            return Ok(json!({"type": "tls", "reality_targets": {name: target}}));
        }
        let cert = directory.join(self.certificate_path.context("tls 缺少 certificate_path")?);
        let key = directory.join(self.key_path.context("tls 缺少 key_path")?);
        let target = json!({
            "cert": std::fs::read_to_string(cert).context("读取 TLS 证书失败")?,
            "key": std::fs::read_to_string(key).context("读取 TLS 私钥失败")?,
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
