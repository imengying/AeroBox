mod ss2022;
#[cfg(test)]
mod tests;
mod tsubasa;
mod vless;

use ss2022::shadowsocks;
use std::{
    collections::HashSet,
    io::BufReader,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
};
use tsubasa::tsubasa;
use vless::vless;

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
    network::dial_options::DialDuration,
    protocol::tsubasa as ts,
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
        users: Vec<PasswordUser>,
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
        users: Vec<PasswordUser>,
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
struct PasswordUser {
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
    mldsa65_seed: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Handshake {
    server: String,
    server_port: u16,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Network {
    Tcp,
    Udp,
}

#[derive(Default)]
pub struct WorkerConfig {
    pub shadowsocks: Vec<ServerConfig>,
    pub tsubasa: Vec<ts::ServerConfig>,
}

pub struct Listeners {
    pub log_level: log::LevelFilter,
    pub vless: Vec<Config>,
    pub workers: WorkerConfig,
}

impl Listeners {
    pub fn load(path: &Path) -> Result<Self> {
        let file =
            std::fs::File::open(path).with_context(|| format!("读取配置 {}", path.display()))?;
        let doc: Document = serde_json::from_reader(BufReader::new(file)).map_err(|err| {
            if err.is_io() {
                return anyhow::Error::new(err).context("读取服务端 JSON");
            }
            // Serde's data errors can include a supplied password or private key.
            anyhow::anyhow!(
                "服务端 JSON 格式或字段无效（第 {} 行，第 {} 列）",
                err.line(),
                err.column()
            )
        })?;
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
            workers: WorkerConfig::default(),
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
                    for &port in listen_ports {
                        if !all_ports.contains(&port) {
                            ensure!(
                                all_ports.len() < ts::MAX_PORTS,
                                "Tsubasa 监听端口数量不能超过 {}",
                                ts::MAX_PORTS
                            );
                            all_ports.push(port);
                        }
                    }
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
                    .workers
                    .shadowsocks
                    .push(shadowsocks(address, &method, password, users, network)?),
                Inbound::Tsubasa {
                    password,
                    users,
                    look_site,
                    fec,
                    pq,
                    max_rate,
                    ..
                } => listeners.workers.tsubasa.push(tsubasa(
                    addresses, password, users, look_site, fec, pq, max_rate,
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
