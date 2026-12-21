#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64"),
    any(target_env = "gnu", target_env = "musl")
)))]
compile_error!("AeroBox Server supports Linux x86_64/aarch64 with glibc or musl");

mod config;

use aerobox_tsubasa::{AsyncStream, DialTcpFuture, DialUdpFuture, OutboundDialer, TsubasaServer};
use anyhow::{Context, Result, bail};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use shadowsocks_service::server::ServerBuilder;
use shadowsocks_service::shadowsocks::ServerConfig;
use shoes::embedding::EmbeddedCore;
use std::{
    ffi::OsStr,
    io,
    net::{IpAddr, SocketAddr},
    path::Path,
    process::ExitCode,
    sync::Arc,
    time::Duration,
};
use tokio::net::{TcpStream, UdpSocket};
use tokio::signal::unix::{SignalKind, signal};
use tokio::task::JoinSet;

const USAGE: &str = "aerobox-server run -c config.json [--allow-loopback]\naerobox-server check -c config.json\naerobox-server generate uuid|reality-keypair|vless-encryption [options]|ss2022-128|ss2022-256|tsubasa-password\naerobox-server --version";
const SS_SETUP_TIMEOUT: Duration = Duration::from_secs(15);

fn is_blocked_ssrf_ip(ip: IpAddr, allow_loopback: bool) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            (!allow_loopback && v4.is_loopback())
                || v4.is_unspecified()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            (!allow_loopback && v6.is_loopback())
                || v6.is_unspecified()
                || v6.is_unicast_link_local()
                || v6.is_multicast()
        }
    }
}

struct ServerOutboundDialer {
    allow_loopback: bool,
}

impl ServerOutboundDialer {
    async fn resolve_targets(&self, target: &str) -> io::Result<Vec<SocketAddr>> {
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host(target).await?.collect();
        if addrs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "target resolved to no addresses",
            ));
        }
        for addr in &addrs {
            if is_blocked_ssrf_ip(addr.ip(), self.allow_loopback) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("refused restricted destination {}", addr.ip()),
                ));
            }
        }
        Ok(addrs)
    }
}

impl OutboundDialer for ServerOutboundDialer {
    fn dial_tcp<'a>(&'a self, target: &'a str) -> DialTcpFuture<'a> {
        Box::pin(async move {
            let addrs = self.resolve_targets(target).await?;
            let mut last_err = None;
            for addr in addrs {
                match TcpStream::connect(addr).await {
                    Ok(stream) => {
                        let _ = stream.set_nodelay(true);
                        let boxed: Box<dyn AsyncStream> = Box::new(stream);
                        return Ok(boxed);
                    }
                    Err(err) => last_err = Some(err),
                }
            }
            Err(last_err.unwrap_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "target resolved to no addresses")
            }))
        })
    }

    fn dial_udp<'a>(&'a self, target: &'a str) -> DialUdpFuture<'a> {
        Box::pin(async move {
            let addrs = self.resolve_targets(target).await?;
            let mut last_err = None;
            for addr in addrs {
                let bind_addr: SocketAddr = if addr.is_ipv6() {
                    "[::]:0".parse().unwrap()
                } else {
                    "0.0.0.0:0".parse().unwrap()
                };
                match UdpSocket::bind(bind_addr).await {
                    Ok(sock) => match sock.connect(addr).await {
                        Ok(()) => return Ok(Arc::new(sock)),
                        Err(err) => last_err = Some(err),
                    },
                    Err(err) => last_err = Some(err),
                }
            }
            Err(last_err.unwrap_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "target resolved to no addresses")
            }))
        })
    }
}

fn shadowsocks_builder(
    mut config: ServerConfig,
    setup_timeout: Duration,
    allow_loopback: bool,
) -> ServerBuilder {
    // Bound authentication and outbound connect, not the established stream's lifetime.
    config.set_timeout(setup_timeout);
    let mut builder = ServerBuilder::new(config);
    builder.set_udp_capacity(1024);
    builder.set_allow_loopback(allow_loopback);
    builder
}

fn main() -> ExitCode {
    match execute() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("aerobox-server: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn execute() -> Result<()> {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    let (command, path, allow_loopback) = match args.as_slice() {
        [arg] if arg == "--help" || arg == "-h" => {
            println!("{USAGE}");
            return Ok(());
        }
        [arg] if arg == "--version" || arg == "-V" => {
            println!(
                "aerobox-server {}",
                option_env!("AEROBOX_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"))
            );
            return Ok(());
        }
        [cmd, kind, rest @ ..] if cmd == "generate" => {
            match kind.to_str() {
                Some("uuid") if rest.is_empty() => println!("{}", uuid::Uuid::new_v4()),
                Some("reality-keypair") if rest.is_empty() => {
                    let (private, public) = shoes::embedding::generate_reality_keypair()?;
                    println!("public_key: {public}\nprivate_key: {private}");
                }
                Some("vless-encryption") => {
                    let extra = rest
                        .iter()
                        .map(|arg| {
                            arg.to_str()
                                .map(str::to_owned)
                                .ok_or_else(|| anyhow::anyhow!("vless-encryption 参数必须是 UTF-8"))
                        })
                        .collect::<Result<Vec<_>>>()?;
                    let (public, private) = shoes::embedding::generate_vless_encryption(&extra)?;
                    println!("encryption: {public}\ndecryption: {}", private.as_str());
                }
                Some("ss2022-128" | "ss2022-256") if rest.is_empty() => {
                    let mut key = vec![0; if kind == "ss2022-128" { 16 } else { 32 }];
                    getrandom::fill(&mut key).context("生成 SS2022 密钥")?;
                    println!("{}", STANDARD.encode(key));
                }
                Some("tsubasa-password") if rest.is_empty() => {
                    let mut raw = [0u8; 32];
                    getrandom::fill(&mut raw).context("生成 Tsubasa 密码")?;
                    println!("{}", URL_SAFE_NO_PAD.encode(raw));
                }
                _ => bail!("{USAGE}"),
            }
            return Ok(());
        }
        [cmd, flag, path] if (cmd == "check" || cmd == "run") && flag == "-c" => {
            (cmd, Path::new(path), false)
        }
        [cmd, flag, path, extra] if cmd == "run" && flag == "-c" && extra == "--allow-loopback" => {
            (cmd, Path::new(path), true)
        }
        [cmd, extra, flag, path] if cmd == "run" && flag == "-c" && extra == "--allow-loopback" => {
            (cmd, Path::new(path), true)
        }
        _ => bail!("{USAGE}"),
    };
    let listeners = config::Listeners::load(path)?;
    handle_listeners(listeners, command == OsStr::new("check"), allow_loopback)
}

#[tokio::main]
async fn handle_listeners(
    listeners: config::Listeners,
    check: bool,
    allow_loopback: bool,
) -> Result<()> {
    if check {
        if !listeners.vless.is_empty() {
            EmbeddedCore::check(listeners.vless).await?;
        }
        println!("配置有效");
        return Ok(());
    }

    shoes::logging::init_multi_logger(
        vec![Box::new(shoes::logging::StderrWriter)],
        vec![shoes::logging::Directive {
            name: None,
            level: listeners.log_level,
        }],
    )
    .map_err(|e| anyhow::anyhow!("初始化日志失败: {e}"))?;
    let mut term = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut servers = Vec::new();
    for config in listeners.shadowsocks {
        let address = config.addr().to_string();
        servers.push(
            shadowsocks_builder(config, SS_SETUP_TIMEOUT, allow_loopback)
                .build()
                .await
                .with_context(|| format!("监听 SS2022 {address}"))?,
        );
    }
    let mut tsubasa_servers = Vec::new();
    let tsubasa_dialer: Arc<dyn OutboundDialer> = Arc::new(ServerOutboundDialer { allow_loopback });
    for config in listeners.tsubasa {
        let addr_desc = config
            .listen_addrs
            .first()
            .map(ToString::to_string)
            .unwrap_or_default();
        tsubasa_servers.push(
            TsubasaServer::bind(config, Arc::clone(&tsubasa_dialer))
                .await
                .with_context(|| format!("监听 Tsubasa {addr_desc}"))?,
        );
    }
    let _ssrf_guard = shoes::embedding::install_server_ssrf_policy(allow_loopback);
    let vless = if listeners.vless.is_empty() {
        None
    } else {
        Some(
            EmbeddedCore::start_server(listeners.vless)
                .await
                .context("启动 VLESS 入站")?,
        )
    };
    let mut workers: JoinSet<Result<()>> = JoinSet::new();
    for server in servers {
        workers.spawn(async move {
            server.run().await.context("SS2022 监听失败")?;
            Err(anyhow::anyhow!("SS2022 监听已结束"))
        });
    }
    for server in tsubasa_servers {
        workers.spawn(async move {
            server.run().await.context("Tsubasa 监听失败")?;
            Err(anyhow::anyhow!("Tsubasa 监听已结束"))
        });
    }
    let result: Result<()> = tokio::select! {
        _ = async {
            if let Some(core) = &vless {
                core.closed().await;
            }
        }, if vless.is_some() => {
            Err(anyhow::anyhow!("VLESS 监听已结束"))
        }
        _ = term.recv() => Ok(()),
        _ = interrupt.recv() => Ok(()),
        Some(result) = workers.join_next(), if !workers.is_empty() => {
            result.context("监听任务异常").and_then(|r| r)
        }
    };
    workers.shutdown().await;
    if let Some(core) = vless {
        core.shutdown().await?;
    }
    result
}

#[cfg(test)]
mod runtime_tests;
