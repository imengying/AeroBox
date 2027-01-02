#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64"),
    any(target_env = "gnu", target_env = "musl")
)))]
compile_error!("AeroBox Server supports Linux x86_64/aarch64 with glibc or musl");

mod config;
mod listeners;
use listeners::run_server;

use aerobox_net_common::ssrf::SsrfPolicy;
use anyhow::{Context, Result, bail};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use shadowsocks_service::server::ServerBuilder;
use shadowsocks_service::shadowsocks::ServerConfig;
use shoes::embedding::EmbeddedCore;
use shoes::protocol::tsubasa::{
    AsyncStream, DialTcpFuture, DialUdpFuture, OutboundDialer, TsubasaServer,
};
use std::{
    ffi::OsString,
    io,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::net::{TcpStream, UdpSocket};

#[cfg(test)]
use tokio::task::JoinSet;
use tokio::time::timeout;

const USAGE: &str = "aerobox-server run -c config.json [--allow-loopback] [--block-private]\naerobox-server check -c config.json\naerobox-server generate uuid|reality-keypair|reality-mldsa65-keypair|vless-encryption [options]|ss2022-128|ss2022-256|tsubasa-password\naerobox-server --version";
const OUTBOUND_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

struct ServerOutboundDialer {
    ssrf_policy: SsrfPolicy,
    connect_timeout: Duration,
}

impl ServerOutboundDialer {
    fn new(ssrf_policy: SsrfPolicy) -> Self {
        Self {
            ssrf_policy,
            connect_timeout: OUTBOUND_CONNECT_TIMEOUT,
        }
    }

    async fn resolve_targets(
        &self,
        target: &str,
        deadline: Instant,
    ) -> io::Result<Vec<SocketAddr>> {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::TimedOut, "outbound resolution timed out")
            })?;
        let addrs: Vec<SocketAddr> = timeout(remaining, tokio::net::lookup_host(target))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "outbound resolution timed out"))??
            .collect();
        if addrs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "target resolved to no addresses",
            ));
        }
        for addr in &addrs {
            if self.ssrf_policy.is_blocked(addr.ip()) {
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
            let deadline = Instant::now() + self.connect_timeout;
            let addrs = self.resolve_targets(target, deadline).await?;
            let mut last_err = None;
            for addr in addrs {
                let remaining = match deadline.checked_duration_since(Instant::now()) {
                    Some(rem) if !rem.is_zero() => rem,
                    _ => {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "outbound TCP connect timed out",
                        ));
                    }
                };
                match timeout(remaining, TcpStream::connect(addr)).await {
                    Ok(Ok(stream)) => {
                        let _ = stream.set_nodelay(true);
                        let boxed: Box<dyn AsyncStream> = Box::new(stream);
                        return Ok(boxed);
                    }
                    Ok(Err(err)) => last_err = Some(err),
                    Err(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "outbound TCP connect timed out",
                        ));
                    }
                }
            }
            Err(last_err.unwrap_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "target resolved to no addresses")
            }))
        })
    }

    fn dial_udp<'a>(&'a self, target: &'a str) -> DialUdpFuture<'a> {
        Box::pin(async move {
            let deadline = Instant::now() + self.connect_timeout;
            let addrs = self.resolve_targets(target, deadline).await?;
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
    ssrf_policy: SsrfPolicy,
) -> ServerBuilder {
    // Bound authentication and outbound connect, not the established stream's lifetime.
    config.set_timeout(setup_timeout);
    let mut builder = ServerBuilder::new(config);
    builder.set_udp_capacity(1024);
    builder.set_ssrf_policy(ssrf_policy);
    builder
}

#[derive(Debug, Eq, PartialEq)]
enum Command {
    Help,
    Version,
    Generate { kind: String, rest: Vec<String> },
    Check { path: PathBuf },
    Run { path: PathBuf, ssrf: SsrfPolicy },
}

fn parse_args(args: &[OsString]) -> Result<Command> {
    match args {
        [arg] if arg == "--help" || arg == "-h" => Ok(Command::Help),
        [arg] if arg == "--version" || arg == "-V" => Ok(Command::Version),
        [cmd, kind, rest @ ..] if cmd == "generate" => {
            let Some(kind_str) = kind.to_str() else {
                bail!("{USAGE}");
            };
            let rest = rest
                .iter()
                .map(|arg| {
                    arg.to_str()
                        .map(str::to_owned)
                        .ok_or_else(|| anyhow::anyhow!("generate 参数必须是 UTF-8"))
                })
                .collect::<Result<Vec<_>>>()?;
            Ok(Command::Generate {
                kind: kind_str.to_owned(),
                rest,
            })
        }
        [cmd, flag, path] if cmd == "check" && flag == "-c" => Ok(Command::Check {
            path: PathBuf::from(path),
        }),
        [cmd, rest @ ..] if cmd == "run" => {
            let mut path: Option<PathBuf> = None;
            let mut allow_loopback = false;
            let mut block_private = false;
            let mut i = 0;
            while i < rest.len() {
                let arg = &rest[i];
                if arg == "-c" {
                    if path.is_some() || i + 1 >= rest.len() {
                        bail!("{USAGE}");
                    }
                    path = Some(PathBuf::from(&rest[i + 1]));
                    i += 2;
                } else if arg == "--allow-loopback" {
                    if allow_loopback {
                        bail!("{USAGE}");
                    }
                    allow_loopback = true;
                    i += 1;
                } else if arg == "--block-private" {
                    if block_private {
                        bail!("{USAGE}");
                    }
                    block_private = true;
                    i += 1;
                } else {
                    bail!("{USAGE}");
                }
            }
            let path = path.ok_or_else(|| anyhow::anyhow!("{USAGE}"))?;
            Ok(Command::Run {
                path,
                ssrf: SsrfPolicy::new(allow_loopback, block_private),
            })
        }
        _ => bail!("{USAGE}"),
    }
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
    match parse_args(&args)? {
        Command::Help => {
            println!("{USAGE}");
            Ok(())
        }
        Command::Version => {
            println!(
                "aerobox-server {}",
                option_env!("AEROBOX_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"))
            );
            Ok(())
        }
        Command::Generate { kind, rest } => {
            match kind.as_str() {
                "uuid" if rest.is_empty() => println!("{}", uuid::Uuid::new_v4()),
                "reality-keypair" if rest.is_empty() => {
                    let (private, public) = shoes::embedding::generate_reality_keypair()?;
                    println!("public_key: {public}\nprivate_key: {private}");
                }
                "reality-mldsa65-keypair" if rest.is_empty() => {
                    let (seed, verify) = shoes::embedding::generate_reality_mldsa65_keypair()?;
                    println!("mldsa65_seed: {seed}\nmldsa65_verify: {verify}");
                }
                "vless-encryption" => {
                    let (public, private) = shoes::embedding::generate_vless_encryption(&rest)?;
                    println!("encryption: {public}\ndecryption: {}", private.as_str());
                }
                "ss2022-128" | "ss2022-256" if rest.is_empty() => {
                    let mut key = vec![0; if kind == "ss2022-128" { 16 } else { 32 }];
                    getrandom::fill(&mut key).context("生成 SS2022 密钥")?;
                    println!("{}", STANDARD.encode(key));
                }
                "tsubasa-password" if rest.is_empty() => {
                    let mut raw = [0u8; 32];
                    getrandom::fill(&mut raw).context("生成 Tsubasa 密码")?;
                    println!("{}", URL_SAFE_NO_PAD.encode(raw));
                }
                _ => bail!("{USAGE}"),
            }
            Ok(())
        }
        Command::Check { path } => {
            let listeners = config::Listeners::load(&path)?;
            run_check(listeners)
        }
        Command::Run { path, ssrf } => {
            let listeners = config::Listeners::load(&path)?;
            run_server(&path, listeners, ssrf)
        }
    }
}

#[tokio::main]
async fn run_check(listeners: config::Listeners) -> Result<()> {
    if !listeners.vless.is_empty() {
        EmbeddedCore::check(listeners.vless).await?;
    }
    println!("配置有效");
    Ok(())
}

#[cfg(test)]
mod runtime_tests;
