#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64"),
    any(target_env = "gnu", target_env = "musl")
)))]
compile_error!("AeroBox Server supports Linux x86_64/aarch64 with glibc or musl");

mod config;

use aerobox_net_common::ssrf::SsrfPolicy;
use anyhow::{Context, Result, bail};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use shadowsocks_service::server::ServerBuilder;
use shadowsocks_service::shadowsocks::ServerConfig;
use shoes::embedding::EmbeddedCore;
use shoes::tsubasa::{
    self, AsyncStream, DialTcpFuture, DialUdpFuture, OutboundDialer, TsubasaServer,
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
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::timeout;

const USAGE: &str = "aerobox-server run -c config.json [--allow-loopback] [--block-private]\naerobox-server check -c config.json\naerobox-server generate uuid|reality-keypair|vless-encryption [options]|ss2022-128|ss2022-256|tsubasa-password\naerobox-server --version";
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

struct RunningListeners {
    shutdown_tx: watch::Sender<bool>,
    workers: JoinSet<Result<()>>,
    vless: Option<EmbeddedCore>,
}

impl RunningListeners {
    async fn start(listeners: config::Listeners, ssrf_policy: SsrfPolicy) -> Result<Self> {
        let (shutdown_tx, workers) =
            spawn_non_vless_workers(listeners.shadowsocks, listeners.tsubasa, ssrf_policy).await?;
        let vless = if listeners.vless.is_empty() {
            None
        } else {
            match EmbeddedCore::start_server(listeners.vless).await {
                Ok(core) => Some(core),
                Err(err) => {
                    shutdown_workers(shutdown_tx, workers).await;
                    return Err(err).context("启动 VLESS 入站");
                }
            }
        };
        Ok(Self {
            shutdown_tx,
            workers,
            vless,
        })
    }

    async fn reload(
        &mut self,
        new_listeners: config::Listeners,
        ssrf_policy: SsrfPolicy,
    ) -> Result<()> {
        // Validate VLESS before stopping any live listener so malformed configs never interrupt service.
        if !new_listeners.vless.is_empty() {
            EmbeddedCore::check(new_listeners.vless.clone())
                .await
                .context("校验新 VLESS 配置")?;
        }

        // Stop old SS2022/Tsubasa workers and wait for all bound FDs to close before rebinding.
        let (placeholder_tx, _) = watch::channel(false);
        let old_tx = std::mem::replace(&mut self.shutdown_tx, placeholder_tx);
        let old_workers = std::mem::take(&mut self.workers);
        shutdown_workers(old_tx, old_workers).await;

        let (shutdown_tx, workers) = spawn_non_vless_workers(
            new_listeners.shadowsocks,
            new_listeners.tsubasa,
            ssrf_policy,
        )
        .await?;
        self.shutdown_tx = shutdown_tx;
        self.workers = workers;

        match (&self.vless, new_listeners.vless.is_empty()) {
            (Some(core), false) => {
                core.reload(new_listeners.vless)
                    .await
                    .context("重载 VLESS 入站")?;
            }
            (Some(_), true) => {
                if let Some(core) = self.vless.take() {
                    shutdown_vless(core).await?;
                }
            }
            (None, false) => {
                self.vless = Some(
                    EmbeddedCore::start_server(new_listeners.vless)
                        .await
                        .context("启动新 VLESS 入站")?,
                );
            }
            (None, true) => {}
        }
        Ok(())
    }

    async fn shutdown(self) -> Result<()> {
        shutdown_workers(self.shutdown_tx, self.workers).await;
        if let Some(core) = self.vless {
            shutdown_vless(core).await?;
        }
        Ok(())
    }
}

async fn spawn_non_vless_workers(
    shadowsocks: Vec<ServerConfig>,
    tsubasa: Vec<tsubasa::ServerConfig>,
    ssrf_policy: SsrfPolicy,
) -> Result<(watch::Sender<bool>, JoinSet<Result<()>>)> {
    let mut ss_servers = Vec::with_capacity(shadowsocks.len());
    for config in shadowsocks {
        let address = config.addr().to_string();
        ss_servers.push(
            shadowsocks_builder(config, OUTBOUND_CONNECT_TIMEOUT, ssrf_policy)
                .build()
                .await
                .with_context(|| format!("监听 SS2022 {address}"))?,
        );
    }

    let mut tsubasa_servers = Vec::with_capacity(tsubasa.len());
    let tsubasa_dialer: Arc<dyn OutboundDialer> = Arc::new(ServerOutboundDialer::new(ssrf_policy));
    for config in tsubasa {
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

    let (shutdown_tx, _) = watch::channel(false);
    let mut workers: JoinSet<Result<()>> = JoinSet::new();
    for server in ss_servers {
        let mut rx = shutdown_tx.subscribe();
        let rx_done = shutdown_tx.subscribe();
        workers.spawn(async move {
            server
                .run_until(async move {
                    let _ = rx.wait_for(|&stop| stop).await;
                })
                .await
                .context("SS2022 监听失败")?;
            if *rx_done.borrow() {
                Ok(())
            } else {
                Err(anyhow::anyhow!("SS2022 监听已结束"))
            }
        });
    }
    for server in tsubasa_servers {
        let mut rx = shutdown_tx.subscribe();
        let rx_done = shutdown_tx.subscribe();
        workers.spawn(async move {
            server
                .run_until(async move {
                    let _ = rx.wait_for(|&stop| stop).await;
                })
                .await
                .context("Tsubasa 监听失败")?;
            if *rx_done.borrow() {
                Ok(())
            } else {
                Err(anyhow::anyhow!("Tsubasa 监听已结束"))
            }
        });
    }
    Ok((shutdown_tx, workers))
}

async fn shutdown_workers(shutdown_tx: watch::Sender<bool>, mut workers: JoinSet<Result<()>>) {
    let _ = shutdown_tx.send(true);
    let drained = timeout(SHUTDOWN_TIMEOUT, async {
        while workers.join_next().await.is_some() {}
    })
    .await;
    if drained.is_err() {
        log::warn!(
            "listener shutdown timed out after {SHUTDOWN_TIMEOUT:?}; aborting remaining tasks"
        );
        workers.shutdown().await;
    }
}

async fn shutdown_vless(core: EmbeddedCore) -> Result<()> {
    match timeout(SHUTDOWN_TIMEOUT, core.shutdown()).await {
        Ok(res) => res.context("停止 VLESS 入站"),
        Err(_) => {
            log::warn!("VLESS listener shutdown timed out after {SHUTDOWN_TIMEOUT:?}");
            Ok(())
        }
    }
}

#[tokio::main]
async fn run_server(
    path: &Path,
    listeners: config::Listeners,
    ssrf_policy: SsrfPolicy,
) -> Result<()> {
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
    let mut hup = signal(SignalKind::hangup())?;

    let _ssrf_guard = shoes::embedding::install_server_ssrf_policy(ssrf_policy);
    let mut running = RunningListeners::start(listeners, ssrf_policy).await?;

    let result: Result<()> = loop {
        tokio::select! {
            _ = async {
                if let Some(core) = &running.vless {
                    core.closed().await;
                }
            }, if running.vless.is_some() => {
                break Err(anyhow::anyhow!("VLESS 监听已结束"));
            }
            _ = term.recv() => break Ok(()),
            _ = interrupt.recv() => break Ok(()),
            _ = hup.recv() => {
                match config::Listeners::load(path) {
                    Ok(new_listeners) => {
                        match running.reload(new_listeners, ssrf_policy).await {
                            Ok(()) => log::info!("SIGHUP config reload succeeded"),
                            Err(err) => {
                                // Validation failures before port release leave old listeners intact;
                                // if old workers were already stopped, exit with error so a supervisor can restart.
                                if running.workers.is_empty() && running.vless.is_none() {
                                    break Err(err.context("SIGHUP 配置重载失败"));
                                }
                                log::error!("SIGHUP config reload failed; keeping active config: {err:#}");
                            }
                        }
                    }
                    Err(err) => {
                        log::error!("SIGHUP config parse failed; keeping active config: {err:#}");
                    }
                }
            }
            Some(result) = running.workers.join_next(), if !running.workers.is_empty() => {
                break result.context("监听任务异常").and_then(|r| r);
            }
        }
    };

    let shutdown_res = running.shutdown().await;
    result.and(shutdown_res)
}

#[cfg(test)]
mod runtime_tests;
