#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64"),
    any(target_env = "gnu", target_env = "musl")
)))]
compile_error!("AeroBox Server supports Linux x86_64/aarch64 with glibc or musl");

mod config;

use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::STANDARD};
use shadowsocks_service::server::ServerBuilder;
use shadowsocks_service::shadowsocks::ServerConfig;
use shoes::embedding::EmbeddedCore;
use std::{ffi::OsStr, path::Path, process::ExitCode, time::Duration};
use tokio::signal::unix::{SignalKind, signal};
use tokio::task::JoinSet;

const USAGE: &str = "aerobox-server run -c config.json [--allow-loopback]\naerobox-server check -c config.json\naerobox-server generate uuid|reality-keypair|vless-encryption [options]|ss2022-128|ss2022-256\naerobox-server --version";
const SS_SETUP_TIMEOUT: Duration = Duration::from_secs(15);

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
    let mut workers = JoinSet::new();
    for server in servers {
        workers.spawn(server.run());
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
            result.context("SS2022 任务异常")
                .and_then(|r| r.context("SS2022 监听失败"))
                .and_then(|()| Err(anyhow::anyhow!("SS2022 监听已结束")))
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
