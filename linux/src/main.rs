use aerobox_for_linux::{engine, model, platform};
use anyhow::{Context, Result, bail};
use std::{path::PathBuf, process::ExitCode};

mod ui;
mod version;

fn main() -> ExitCode {
    // Limit glibc malloc arenas so Tokio workers and UI threads do not hoard dirty heap pages.
    #[cfg(target_env = "gnu")]
    unsafe {
        libc::mallopt(libc::M_ARENA_MAX, 2);
    }
    match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("AeroBox: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<ExitCode> {
    aerobox_for_linux::network::ensure_tls_provider();
    let mut args = std::env::args().skip(1);
    let mut dir = None;
    #[cfg(feature = "ui-smoke")]
    let mut smoke = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--network-privileges-fd" => {
                let descriptor = args.next().context("缺少内部权限通道")?.parse()?;
                let sockets = args.next().context("缺少内部套接字权限通道")?.parse()?;
                anyhow::ensure!(args.next().is_none(), "内部权限进程不接受其他参数");
                aerobox_for_linux::privileges::serve(descriptor, sockets)?;
                return Ok(ExitCode::SUCCESS);
            }
            "--version" => {
                println!(
                    "{}",
                    version::display(
                        option_env!("AEROBOX_VERSION").unwrap_or(env!("CARGO_PKG_VERSION")),
                        env!("AEROBOX_REVISION")
                    )
                );
                return Ok(ExitCode::SUCCESS);
            }
            "--data-dir" => dir = Some(PathBuf::from(args.next().context("--data-dir 需要路径")?)),
            #[cfg(feature = "ui-smoke")]
            "--smoke-test" => {
                smoke = Some(PathBuf::from(
                    args.next().context("--smoke-test 需要截图路径")?,
                ))
            }
            "--install-desktop" => {
                platform::install_desktop(&PathBuf::from(args.next().context("需要安装前缀")?))?;
                return Ok(ExitCode::SUCCESS);
            }
            "--help" | "-h" => {
                println!(
                    "AeroBox [--data-dir PATH] [--version]\n基于 Rust 与 Slint 的原生桌面代理客户端。"
                );
                return Ok(ExitCode::SUCCESS);
            }
            _ => bail!("未知参数 {arg}"),
        }
    }

    #[cfg(feature = "ui-smoke")]
    if let Some(output) = smoke {
        let smoke_dir = dir
            .as_ref()
            .context("--smoke-test 需要显式指定独立的 --data-dir")?;
        if smoke_dir.join("state.json").exists() {
            bail!("界面测试需要空数据目录，已有数据未修改")
        }
        let store = model::Store::open(Some(smoke_dir.clone()))?;
        let service = engine::Service::new(store);
        let result = ui::smoke::run(service.clone(), &output);
        let _ = service.shutdown();
        result?;
        return Ok(ExitCode::SUCCESS);
    }

    aerobox_for_linux::privileges::initialize_desktop().context("初始化网络权限隔离失败")?;
    let _privileges = std::mem::DropGuard::new((), |()| aerobox_for_linux::privileges::shutdown());

    let store = match model::Store::open(dir.clone()) {
        Ok(store) => store,
        Err(error) => match ui::startup::recover_store(dir, error)? {
            Some(store) => store,
            None => return Ok(ExitCode::FAILURE),
        },
    };
    let service = engine::Service::new(store);
    let result = ui::run(service.clone());
    if let Err(error) = service.flush_window_geometry() {
        eprintln!("保存窗口状态: {error:#}");
    }
    if let Err(e) = service.shutdown() {
        eprintln!("停止连接: {e:#}");
    }
    result
}
