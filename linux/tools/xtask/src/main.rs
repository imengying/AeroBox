mod bench;
mod package;
mod peer;
mod process;
mod task_owner;

use anyhow::{Result, bail, ensure};
use std::{env, path::PathBuf, process::Command};

const APP_ID: &str = "io.github.imengying.AeroBoxForLinux";

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

pub(crate) fn repo_root() -> PathBuf {
    root().parent().unwrap().to_path_buf()
}

fn target() -> PathBuf {
    env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| repo_root().join("target"))
}

fn cargo(args: &[&str]) -> Result<()> {
    process::run(Command::new("cargo").args(args))
}

fn network() -> Result<()> {
    cargo(&[
        "fmt",
        "--manifest-path",
        "tools/xtask/fuzz/Cargo.toml",
        "--check",
    ])?;
    let files = task_owner::check_network(&root().join("../crates/shoes/src/lib.rs"))
        .map_err(anyhow::Error::msg)?;
    println!("Task ownership: {files} production modules checked");
    Ok(())
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error:#}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn run() -> Result<()> {
    env::set_current_dir(root())?;
    let mut args = env::args_os().skip(1);
    let command = args.next().unwrap_or_else(|| "help".into());
    let args: Vec<_> = args.collect();
    if command == "bench" {
        return bench::run(args);
    }
    if command == "check-package" {
        ensure!(args.len() == 1, "Usage: cargo xtask check-package ARCHIVE");
        return package::check(&PathBuf::from(&args[0]));
    }
    ensure!(args.is_empty(), "Unexpected arguments: {args:?}");
    match command.to_str() {
        Some("help" | "--help" | "-h") => println!(
            "cargo xtask <command>\n\n  test                 Format, Clippy and application/component tests\n  network              Network task ownership and fuzz formatting\n  ui                   Build and test the Slint UI headlessly (AEROBOX_TEST_SCALE=1/1.25/2)\n  package              Build, package and verify the release\n  check-package FILE   Verify an existing release archive\n  bench [options]      Loopback performance comparison; --help for options\n  tls12-peer           Build the independent TLS renegotiation test peer"
        ),
        Some("network") => network()?,
        Some("test") => {
            network()?;
            cargo(&[
                "fmt",
                "-p",
                "aerobox-config",
                "-p",
                "aerobox-subscription",
                "-p",
                "aerobox-net-common",
                "-p",
                "aerobox-tls-cert-policy",
                "-p",
                "shoes",
                "-p",
                "aerobox-for-linux",
                "-p",
                "aerobox-xtask",
                "--",
                "--check",
            ])?;
            cargo(&[
                "clippy",
                "--no-deps",
                "-p",
                "aerobox-config",
                "-p",
                "aerobox-subscription",
                "-p",
                "aerobox-net-common",
                "--all-targets",
                "--locked",
                "--",
                "-D",
                "warnings",
            ])?;
            cargo(&[
                "test",
                "-p",
                "aerobox-config",
                "-p",
                "aerobox-subscription",
                "-p",
                "aerobox-net-common",
                "--locked",
            ])?;
            cargo(&[
                "clippy",
                "--no-deps",
                "-p",
                "shoes",
                "-p",
                "shoes-test-support",
                "-p",
                "aerobox-for-linux",
                "-p",
                "aerobox-xtask",
                "--all-targets",
                "--features",
                "network-fixtures,ui-smoke",
                "--locked",
                "--",
                "-D",
                "warnings",
            ])?;
            cargo(&[
                "test",
                "-p",
                "aerobox-for-linux",
                "-p",
                "aerobox-xtask",
                "--features",
                "network-fixtures,ui-smoke",
                "--locked",
                "--",
                "--test-threads=1",
            ])?;
            cargo(&["test", "-p", "shoes-test-support", "--locked"])?;
            cargo(&[
                "test",
                "-p",
                "shoes",
                "--lib",
                "--features",
                "network-fixtures",
                "--locked",
                "tsubasa::",
                "--",
                "--test-threads=2",
            ])?;
            cargo(&[
                "test",
                "-p",
                "shoes",
                "--features",
                "network-fixtures",
                "--locked",
                "--test",
                "process_contract",
                "--test",
                "quinn_pacing",
                "--test",
                "rule_allocation",
                "--test",
                "retention_allocation",
                "--test",
                "matcher_invariants",
                "--test",
                "rule_properties",
                "--",
                "--test-threads=1",
            ])?;
        }
        Some("ui") => {
            cargo(&[
                "build",
                "-p",
                "aerobox-for-linux",
                "--bin",
                "AeroBox",
                "--features",
                "ui-smoke",
                "--locked",
            ])?;
            process::run(Command::new("scripts/test-ui.sh").arg(target().join("debug/AeroBox")))?;
        }
        Some("package") => {
            cargo(&[
                "build",
                "-p",
                "aerobox-for-linux",
                "--release",
                "--locked",
                "--no-default-features",
            ])?;
            let archive = package::create()?;
            package::check(&archive)?;
            println!("Package: {}", archive.display());
        }
        Some("bench-origin") => bench::origin()?,
        Some("tls12-peer") => peer::build()?,
        _ => bail!(
            "Unknown command: {}. See cargo xtask --help",
            command.to_string_lossy()
        ),
    }
    Ok(())
}
