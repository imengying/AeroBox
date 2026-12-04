use std::{env, path::PathBuf, process::Command};

fn git_output(args: &[&str]) -> Option<String> {
    Command::new("git")
        .args(args)
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|value| value.trim().to_owned())
}

fn main() {
    let revision = git_output(&[
        "describe", "--always", "--dirty", "--tags", "--match", "v[0-9]*",
    ])
    .unwrap_or_else(|| "source-archive".into());
    println!("cargo:rustc-env=AEROBOX_REVISION={revision}");
    // Git metadata belongs to the repository root, or to the active worktree.
    for name in ["HEAD", "refs/heads", "refs/tags", "packed-refs", "index"] {
        if let Some(path) = git_output(&["rev-parse", "--git-path", name]) {
            println!("cargo:rerun-if-changed={path}");
        }
    }
    println!("cargo:rerun-if-changed=src");
    println!("cargo:rerun-if-env-changed=AEROBOX_VERSION");
    println!(
        "cargo:rustc-env=AEROBOX_VERSION={}",
        env::var("AEROBOX_VERSION")
            .ok()
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| env::var("CARGO_PKG_VERSION").unwrap())
    );
    println!(
        "cargo:rustc-env=AEROBOX_TARGET={}",
        env::var("TARGET").unwrap()
    );
    let compiler = Command::new(env::var_os("RUSTC").unwrap())
        .arg("--version")
        .output()
        .expect("Rust compiler version");
    assert!(compiler.status.success());
    println!(
        "cargo:rustc-env=AEROBOX_COMPILER={}",
        String::from_utf8(compiler.stdout).unwrap().trim()
    );
    println!("cargo:rerun-if-changed=resources/resources.gresource.xml");
    println!("cargo:rerun-if-changed=resources/icons");
    println!("cargo:rerun-if-changed=resources/styles");
    let output = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo output directory"))
        .join("aerobox.gresource");
    let status = Command::new("glib-compile-resources")
        .arg("resources/resources.gresource.xml")
        .arg("--sourcedir=resources")
        .arg("--target")
        .arg(output)
        .status()
        .expect("glib-compile-resources is required; install the GLib development tools");
    assert!(status.success(), "Compiling AeroBox resources failed");
}
