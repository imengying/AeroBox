use std::{env, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if env::var_os("CARGO_FEATURE_STANDALONE").is_none() {
        return;
    }
    let compiler = Command::new(env::var_os("RUSTC").unwrap())
        .arg("--version")
        .output()
        .expect("Cannot query Rust compiler version");
    assert!(
        compiler.status.success(),
        "Cannot query Rust compiler version"
    );
    let compiler = String::from_utf8(compiler.stdout).unwrap();
    println!(
        "cargo:rustc-env=SHOES_TARGET={}",
        env::var("TARGET").unwrap()
    );
    println!("cargo:rustc-env=SHOES_COMPILER={}", compiler.trim());
}
