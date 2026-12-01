use std::{env, path::PathBuf, process::Command};

fn main() {
    println!(
        "cargo:rustc-env=AEROBOX_VERSION={}",
        env::var("CARGO_PKG_VERSION").unwrap()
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
