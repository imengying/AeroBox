#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
compile_error!("AeroBox for Linux supports only x86_64 Linux");

pub mod backup;
pub mod config;
pub mod engine;
pub mod model;
pub mod network;
pub mod platform;
pub mod privileges;
pub mod subscription;
pub mod traffic;

pub mod protocol;

mod logs;
mod runtime;

/// Protocol and network services built as part of AeroBox.
pub mod net;
