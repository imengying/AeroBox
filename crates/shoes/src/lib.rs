//! shoes - A high-performance multi-protocol proxy engine.
//!
//! Shared proxy core used by AeroBox's Android backend, Linux desktop client,
//! and AeroBox server.
//!
//! # Platform Support
//!
//! - Linux (x86_64, aarch64; glibc or musl)
//! - Android (arm64-v8a)

#[cfg(not(any(
    all(target_os = "android", target_arch = "aarch64"),
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
)))]
compile_error!("AeroBox supports Android arm64 and Linux amd64/arm64");

use aerobox_net_common::buf_reader;

pub mod address;
pub mod config;
pub mod embedding;
pub mod logging;
pub mod network;
pub mod option_util;
pub mod packet_encoding;
pub mod platform;
pub mod protocol;
pub mod runtime;
pub mod transport;
mod util;
mod uuid_util;

pub use transport::rustls_config_util::TlsClientParams;

#[cfg(feature = "clash-api")]
mod clash_api;
#[cfg(feature = "standalone")]
pub mod cli;
#[cfg(not(feature = "clash-api"))]
mod clash_api {
    use std::io;
    use std::sync::Arc;

    pub(crate) struct ApiService;

    impl ApiService {
        pub(crate) async fn start(
            _runtime: Arc<crate::runtime::control::runtime::ControlRuntime>,
        ) -> io::Result<Self> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Clash API listener support is disabled in this build",
            ))
        }

        pub(crate) async fn shutdown(&mut self) {}
    }
}
