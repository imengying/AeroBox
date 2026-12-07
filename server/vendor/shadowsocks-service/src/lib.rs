//! Linux SS2022 server service used by AeroBox.
//! Upstream provenance and local changes are recorded in docs/server/third-party.md.

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64"),
    any(target_env = "gnu", target_env = "musl")
)))]
compile_error!("AeroBox's Shadowsocks service supports Linux amd64/arm64 with glibc or musl");

pub use shadowsocks;

mod net;
pub mod server;
mod utils;

/// Default UDP association expiry duration.
const DEFAULT_UDP_EXPIRY_DURATION: std::time::Duration = std::time::Duration::from_secs(5 * 60);
