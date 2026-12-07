//! Test helper modules

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
compile_error!("AeroBox desktop test support requires x86_64 Linux");

pub mod certs;
pub mod curl;
pub mod isolated;
pub mod measure;
pub mod port_helper;
pub mod process;
pub mod socks5;
pub mod test_fixture;
pub mod test_servers;
pub mod vless;
pub mod wireguard;
pub mod xray;
