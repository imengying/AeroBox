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

pub mod address;
mod anytls;
mod async_stream;
use aerobox_net_common::buf_reader;
mod certificates;
#[cfg(feature = "clash-api")]
mod clash_api;
#[cfg(not(feature = "clash-api"))]
mod clash_api {
    use std::io;
    use std::sync::Arc;

    pub(crate) struct ApiService;

    impl ApiService {
        pub(crate) async fn start(
            _runtime: Arc<crate::control::runtime::ControlRuntime>,
        ) -> io::Result<Self> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Clash API listener support is disabled in this build",
            ))
        }

        pub(crate) async fn shutdown(&mut self) {}
    }
}
mod client_proxy_chain;
mod client_proxy_selector;
mod clock;
mod control;
mod copy_bidirectional;
mod copy_bidirectional_message;
mod crypto;
pub mod desktop;
mod diagnostics;
pub mod dial_options;
pub mod dns;
pub mod ech;
pub mod embedding;
mod file_watcher;
mod h2mux;
mod http2;
mod http3_transport;
mod http_handler;
#[cfg(feature = "quic-server")]
mod hysteria2_server;
mod listener_tasks;
mod mixed_handler;
mod naiveproxy;
mod native_udp;
pub mod network_dial;
mod network_tasks;
mod ntp;
pub mod option_util;
mod port_forward_handler;
mod prepend_stream;
pub mod privileges;
mod process;
mod quic_client;
pub mod quic_endpoint;
mod quic_server;
mod quic_stream;
mod reality;
pub mod resolver;
pub mod resources;
mod routing;
pub mod rule_set;
pub mod rule_updater;
pub mod rules;
mod rustls_config_util;
pub use rustls_config_util::try_create_client_config_with_options;
mod rustls_connection_util;
pub mod session;

mod shadowsocks;
mod slide_buffer;

mod sniff;
pub mod socket_policy;
pub mod socket_util;
mod socks5_udp_relay;
mod socks_handler;
#[cfg(target_os = "linux")]
mod splice;
pub mod ss_plugin;
mod stream_reader;
mod stream_transport;

mod sync_adapter;
mod tcp;
pub mod thread_util;
mod tls_client_handler;
pub mod tls_fragment;
mod tls_hello;
mod tls_server_handler;
mod trojan_handler;
pub mod tsubasa;
#[cfg(feature = "quic-server")]
mod tuic_server;
mod udp_fragments;
mod uot;
mod util;
mod uuid_util;
mod vless;
mod vmess;
mod websocket;
mod xhttp;
mod xudp;

/// Command-line entry point of the `shoes` binary.
pub mod cli;

/// Configuration types.
pub mod config;

/// Multi-output logging infrastructure.
pub mod logging;

/// TUN device support for VPN mode.
#[cfg(feature = "tun")]
pub mod tun;

#[cfg(feature = "tun")]
pub(crate) mod ip_stack;

pub mod packet_encoding;
