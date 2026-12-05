//! AeroBox networking: protocol transports, DNS, routing and session lifecycle.
//! Derived from MIT-licensed shoes; see ../docs/linux/network-origin for attribution.

pub(crate) mod address;
mod anytls;
mod async_stream;
mod atomic;
mod buf_reader;
mod certificates;
mod clash_api;
mod client_proxy_chain;
mod client_proxy_selector;
mod clock;
mod control;
mod copy_bidirectional;
mod copy_bidirectional_message;
mod crypto;
pub(crate) mod desktop;
mod diagnostics;
pub mod dial_options;
pub mod dns;
pub mod ech;
mod file_watcher;
mod h2mux;
mod http2;
mod http_handler;
mod hysteria2_server;
mod listener_tasks;
mod mixed_handler;
mod naiveproxy;
mod native_udp;
mod network_tasks;
mod ntp;
pub(crate) mod option_util;
mod packet_encoding;
mod port_forward_handler;
mod prepend_stream;
mod process;
mod quic_client;
mod quic_endpoint;
mod quic_server;
mod quic_stream;
mod reality;
pub mod resolver;
pub mod resources;
mod routing;
pub mod rule_set;
#[cfg(unix)]
pub(crate) mod rule_updater;
pub mod rules;
mod rustls_config_util;
pub mod session;
pub use rustls_config_util::try_create_client_config_with_options;
mod rustls_connection_util;
mod shadow_tls;
mod shadowsocks;
mod slide_buffer;
mod snell;
mod sniff;
mod socket_policy;
mod socket_util;
mod socks5_udp_relay;
mod socks_handler;
#[cfg(target_os = "linux")]
mod splice;
pub mod ss_plugin;
mod stream_reader;
mod stream_transport;
mod sudoku_mask;
mod sync_adapter;
mod tcp;
pub(crate) mod thread_util;
mod tls_client_handler;
mod tls_fragment;
mod tls_server_handler;
mod trojan_handler;
mod tuic_server;
mod udp_fragments;
mod uot;
mod util;
mod uuid_util;
mod vless;
mod vmess;
mod websocket;
mod xudp;

/// Development-only process driver for protocol fixtures.
#[cfg(feature = "network-fixtures")]
pub mod fixture;

/// Configuration types.
pub mod config;

/// Multi-output logging infrastructure.
pub mod logging;

/// TUN device support for VPN mode.
#[cfg(unix)]
pub mod tun;

#[cfg(unix)]
pub(crate) mod ip_stack;
#[cfg(unix)]
pub(crate) mod wireguard;

mod xhttp;
