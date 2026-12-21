//! Structural lowering after source settings validation.

use super::resolved::*;
use super::{ClientConfig, ClientProxyConfig};

pub(super) fn client(source: ClientConfig) -> ResolvedClientConfig {
    ResolvedClientConfig {
        name: source.name,
        control: source.control,
        bind_interface: source.bind_interface,
        address: source.address,
        domain_resolver: source.domain_resolver,
        connect_timeout_ms: source.connect_timeout_ms,
        dial_options: source.dial_options,
        tcp_enabled: source.tcp_enabled,
        protocol: client_protocol(source.protocol),
        transport: source.transport,
        tcp_settings: source.tcp_settings,
        quic_settings: source.quic_settings,
    }
}

fn client_protocol(source: ClientProxyConfig) -> ResolvedClientProxyConfig {
    match source {
        ClientProxyConfig::Direct => ResolvedClientProxyConfig::Direct,
        ClientProxyConfig::Hysteria2(config) => ResolvedClientProxyConfig::Hysteria2(config),
        ClientProxyConfig::Tuic(config) => ResolvedClientProxyConfig::Tuic(config),
        ClientProxyConfig::Tsubasa(config) => ResolvedClientProxyConfig::Tsubasa(config),
        ClientProxyConfig::Http {
            settings,
            username,
            password,
            resolve_hostname,
            http_version,
        } => ResolvedClientProxyConfig::Http {
            settings,
            username,
            password,
            resolve_hostname,
            http_version,
        },
        ClientProxyConfig::Socks {
            username,
            password,
            udp_enabled,
        } => ResolvedClientProxyConfig::Socks {
            username,
            password,
            udp_enabled,
        },
        ClientProxyConfig::Shadowsocks {
            config,
            udp_enabled,
            plugin,
        } => ResolvedClientProxyConfig::Shadowsocks {
            config,
            udp_enabled,
            plugin,
        },
        ClientProxyConfig::Vless {
            user_id,
            encryption,
            vision,
            udp_enabled,
            packet_encoding,
            h2mux,
        } => ResolvedClientProxyConfig::Vless {
            user_id,
            encryption,
            vision,
            udp_enabled,
            packet_encoding,
            h2mux,
        },
        ClientProxyConfig::Trojan {
            password,
            udp_enabled,
            shadowsocks,
            h2mux,
        } => ResolvedClientProxyConfig::Trojan {
            password,
            udp_enabled,
            shadowsocks,
            h2mux,
        },
        ClientProxyConfig::Reality {
            fragmentation,
            handshake_timeout_ms,
            mldsa65_verify,
            client_fingerprint,
            alpn_protocols,
            public_key,
            short_id,
            sni_hostname,
            cipher_suites,
            vision,
            protocol,
        } => ResolvedClientProxyConfig::Reality {
            fragmentation,
            handshake_timeout_ms,
            mldsa65_verify,
            client_fingerprint,
            alpn_protocols,
            public_key,
            short_id,
            sni_hostname,
            cipher_suites,
            vision,
            protocol: Box::new(client_protocol(*protocol)),
        },
        ClientProxyConfig::ShadowTls {
            password,
            sni_hostname,
            protocol,
        } => ResolvedClientProxyConfig::ShadowTls {
            password,
            sni_hostname,
            protocol: Box::new(client_protocol(*protocol)),
        },
        ClientProxyConfig::Tls(config) => ResolvedClientProxyConfig::Tls(ResolvedTlsClientConfig {
            options: config.options,
            key_exchange_groups: config.key_exchange_groups,
            verify: config.verify,
            server_fingerprints: config.server_fingerprints,
            sni_hostname: config.sni_hostname,
            alpn_protocols: config.alpn_protocols,
            tls_buffer_size: config.tls_buffer_size,
            key: config.key,
            cert: config.cert,
            vision: config.vision,
            protocol: Box::new(client_protocol(*config.protocol)),
        }),
        ClientProxyConfig::Vmess {
            cipher,
            user_id,
            global_padding,
            authenticated_length,
            udp_enabled,
            packet_encoding,
            h2mux,
        } => ResolvedClientProxyConfig::Vmess {
            cipher,
            user_id,
            global_padding,
            authenticated_length,
            udp_enabled,
            packet_encoding,
            h2mux,
        },
        ClientProxyConfig::Multiplex(config) => {
            ResolvedClientProxyConfig::Multiplex(config.map(client_protocol))
        }
        ClientProxyConfig::Uot(config) => {
            ResolvedClientProxyConfig::Uot(config.map(client_protocol))
        }
        ClientProxyConfig::StreamTransport(config) => {
            ResolvedClientProxyConfig::StreamTransport(config.map(client_protocol))
        }
        ClientProxyConfig::Websocket(config) => {
            ResolvedClientProxyConfig::Websocket(ResolvedWebsocketClientConfig {
                matching_path: config.matching_path,
                matching_headers: config.matching_headers,
                max_early_data: config.max_early_data,
                early_data_header_name: config.early_data_header_name,
                ping_type: config.ping_type,
                protocol: Box::new(client_protocol(*config.protocol)),
            })
        }
        ClientProxyConfig::Xhttp(config) => {
            ResolvedClientProxyConfig::Xhttp(ResolvedXhttpClientConfig {
                path: config.path,
                host: config.host,
                mode: config.mode,
                http_version: config.http_version,
                x_padding_bytes: config.x_padding_bytes,
                sc_max_each_post_bytes: config.sc_max_each_post_bytes,
                sc_min_posts_interval_ms: config.sc_min_posts_interval_ms,
                request_options: config.request_options,
                no_grpc_header: config.no_grpc_header,
                download_idle_timeout_secs: config.download_idle_timeout_secs,
                packet_pipeline_depth: config.packet_pipeline_depth,
                headers: config.headers,
                limits: config.limits,
                pool: config.pool,
                protocol: Box::new(client_protocol(*config.protocol)),
            })
        }
        ClientProxyConfig::PortForward => ResolvedClientProxyConfig::PortForward,
        ClientProxyConfig::Anytls {
            password,
            client_metadata,
            udp_enabled,
            padding_scheme,
            idle_session_check_interval_secs,
            idle_session_timeout_secs,
            min_idle_session,
            disable_reuse,
        } => ResolvedClientProxyConfig::Anytls {
            password,
            client_metadata,
            udp_enabled,
            padding_scheme,
            idle_session_check_interval_secs,
            idle_session_timeout_secs,
            min_idle_session,
            disable_reuse,
        },
        ClientProxyConfig::Naiveproxy {
            settings,
            udp_enabled,
            username,
            password,
            padding,
        } => ResolvedClientProxyConfig::Naiveproxy {
            settings,
            udp_enabled,
            username,
            password,
            padding,
        },
    }
}
