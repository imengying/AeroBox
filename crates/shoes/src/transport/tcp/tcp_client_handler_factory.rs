//! Factory functions for creating TCP client handlers from config.

use std::sync::Arc;

use log::debug;

use crate::address::NetLocation;
use crate::config::{
    ResolvedClientProxyConfig, ResolvedRuleActionConfig, ResolvedRuleConfig,
    ResolvedTlsClientConfig, ResolvedWebsocketClientConfig, ShadowsocksConfig,
};
use crate::network::client_proxy_selector::{ClientProxySelector, ConnectAction, ConnectRule};
use crate::network::resolver::Resolver;
use crate::protocol::anytls::{AnyTlsClientHandler, PaddingFactory};
use crate::protocol::http_handler::HttpTcpClientHandler;
use crate::protocol::naiveproxy::NaiveProxyTcpClientHandler;
use crate::protocol::port_forward_handler::PortForwardClientHandler;
use crate::protocol::reality::RealityClientHandler;
use crate::protocol::shadowsocks::ShadowsocksTcpHandler;
use crate::protocol::socks_handler::SocksTcpClientHandler;
use crate::protocol::trojan_handler::TrojanTcpHandler;
use crate::protocol::vless::vless_client_handler::VlessTcpClientHandler;
use crate::protocol::vmess::VmessTcpClientHandler;
use crate::transport::h2mux::H2MuxClientHandler;
use crate::transport::rustls_config_util::TlsClientParams;
use crate::transport::tcp::chain_builder::try_build_client_chain_group;
use crate::transport::tcp::tcp_handler::TcpClientHandler;
use crate::transport::tls_client_handler::TlsClientHandler;
use crate::transport::websocket::WebsocketTcpClientHandler;
use crate::uuid_util::parse_vmess_user_id;

fn create_auth_credentials(
    username: Option<String>,
    password: Option<String>,
) -> Option<(String, String)> {
    match (&username, &password) {
        (None, None) => None,
        _ => Some((username.unwrap_or_default(), password.unwrap_or_default())),
    }
}

pub fn create_tcp_client_handler(
    client_proxy_config: ResolvedClientProxyConfig,
    hop_location: &NetLocation,
    resolver: Arc<dyn Resolver>,
) -> std::io::Result<Box<dyn TcpClientHandler>> {
    let default_sni_hostname = hop_location.address().hostname().map(str::to_owned);
    create_with_hop_context(
        client_proxy_config,
        hop_location,
        default_sni_hostname,
        resolver,
    )
}

pub(crate) fn tls_verification_name(
    sni: Option<String>,
    hop: &NetLocation,
) -> std::io::Result<rustls::pki_types::ServerName<'static>> {
    let identity = sni.unwrap_or_else(|| hop.address().to_string());
    rustls::pki_types::ServerName::try_from(identity).map_err(std::io::Error::other)
}

pub(crate) fn create_tls_client_handler(
    tls_client_config: ResolvedTlsClientConfig,
    hop_location: &NetLocation,
    default_sni_hostname: Option<String>,
    resolver: Arc<dyn Resolver>,
) -> std::io::Result<TlsClientHandler> {
    let ResolvedTlsClientConfig {
        fragmentation,
        options,
        key_exchange_groups,
        verify,
        server_fingerprints,
        sni_hostname,
        alpn_protocols,
        tls_buffer_size,
        protocol,
        key,
        cert,
        vision,
    } = tls_client_config;
    key_exchange_groups.validate_vision(vision)?;
    crate::config::validate_resolved_client_vision_protocol(vision, &protocol, "TLS")?;

    let sni_hostname = if sni_hostname.is_unspecified() {
        if let Some(ref hostname) = default_sni_hostname {
            debug!(
                "Using default sni hostname for TLS client connection: {}",
                hostname
            );
        }
        default_sni_hostname
    } else {
        sni_hostname.into_option()
    };

    let key_and_cert_bytes = key
        .zip(cert)
        .map(|(key, cert)| (key.into_bytes(), cert.into_bytes()));

    let client_config = Arc::new(
        if matches!(
            protocol.as_ref(),
            ResolvedClientProxyConfig::Naiveproxy { .. }
        ) {
            crate::transport::rustls_config_util::naive::create_config(
                &options,
                false,
                verify,
                server_fingerprints.as_slice(),
            )?
        } else {
            TlsClientParams {
                verify_webpki: verify,
                server_fingerprints: server_fingerprints.as_slice(),
                alpn_protocols: alpn_protocols.as_slice(),
                enable_sni: sni_hostname.is_some(),
                client_key_and_cert: key_and_cert_bytes,
                tls13_only: vision,
            }
            .build(&key_exchange_groups, &options)?
        },
    );

    let server_name = tls_verification_name(sni_hostname, hop_location)?;
    let ech = options
        .ech
        .as_ref()
        .map(|options| crate::transport::ech::Policy::new(options, &server_name))
        .transpose()?;

    let handler = if vision {
        let ResolvedClientProxyConfig::Vless {
            user_id,
            udp_enabled,
            ..
        } = protocol.as_ref()
        else {
            // Validated when loading config
            unreachable!();
        };
        let user_id_bytes = parse_vmess_user_id(user_id).to_vec().into_boxed_slice();
        TlsClientHandler::new_vision_vless(
            client_config,
            tls_buffer_size,
            server_name,
            user_id_bytes,
            *udp_enabled,
        )
    } else {
        let handler = create_with_hop_context(*protocol, hop_location, None, resolver.clone())?;

        TlsClientHandler::new(client_config, tls_buffer_size, server_name, handler)
    };
    Ok(handler
        .with_fragmentation(fragmentation)
        .with_kernel(options.kernel_tx, options.kernel_rx)?
        .with_handshake_timeout(options.handshake_timeout_ms)
        .with_ech(ech, resolver))
}

pub(crate) fn create_with_hop_context(
    client_proxy_config: ResolvedClientProxyConfig,
    hop_location: &NetLocation,
    default_sni_hostname: Option<String>,
    resolver: Arc<dyn Resolver>,
) -> std::io::Result<Box<dyn TcpClientHandler>> {
    let udp_enabled = client_proxy_config.udp_enabled();
    let handler: Box<dyn TcpClientHandler> = match client_proxy_config {
        ResolvedClientProxyConfig::Hysteria2(_) | ResolvedClientProxyConfig::Tuic(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "native QUIC requires an outermost first-hop connector",
            ));
        }
        ResolvedClientProxyConfig::Tsubasa(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Tsubasa requires an outermost first-hop connector",
            ));
        }
        ResolvedClientProxyConfig::Xhttp(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "XHTTP requires a connector-level carrier dialer",
            ));
        }

        ResolvedClientProxyConfig::Direct => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "direct cannot be used as an inner proxy protocol",
            ));
        }
        ResolvedClientProxyConfig::Http {
            settings,
            username,
            password,
            resolve_hostname,
            http_version,
        } => {
            let http_resolver = if resolve_hostname {
                Some(resolver.clone())
            } else {
                None
            };
            Box::new(HttpTcpClientHandler::with_options(
                create_auth_credentials(username, password),
                http_resolver,
                http_version,
                settings,
            )?)
        }
        ResolvedClientProxyConfig::Socks {
            username, password, ..
        } => Box::new(SocksTcpClientHandler::new(create_auth_credentials(
            username, password,
        ))),
        ResolvedClientProxyConfig::Shadowsocks {
            config,
            udp_enabled,
            plugin,
        } => {
            let handler: Box<dyn TcpClientHandler> = match config {
                ShadowsocksConfig::Legacy { cipher, password } => Box::new(
                    ShadowsocksTcpHandler::new_client(cipher, &password, udp_enabled),
                ),
                ShadowsocksConfig::Aead2022 {
                    cipher,
                    key_bytes,
                    identity_keys,
                } => Box::new(ShadowsocksTcpHandler::new_aead2022_client(
                    cipher,
                    &key_bytes,
                    identity_keys,
                    udp_enabled,
                )),
            };
            if let Some(plugin) = plugin {
                Box::new(crate::protocol::ss_plugin::Handler::new(
                    plugin,
                    hop_location,
                    handler,
                )?)
            } else {
                handler
            }
        }

        ResolvedClientProxyConfig::Vless {
            user_id,
            udp_enabled,
            h2mux,
            encryption,
            vision,
            packet_encoding,
            ..
        } => {
            if vision && h2mux.is_some() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Native VLESS Vision does not support H2MUX",
                ));
            }
            let encryption = if encryption.is_disabled() {
                None
            } else {
                Some(crate::protocol::vless::encryption::ClientEncryption::new(
                    encryption.as_str(),
                )?)
            };
            let handler: Box<dyn TcpClientHandler> = Box::new(
                VlessTcpClientHandler::new(&user_id, udp_enabled, encryption, vision)?
                    .with_packet_encoding(packet_encoding, resolver.clone())?,
            );
            if let Some(h2mux_config) = h2mux {
                h2mux_config.validate()?;
                Box::new(H2MuxClientHandler::new(
                    Arc::from(handler),
                    h2mux_config.to_options(),
                ))
            } else {
                handler
            }
        }
        ResolvedClientProxyConfig::Trojan {
            password,
            shadowsocks,
            h2mux,
            ..
        } => {
            let handler: Box<dyn TcpClientHandler> =
                Box::new(TrojanTcpHandler::new_client(&password, &shadowsocks));
            if let Some(h2mux_config) = h2mux {
                h2mux_config.validate()?;
                Box::new(H2MuxClientHandler::new(
                    Arc::from(handler),
                    h2mux_config.to_options(),
                ))
            } else {
                handler
            }
        }
        ResolvedClientProxyConfig::Tls(tls_client_config) => Box::new(create_tls_client_handler(
            tls_client_config,
            hop_location,
            default_sni_hostname,
            resolver,
        )?),
        ResolvedClientProxyConfig::Reality {
            handshake_timeout_ms,
            fingerprint,
            alpn_protocols,
            fragmentation,
            public_key,
            mldsa65_verify,
            short_id,
            sni_hostname,
            cipher_suites,
            vision,
            protocol,
        } => {
            crate::config::validate_resolved_client_vision_protocol(vision, &protocol, "REALITY")?;
            let public_key_bytes = crate::protocol::reality::decode_public_key(&public_key)
                .map_err(std::io::Error::other)?;
            let mldsa65_verify = mldsa65_verify
                .as_deref()
                .map(crate::protocol::reality::decode_mldsa65_verify)
                .transpose()?;
            let short_id_bytes = crate::protocol::reality::decode_short_id(&short_id)
                .map_err(std::io::Error::other)?;
            let Some(sni_hostname) = sni_hostname.or(default_sni_hostname) else {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "REALITY client requires sni_hostname",
                ));
            };
            let server_name = crate::protocol::reality::parse_server_name(&sni_hostname)?;

            let cipher_suites = cipher_suites.into_vec();

            if vision {
                let ResolvedClientProxyConfig::Vless {
                    user_id,
                    udp_enabled,
                    ..
                } = protocol.as_ref()
                else {
                    unreachable!("Vision requires VLESS (should be validated during config load)")
                };
                let user_id_bytes = parse_vmess_user_id(user_id).to_vec().into_boxed_slice();
                Box::new(
                    RealityClientHandler::new_vision_vless(
                        public_key_bytes,
                        short_id_bytes,
                        server_name,
                        cipher_suites,
                        user_id_bytes,
                        *udp_enabled,
                    )
                    .with_handshake_timeout(handshake_timeout_ms)
                    .with_mldsa65_verify(mldsa65_verify)
                    .with_fingerprint(fingerprint)?
                    .with_alpn(alpn_protocols.into_vec())
                    .with_fragmentation(fragmentation),
                )
            } else {
                let inner_handler =
                    create_with_hop_context(*protocol, hop_location, None, resolver.clone())?;
                Box::new(
                    RealityClientHandler::new(
                        public_key_bytes,
                        short_id_bytes,
                        server_name,
                        cipher_suites,
                        inner_handler,
                    )
                    .with_handshake_timeout(handshake_timeout_ms)
                    .with_mldsa65_verify(mldsa65_verify)
                    .with_fingerprint(fingerprint)?
                    .with_alpn(alpn_protocols.into_vec())
                    .with_fragmentation(fragmentation),
                )
            }
        }

        ResolvedClientProxyConfig::Vmess {
            cipher,
            user_id,
            udp_enabled,
            h2mux,
            global_padding,
            authenticated_length,
            packet_encoding,
        } => {
            let handler: Box<dyn TcpClientHandler> = Box::new(
                VmessTcpClientHandler::with_options(
                    &cipher,
                    &user_id,
                    udp_enabled,
                    global_padding,
                    authenticated_length,
                )?
                .with_packet_encoding(packet_encoding, Some(resolver.clone())),
            );
            if let Some(h2mux_config) = h2mux {
                h2mux_config.validate()?;
                Box::new(H2MuxClientHandler::new(
                    Arc::from(handler),
                    h2mux_config.to_options(),
                ))
            } else {
                handler
            }
        }
        ResolvedClientProxyConfig::Multiplex(config) => {
            config.validate()?;
            let inner = create_with_hop_context(
                *config.protocol,
                hop_location,
                default_sni_hostname,
                resolver,
            )?;
            Box::new(H2MuxClientHandler::new(
                Arc::from(inner),
                config.settings.to_options(),
            ))
        }
        ResolvedClientProxyConfig::Uot(config) => {
            config.validate()?;
            let inner = create_with_hop_context(
                *config.protocol,
                hop_location,
                default_sni_hostname,
                resolver,
            )?;
            Box::new(crate::transport::uot::client::Handler::new(
                config.version,
                inner,
            )?)
        }
        ResolvedClientProxyConfig::StreamTransport(config) => {
            let authority = crate::transport::http2::client::format_authority(hop_location);
            let handler =
                create_with_hop_context(*config.protocol.clone(), hop_location, None, resolver)?;
            Box::new(crate::transport::stream_transport::Handler::new(
                config, authority, handler,
            )?)
        }
        ResolvedClientProxyConfig::Websocket(websocket_client_config) => {
            crate::transport::websocket::validate_client_early_data(
                websocket_client_config.matching_path.as_deref(),
                websocket_client_config.matching_headers.as_ref(),
                websocket_client_config.max_early_data,
                websocket_client_config.early_data_header_name.as_deref(),
            )?;
            let authority = crate::transport::http2::client::format_authority(hop_location);
            let ResolvedWebsocketClientConfig {
                matching_path,
                matching_headers,
                max_early_data,
                early_data_header_name,
                ping_type,
                protocol,
            } = websocket_client_config;

            let handler = create_with_hop_context(*protocol, hop_location, None, resolver.clone())?;

            Box::new(
                WebsocketTcpClientHandler::new(
                    authority,
                    matching_path,
                    matching_headers,
                    ping_type,
                    handler,
                )
                .with_early_data(max_early_data, early_data_header_name.as_deref()),
            )
        }
        ResolvedClientProxyConfig::PortForward => Box::new(PortForwardClientHandler),
        ResolvedClientProxyConfig::Anytls {
            password,
            client_metadata,
            udp_enabled,
            padding_scheme,
            idle_session_check_interval_secs,
            idle_session_timeout_secs,
            min_idle_session,
            disable_reuse,
        } => {
            let padding = match padding_scheme {
                Some(lines) => {
                    let scheme = lines.join("\n");
                    Arc::new(PaddingFactory::new(scheme.as_bytes()).map_err(std::io::Error::other)?)
                }
                None => PaddingFactory::default_factory(),
            };
            Box::new(
                AnyTlsClientHandler::with_options(
                    password,
                    padding,
                    udp_enabled,
                    crate::protocol::anytls::PoolOptions {
                        idle_session_check_interval_secs,
                        idle_session_timeout_secs,
                        min_idle_session,
                        disable_reuse,
                    },
                )
                .with_client_metadata(client_metadata)?,
            )
        }
        ResolvedClientProxyConfig::Naiveproxy {
            settings,
            username,
            password,
            padding,
            ..
        } => Box::new(NaiveProxyTcpClientHandler::with_options(
            &username, &password, padding, settings,
        )?),
    };
    Ok(if udp_enabled {
        handler
    } else {
        Box::new(super::tcp_only::TcpOnlyHandler(handler))
    })
}

pub fn create_tcp_client_proxy_selector(
    rules: Vec<ResolvedRuleConfig>,
    resolver: Arc<dyn Resolver>,
) -> std::io::Result<ClientProxySelector> {
    let rules = rules
        .into_iter()
        .map(|rule_config| {
            let ResolvedRuleConfig {
                criteria, action, ..
            } = rule_config;
            let connect_action = match action {
                ResolvedRuleActionConfig::Allow {
                    override_address,
                    client_chains,
                } => {
                    let chain_group =
                        try_build_client_chain_group(client_chains, resolver.clone())?
                            .with_description(criteria.description.clone());
                    ConnectAction::new_allow(override_address, chain_group)
                }
                ResolvedRuleActionConfig::Block => ConnectAction::new_block(),
            };
            Ok(ConnectRule::compiled(
                criteria.compiled.ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "routing predicates must be compiled during config preparation",
                    )
                })?,
                criteria.no_resolve,
                connect_action,
            ))
        })
        .collect::<std::io::Result<Vec<_>>>()?;
    ClientProxySelector::new(rules).with_fake_dns_context(resolver.fake_dns_context())
}

#[cfg(test)]
pub(crate) fn create_test_selector(
    mut rules: Vec<ResolvedRuleConfig>,
    resolver: Arc<dyn Resolver>,
) -> std::io::Result<ClientProxySelector> {
    for rule in &mut rules {
        rule.compile(&mut crate::network::rules::Compiler::default())?;
    }
    create_tcp_client_proxy_selector(rules, resolver)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selector_requires_precompiled_rules() {
        let resolver: Arc<dyn Resolver> = Arc::new(crate::network::resolver::NativeResolver::new());
        let mut rule = ResolvedRuleConfig::default();
        let error =
            create_tcp_client_proxy_selector(vec![rule.clone()], resolver.clone()).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(
            error.to_string(),
            "routing predicates must be compiled during config preparation"
        );
        rule.compile(&mut crate::network::rules::Compiler::default())
            .unwrap();
        create_tcp_client_proxy_selector(vec![rule], resolver).unwrap();
    }
}
