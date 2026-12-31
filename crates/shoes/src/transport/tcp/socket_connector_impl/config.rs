use super::*;

impl SocketConnectorImpl {
    /// Create a SocketConnector from a ResolvedClientConfig's socket-related fields.
    ///
    /// # Arguments
    /// * `config` - The client config (socket fields are extracted)
    /// * `target_address` - The address this connector will connect to (used for QUIC SNI default).
    ///   Pass None for direct protocol (QUIC is not supported for direct).
    ///
    /// # Returns
    /// Returns any socket or QUIC endpoint initialization error.
    #[cfg(test)]
    pub fn from_config(
        config: &ResolvedClientConfig,
        target_address: Option<&NetLocation>,
    ) -> std::io::Result<Self> {
        Self::from_config_with_limits(config, target_address, crate::runtime::resources::limits())
    }

    pub fn from_config_with_limits(
        config: &ResolvedClientConfig,
        target_address: Option<&NetLocation>,
        limits: crate::config::GlobalLimits,
    ) -> std::io::Result<Self> {
        config.validate_quic_key_exchange(true)?;
        crate::protocol::ss_plugin::quic::validate_resolved(config, true)?;
        config.dial_options.validate()?;
        config
            .dial_options
            .validate_transport(config.transport == Transport::Tcp, false)?;
        let bind_interface = config.bind_interface.clone().into_option();
        let dial_options = config.dial_options.clone();
        dial_options.validate_binding(bind_interface.as_deref())?;
        let network = crate::network::network_dial::NetworkPolicy::new(&dial_options);
        let direct_resolver = config
            .protocol
            .is_direct()
            .then(|| config.domain_resolver.clone())
            .flatten();

        let default_sni_hostname =
            target_address.and_then(|addr| addr.address().hostname().map(ToString::to_string));

        // Direct protocol only supports TCP (no proxy server to connect via QUIC)
        let effective_transport = if config.protocol.is_direct() {
            &Transport::Tcp
        } else {
            &config.transport
        };

        let transport = match *effective_transport {
            Transport::Tcp | Transport::Udp => {
                let no_delay = config
                    .tcp_settings
                    .as_ref()
                    .map(|tc| tc.no_delay)
                    .unwrap_or(true);
                TransportConfig::Tcp { no_delay }
            }
            Transport::Quic => {
                // QUIC requires a target address for endpoint creation
                let target_address = target_address.ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "QUIC transport requires a target address",
                    )
                })?;

                let plugin_quic = crate::protocol::ss_plugin::quic::resolved(&config.protocol);
                let settings = match plugin_quic {
                    Some(plugin) => crate::protocol::ss_plugin::quic::settings(plugin)?,
                    None => config.quic_settings.clone().unwrap_or_default(),
                };
                let ClientQuicConfig {
                    transport: quic_transport,
                    options,
                    key_exchange_groups,
                    verify,
                    server_fingerprints,
                    alpn_protocols,
                    sni_hostname,
                    key,
                    cert,
                } = settings;

                let sni_hostname = if sni_hostname.is_unspecified() {
                    if let Some(ref hostname) = default_sni_hostname {
                        debug!(
                            "Using default sni hostname for QUIC client connection: {}",
                            hostname
                        );
                    }
                    default_sni_hostname.clone()
                } else {
                    sni_hostname.into_option()
                };

                let tls13_suite = &aerobox_crypto::TLS13_AES_128_GCM_SHA256;

                let key_and_cert_bytes = key
                    .zip(cert)
                    .map(|(key, cert)| (key.into_bytes(), cert.into_bytes()));

                let is_xhttp = crate::transport::xhttp::connector::contains(&config.protocol);
                let is_native = config.protocol.is_native_quic() || plugin_quic.is_some();
                let (obfs, hopping) = match &config.protocol {
                    crate::config::ResolvedClientProxyConfig::Hysteria2(settings) => {
                        (settings.obfs.clone(), settings.hopping.clone())
                    }
                    _ => (None, None),
                };
                let is_tuic = matches!(
                    config.protocol,
                    crate::config::ResolvedClientProxyConfig::Tuic(_)
                );
                let is_naive = matches!(
                    config.protocol,
                    crate::config::ResolvedClientProxyConfig::Naiveproxy { .. }
                );
                let alpn_protocols = if (is_xhttp || is_native) && alpn_protocols.is_unspecified() {
                    vec!["h3".to_owned()]
                } else {
                    alpn_protocols.into_vec()
                };
                let mut rustls_client_config = if is_naive {
                    crate::transport::rustls_config_util::naive::create_config(
                        &options,
                        true,
                        verify,
                        server_fingerprints.as_slice(),
                    )?
                } else {
                    TlsClientParams {
                        verify_webpki: verify,
                        server_fingerprints: server_fingerprints.as_slice(),
                        alpn_protocols: &alpn_protocols,
                        enable_sni: sni_hostname.is_some(),
                        client_key_and_cert: key_and_cert_bytes,
                        tls13_only: true,
                    }
                    .build(&key_exchange_groups, &options)?
                };

                if let crate::config::ResolvedClientProxyConfig::Tuic(settings) = &config.protocol {
                    key_exchange_groups.validate_zero_rtt(settings.zero_rtt_handshake)?;
                    rustls_client_config.enable_early_data = settings.zero_rtt_handshake;
                }
                let rustls_client_config = Arc::new(rustls_client_config);
                let ech_policy = options
                    .ech
                    .as_ref()
                    .map(|options| {
                        let name = super::super::tcp_client_handler_factory::tls_verification_name(
                            sni_hostname.clone(),
                            target_address,
                        )?;
                        crate::transport::ech::Policy::new(options, &name)
                    })
                    .transpose()?;
                let quic_client_config = quinn::crypto::rustls::QuicClientConfig::with_initial(
                    rustls_client_config.clone(),
                    tls13_suite.quic_suite().unwrap(),
                )
                .map_err(std::io::Error::other)?;

                let mut quinn_client_config =
                    quinn::ClientConfig::new(Arc::new(quic_client_config));

                let mut transport_config = quinn::TransportConfig::default();
                let mut memory_bytes =
                    crate::runtime::resources::configure_quic_transport_with_limits(
                        &mut transport_config,
                        limits,
                    );
                if let crate::config::ResolvedClientProxyConfig::Naiveproxy { settings, .. } =
                    &config.protocol
                {
                    transport_config
                        .congestion_controller_factory(settings.quic_congestion_control.factory());
                    // Naive uses stream data only; reserve the configured
                    // stream windows without unused QUIC datagram buffers.
                    memory_bytes =
                        limits.quic_send_window + settings.session_receive_window as usize;
                    transport_config
                        .receive_window(settings.session_receive_window.into())
                        .stream_receive_window(settings.stream_receive_window.into())
                        .datagram_receive_buffer_size(None)
                        .datagram_send_buffer_size(0);
                }
                if let crate::config::ResolvedClientProxyConfig::Tuic(settings) = &config.protocol {
                    transport_config
                        .congestion_controller_factory(settings.congestion_control.factory());
                }
                let max_uni_streams = if is_naive {
                    // QUICHE's incoming-stream allowance plus H3's three static streams.
                    103
                } else if is_tuic {
                    limits.max_streams_per_connection.unwrap_or(1024).min(1024) as u32
                } else if is_xhttp || is_native {
                    16
                } else {
                    0
                };
                transport_config
                    .max_concurrent_bidi_streams(if is_naive { 100_u32 } else { 0 }.into())
                    .max_concurrent_uni_streams(max_uni_streams.into())
                    .keep_alive_interval(Some(std::time::Duration::from_secs(15)))
                    .max_idle_timeout(Some(std::time::Duration::from_secs(30).try_into().unwrap()));
                if is_xhttp || plugin_quic.is_some() {
                    transport_config
                        .datagram_receive_buffer_size(None)
                        .datagram_send_buffer_size(0);
                }
                if obfs.is_some() {
                    let mut mtu = quinn::MtuDiscoveryConfig::default();
                    mtu.upper_bound(crate::transport::quic_client::obfs::MAX_QUIC_MTU);
                    transport_config.mtu_discovery_config(Some(mtu));
                }

                if let Some(transport) = quic_transport {
                    let overhead = if obfs.is_some() {
                        crate::transport::quic_client::salamander::OVERHEAD
                    } else {
                        0
                    };
                    transport.apply(&mut transport_config, overhead)?;
                    if transport.connection_receive_window != 0 {
                        let previous = match &config.protocol {
                            crate::config::ResolvedClientProxyConfig::Naiveproxy {
                                settings,
                                ..
                            } => settings.session_receive_window as usize,
                            _ => limits.quic_receive_window,
                        };
                        memory_bytes = memory_bytes
                            .saturating_sub(previous)
                            .saturating_add(transport.connection_receive_window as usize);
                    }
                }

                let transport_config = Arc::new(transport_config);
                quinn_client_config.transport_config(transport_config.clone());
                let ech = ech_policy.map(|policy| QuicEch {
                    policy,
                    base: rustls_client_config,
                    transport: transport_config,
                });

                let endpoints = if is_naive {
                    QuicEndpoints::Naive(naive::Endpoints::new(
                        quinn_client_config,
                        memory_bytes,
                        limits.quic_socket_buffer,
                        dial_options.clone(),
                    ))
                } else if let Some(settings) = hopping {
                    QuicEndpoints::Hopping(HoppingEndpoint {
                        settings,
                        obfs,
                        config: quinn_client_config,
                        memory_bytes,
                        socket_buffer: limits.quic_socket_buffer,
                        dial_options: dial_options.clone(),
                    })
                } else if network.enabled() {
                    QuicEndpoints::Network(NetworkQuicEndpoints {
                        config: quinn_client_config,
                        obfs,
                        memory_bytes,
                        socket_buffer: limits.quic_socket_buffer,
                        dial_options: dial_options.clone(),
                        cache: Default::default(),
                    })
                } else {
                    let endpoints_len = if is_native {
                        1
                    } else {
                        std::cmp::min(get_num_threads(), MAX_QUIC_ENDPOINTS)
                    };
                    let mut endpoints = Vec::with_capacity(endpoints_len);

                    for _ in 0..endpoints_len {
                        let udp_socket = if target_address.address().hostname().is_some() {
                            crate::network::socket_util::new_hostname_udp_socket(
                                bind_interface.clone(),
                            )?
                        } else {
                            new_udp_socket(
                                target_address.address().is_ipv6(),
                                bind_interface.clone(),
                            )?
                        };
                        let socket = wrap_quic_socket(
                            udp_socket.into_std()?,
                            limits.quic_socket_buffer,
                            obfs.as_ref(),
                            &dial_options,
                        )?;
                        let mut endpoint =
                            QuicEndpoint::with_abstract_socket(None, socket, memory_bytes, None)?;
                        endpoint.set_default_client_config(quinn_client_config.clone());
                        endpoints.push(Arc::new(endpoint));
                    }
                    QuicEndpoints::Fixed {
                        endpoints,
                        next: AtomicU8::new(0),
                    }
                };
                TransportConfig::Quic(Box::new(QuicTransport {
                    handshake_timeout: crate::config::tls::handshake_timeout(
                        options.handshake_timeout_ms,
                    ),
                    endpoints,
                    ech,
                    sni_hostname,
                }))
            }
        };

        Ok(Self {
            network,
            bind_interface,
            transport,
            dial_options,
            direct_resolver,
            // Domain resolution can race addresses outside this connector too.
            // Only a configured literal proxy endpoint is unambiguously a
            // single carrier whose initial protocol bytes may be sent in SYN.
            fast_open_write_first: !config.protocol.is_direct()
                && config.address.to_socket_addr_nonblocking().is_some(),
        })
    }
}
