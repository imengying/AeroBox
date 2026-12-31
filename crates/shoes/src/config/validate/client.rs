use std::collections::HashMap;

use crate::config::{
    pem::{embed_optional_pem_from_map, embed_pem_from_map},
    resolved::*,
    types::{
        ClientConfig, ClientProxyConfig, Config, ConfigSelection, DEFAULT_REALITY_SHORT_ID,
        GlobalLimits, Transport,
    },
};
use crate::option_util::{NoneOrOne, NoneOrSome, OneOrSome};
use crate::protocol::reality::{decode_private_key, decode_short_id};

// This profile is a stream TLS policy, not Naive's own browser transport.
pub(super) fn source_contains_naive(protocol: &ClientProxyConfig) -> bool {
    match protocol {
        ClientProxyConfig::Naiveproxy { .. } => true,
        ClientProxyConfig::Tls(config) => source_contains_naive(&config.protocol),
        ClientProxyConfig::Reality { protocol, .. } => source_contains_naive(protocol),
        ClientProxyConfig::Websocket(config) => source_contains_naive(&config.protocol),
        ClientProxyConfig::Multiplex(config) => source_contains_naive(&config.protocol),
        ClientProxyConfig::Uot(config) => source_contains_naive(&config.protocol),
        ClientProxyConfig::StreamTransport(config) => source_contains_naive(&config.protocol),
        ClientProxyConfig::Xhttp(config) => source_contains_naive(&config.protocol),

        _ => false,
    }
}

pub(in crate::config) fn source_contains_xhttp(protocol: &ClientProxyConfig) -> bool {
    match protocol {
        ClientProxyConfig::Xhttp(_) => true,
        ClientProxyConfig::Tls(config) => source_contains_xhttp(&config.protocol),
        ClientProxyConfig::Reality { protocol, .. } => source_contains_xhttp(protocol),
        ClientProxyConfig::Websocket(config) => source_contains_xhttp(&config.protocol),
        ClientProxyConfig::Multiplex(config) => source_contains_xhttp(&config.protocol),
        ClientProxyConfig::Uot(config) => source_contains_xhttp(&config.protocol),
        ClientProxyConfig::StreamTransport(config) => source_contains_xhttp(&config.protocol),
        _ => false,
    }
}

pub(super) fn normalize_fingerprints(
    fingerprints: &mut NoneOrSome<String>,
    peer: &str,
) -> std::io::Result<()> {
    if !fingerprints.is_unspecified() && fingerprints.is_empty() {
        println!("WARNING: {peer} fingerprints provided but empty, defaulting to 'any'");
    }

    if fingerprints.iter().any(|fp| fp == "any") {
        *fingerprints = NoneOrSome::Unspecified;
    } else {
        crate::transport::rustls_config_util::process_fingerprints(
            &fingerprints.clone().into_vec(),
        )?;
    }

    Ok(())
}

/// Validates Reality private_key to ensure it's a valid base64url-encoded X25519 key.
pub(super) fn validate_reality_private_key(
    private_key: &str,
    target_name: &str,
) -> std::io::Result<()> {
    decode_private_key(private_key).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "REALITY target '{}': invalid private_key: {}",
                target_name, e
            ),
        )
    })?;

    Ok(())
}

/// Validates Reality client short_id to ensure it's a valid hexadecimal string
pub(super) fn validate_reality_client_short_id(short_id: &str) -> std::io::Result<()> {
    if short_id.len() > 16 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "Reality client short_id is too long: '{}' ({} chars, max 16)",
                short_id,
                short_id.len()
            ),
        ));
    }

    if !short_id.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "Reality client short_id contains non-hexadecimal characters: '{}'. \
                 Only 0-9, a-f, and A-F are allowed.",
                short_id
            ),
        ));
    }

    decode_short_id(short_id).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Reality client short_id decode failed: {}", e),
        )
    })?;

    Ok(())
}

pub(super) fn validate_reality_server_short_ids(
    short_ids: &OneOrSome<String>,
    target_name: &str,
) -> std::io::Result<()> {
    let is_default = match short_ids {
        OneOrSome::One(id) => id == DEFAULT_REALITY_SHORT_ID,
        OneOrSome::Some(ids) => ids.len() == 1 && ids[0] == DEFAULT_REALITY_SHORT_ID,
    };

    if is_default {
        log::warn!(
            "Reality server '{}' using default short_ids (all zeros). \
             For better security in production, configure explicit short_ids.",
            target_name
        );
    }

    for (i, short_id) in short_ids.iter().enumerate() {
        if short_id.len() > 16 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "REALITY target '{}': short_ids[{}] is too long: '{}' ({} chars, max 16)",
                    target_name,
                    i,
                    short_id,
                    short_id.len()
                ),
            ));
        }

        if !short_id.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "REALITY target '{}': short_ids[{}] contains non-hexadecimal characters: '{}'. \
                     Only 0-9, a-f, and A-F are allowed.",
                    target_name, i, short_id
                ),
            ));
        }
    }

    Ok(())
}

/// Validates that Vision is only enabled when the inner protocol is VLESS (client-side)
pub(crate) fn validate_client_vision_protocol(
    vision_enabled: bool,
    protocol: &ClientProxyConfig,
    config_type: &str,
) -> std::io::Result<()> {
    if !vision_enabled {
        return Ok(());
    }

    match protocol {
        ClientProxyConfig::Vless { encryption, .. } if !encryption.is_disabled() => {
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Native VLESS encryption requires outer TLS/REALITY vision: false; set vision: true on VLESS instead",
            ))
        }
        ClientProxyConfig::Vless {
            packet_encoding, ..
        } => packet_encoding
            .unwrap_or(crate::packet_encoding::PacketEncoding::Xudp)
            .validate_vision(),
        other_protocol => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "{} client config has vision=true but inner protocol is {} (not VLESS). \
                 Vision (XTLS-RPRX-Vision) requires VLESS as the inner protocol. \
                 Either set vision=false or change the inner protocol to VLESS.",
                config_type,
                other_protocol.protocol_name()
            ),
        )),
    }
}

pub(crate) fn validate_resolved_client_vision_protocol(
    vision_enabled: bool,
    protocol: &ResolvedClientProxyConfig,
    config_type: &str,
) -> std::io::Result<()> {
    if !vision_enabled {
        return Ok(());
    }

    match protocol {
        ResolvedClientProxyConfig::Vless { encryption, .. } if !encryption.is_disabled() => {
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Native VLESS encryption requires outer TLS/REALITY vision: false; set vision: true on VLESS instead",
            ))
        }
        ResolvedClientProxyConfig::Vless {
            packet_encoding, ..
        } => packet_encoding
            .unwrap_or(crate::packet_encoding::PacketEncoding::Xudp)
            .validate_vision(),
        other_protocol => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "{} client config has vision=true but inner protocol is {} (not VLESS). \
                 Vision (XTLS-RPRX-Vision) requires VLESS as the inner protocol. \
                 Either set vision=false or change the inner protocol to VLESS.",
                config_type,
                other_protocol.protocol_name()
            ),
        )),
    }
}

/// Recursive validation of client proxy config structure (Vision rules, etc.)
pub(super) fn validate_client_proxy_structure(config: &ClientProxyConfig) -> std::io::Result<()> {
    let inner = match config {
        ClientProxyConfig::Vmess { h2mux, .. }
        | ClientProxyConfig::Vless { h2mux, .. }
        | ClientProxyConfig::Trojan { h2mux, .. } => {
            if let Some(config) = h2mux {
                config.validate()?;
            }
            None
        }
        ClientProxyConfig::Tls(tls_config) => {
            tls_config.fragmentation.validate()?;
            tls_config
                .key_exchange_groups
                .validate_vision(tls_config.vision)?;
            validate_client_vision_protocol(tls_config.vision, &tls_config.protocol, "TLS")?;
            Some(tls_config.protocol.as_ref())
        }
        ClientProxyConfig::Reality {
            vision,
            protocol,
            fragmentation,
            ..
        } => {
            fragmentation.validate()?;
            validate_client_vision_protocol(*vision, protocol, "Reality")?;
            Some(protocol.as_ref())
        }

        ClientProxyConfig::Websocket(ws_config) => Some(ws_config.protocol.as_ref()),
        ClientProxyConfig::Multiplex(config) => {
            config.validate()?;
            Some(config.protocol.as_ref())
        }
        ClientProxyConfig::Uot(config) => {
            config.validate()?;
            Some(config.protocol.as_ref())
        }
        ClientProxyConfig::StreamTransport(config) => {
            config.validate()?;
            Some(config.protocol.as_ref())
        }
        ClientProxyConfig::Xhttp(config) => {
            config.validate()?;
            Some(config.protocol.as_ref())
        }

        _ => None,
    };
    if let Some(inner) = inner {
        if crate::protocol::ss_plugin::quic::source(inner).is_some()
            && !matches!(
                config,
                ClientProxyConfig::Multiplex(_) | ClientProxyConfig::Uot(_)
            )
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "v2ray-plugin QUIC can only be wrapped by multiplex or UDP-over-TCP",
            ));
        }
        if inner.is_direct() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "direct cannot be used as an inner proxy protocol",
            ));
        }
        if inner.is_native_quic() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "native QUIC cannot be used as an inner proxy protocol",
            ));
        }
        if inner.is_tsubasa() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Tsubasa cannot be used as an inner proxy protocol",
            ));
        }

        validate_client_proxy_structure(inner)?;
    }
    Ok(())
}

/// Offline validation for a standalone node config without resolving DNS
/// names or reading files. Inline certificates are checked now; file-backed
/// credentials are validated by the normal preparation path before startup.
pub fn validate_client_config(mut client: ClientConfig) -> std::io::Result<()> {
    validate_client_parameters(&mut client, ClientPems::DeferredFiles)
}

/// Offline validation for a converted single-client `ClientConfigGroup` JSON
/// value (as produced by `aerobox_config::convert_outbound`).
pub fn validate_single_client_group(value: serde_json::Value) -> std::io::Result<()> {
    let config: Config = serde_json::from_value(value)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
    let Config::ClientConfigGroup(group) = config else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "expected a client config group",
        ));
    };
    let mut members = group.client_chains.into_vec().into_iter();
    let Some(crate::config::ClientGroupMember::Client(ConfigSelection::Config(client))) =
        members.next()
    else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "expected a standalone client configuration",
        ));
    };
    if members.next().is_some() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "expected exactly one client configuration",
        ));
    }
    validate_client_config(client)
}

#[derive(Clone, Copy)]
pub(super) enum ClientPems<'a> {
    Prepared(&'a HashMap<String, String>),
    DeferredFiles,
}

impl ClientPems<'_> {
    fn prepare_credentials(self, cert: &mut Option<String>, key: &mut Option<String>) {
        if let Self::Prepared(named) = self {
            embed_optional_pem_from_map(cert, named);
            embed_optional_pem_from_map(key, named);
        }
    }

    fn tls_options(
        self,
        options: &mut crate::config::tls::TlsClientOptions,
    ) -> crate::config::tls::TlsClientOptions {
        match self {
            Self::Prepared(named) => {
                for root in &mut options.root_certificates {
                    embed_pem_from_map(root, named);
                }
                options.clone()
            }
            Self::DeferredFiles => {
                let mut inline = options.clone();
                inline
                    .root_certificates
                    .retain(|root| !crate::config::pem::is_pem_file_path(root));
                if inline
                    .ech
                    .as_ref()
                    .is_some_and(|ech| ech.config.is_none() && ech.config_path.is_some())
                {
                    inline.ech = None;
                }
                inline
            }
        }
    }

    fn validate_credentials(self, cert: Option<&str>, key: Option<&str>) -> std::io::Result<()> {
        if matches!(self, Self::DeferredFiles)
            && cert
                .into_iter()
                .chain(key)
                .any(crate::config::pem::is_pem_file_path)
        {
            if let Some(cert) = cert.filter(|value| !crate::config::pem::is_pem_file_path(value)) {
                let options = crate::config::tls::TlsClientOptions {
                    root_certificates: vec![cert.to_owned()],
                    ..Default::default()
                };
                crate::transport::rustls_config_util::TlsClientParams {
                    verify_webpki: false,
                    ..Default::default()
                }
                .build(&Default::default(), &options)?;
            }
            if let Some(key) = key.filter(|value| !crate::config::pem::is_pem_file_path(value)) {
                use rustls::pki_types::pem::PemObject;
                let private_key = rustls::pki_types::PrivateKeyDer::from_pem_slice(key.as_bytes())
                    .map_err(std::io::Error::other)?;
                aerobox_crypto::provider()
                    .key_provider
                    .load_private_key(private_key)
                    .map_err(std::io::Error::other)?;
            }
            return Ok(());
        }
        validate_client_certificates(cert, key)
    }
}

pub(super) fn validate_client_parameters(
    client_config: &mut ClientConfig,
    pems: ClientPems<'_>,
) -> std::io::Result<()> {
    client_config.dial_options.validate()?;
    client_config.dial_options.validate_binding(
        client_config
            .bind_interface
            .clone()
            .into_option()
            .as_deref(),
    )?;
    client_config.dial_options.validate_transport(
        client_config.transport == Transport::Tcp,
        matches!(&client_config.protocol, ClientProxyConfig::Anytls { .. }),
    )?;

    client_config.validate_quic_key_exchange(true)?;
    crate::transport::quic_client::validate(client_config, true)?;
    crate::protocol::tsubasa::validate(client_config, true)?;

    if let Some(tcp_settings) = &client_config.tcp_settings {
        tcp_settings.validate()?;
    }

    if client_config.transport != Transport::Tcp && client_config.tcp_settings.is_some() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "TCP transport is not selected but TCP settings specified",
        ));
    }

    if let Some(ref mut quic_config) = client_config.quic_settings {
        if let Some(transport) = &quic_config.transport {
            let overhead = match &client_config.protocol {
                ClientProxyConfig::Hysteria2(settings) if settings.obfs.is_some() => {
                    crate::transport::quic_client::salamander::OVERHEAD
                }
                _ => 0,
            };
            transport.validate(overhead)?;
        }
        if quic_config.options.kernel_tx || quic_config.options.kernel_rx {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "QUIC cannot use kTLS",
            ));
        }
        if client_config.transport != Transport::Quic {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "QUIC transport is not selected but QUIC settings specified",
            ));
        }

        if quic_config.options.fingerprint.is_some() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "browser stream fingerprints cannot be used with QUIC",
            ));
        }

        let sni = match &quic_config.sni_hostname {
            NoneOrOne::Unspecified => client_config.address.address().hostname(),
            NoneOrOne::None => None,
            NoneOrOne::One(name) => Some(name.as_str()),
        };
        if let Some(sni) = sni {
            validate_sni(sni)?;
        }

        if let Some(ech) = &mut quic_config.options.ech {
            if let ClientPems::Prepared(_) = pems {
                ech.embed()?;
            }
            if matches!(pems, ClientPems::Prepared(_)) || ech.config.is_some() {
                ech.static_config()?;
            }
            validate_ech_identity(sni)?;
        }
        pems.prepare_credentials(&mut quic_config.cert, &mut quic_config.key);
        let options = pems.tls_options(&mut quic_config.options);
        if matches!(client_config.protocol, ClientProxyConfig::Naiveproxy { .. }) {
            crate::transport::rustls_config_util::naive::create_config(
                &options,
                true,
                quic_config.verify,
                &quic_config.server_fingerprints.clone().into_vec(),
            )?;
        } else {
            crate::transport::rustls_config_util::TlsClientParams {
                verify_webpki: false,
                tls13_only: true,
                ..Default::default()
            }
            .build(&quic_config.key_exchange_groups, &options)?;
        }

        let crate::config::types::ClientQuicConfig {
            cert,
            key,
            server_fingerprints,
            ..
        } = quic_config;
        if cert.is_none() != key.is_none() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Both client cert and key have to be specified, or both have to be omitted",
            ));
        }
        normalize_fingerprints(server_fingerprints, "Server")?;
        pems.validate_credentials(cert.as_deref(), key.as_deref())?;
    }

    validate_client_proxy_structure(&client_config.protocol)?;
    validate_client_proxy_config(
        &mut client_config.protocol,
        pems,
        client_config.address.address().hostname(),
    )?;
    Ok(())
}

pub(in crate::config) fn resolve_client_config(
    mut client_config: ClientConfig,
    named_pems: &HashMap<String, String>,
    global_limits: GlobalLimits,
) -> std::io::Result<ResolvedClientConfig> {
    #[cfg(test)]
    super::tests::CLIENT_VALIDATIONS.with(|count| count.set(count.get() + 1));
    validate_client_parameters(&mut client_config, ClientPems::Prepared(named_pems))?;

    let client_config = crate::config::lower::client(client_config);
    if crate::transport::xhttp::connector::contains(&client_config.protocol) {
        crate::transport::xhttp::connector::build_with_limits(
            &client_config,
            std::sync::Arc::new(crate::network::resolver::NativeResolver::new()),
            global_limits,
        )?;
    }

    Ok(client_config)
}

pub(super) fn validate_client_proxy_config(
    client_proxy_config: &mut ClientProxyConfig,
    pems: ClientPems<'_>,
    default_sni: Option<&str>,
) -> std::io::Result<()> {
    match client_proxy_config {
        ClientProxyConfig::Shadowsocks { config, plugin, .. } => {
            config.validate_keys()?;
            if let Some(plugin) = plugin {
                let mut checked = plugin.clone();
                if let Some(roots) = plugin.roots_mut() {
                    let mut options = crate::config::tls::TlsClientOptions {
                        root_certificates: std::mem::take(roots),
                        ..Default::default()
                    };
                    let inline = pems.tls_options(&mut options);
                    *roots = options.root_certificates;
                    *checked.roots_mut().unwrap() = inline.root_certificates;
                }
                checked.validate()?;
            }
        }
        ClientProxyConfig::Vmess {
            cipher, user_id, ..
        } => {
            // Client user IDs follow sing-vmess: any UUID or a UUID v5 name.
            if user_id.is_empty() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "VMess uuid must not be empty",
                ));
            }
            validate_vmess_cipher(cipher)?;
        }
        ClientProxyConfig::Vless {
            user_id,
            encryption,
            vision,
            h2mux,
            packet_encoding,
            ..
        } => {
            if user_id.is_empty() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "VLESS uuid must not be empty",
                ));
            }
            if *vision {
                packet_encoding
                    .unwrap_or(crate::packet_encoding::PacketEncoding::Xudp)
                    .validate_vision()?;
            }
            if encryption.is_disabled() {
                if *vision {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "VLESS-level vision: true requires native encryption; for legacy Vision move vision: true to TLS/REALITY (older versions ignored it on VLESS)",
                    ));
                }
            } else {
                if *vision && h2mux.is_some() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "Native VLESS Vision does not support H2MUX",
                    ));
                }
                crate::protocol::vless::encryption::ClientEncryption::new(encryption.as_str())?;
            }
        }

        ClientProxyConfig::Reality {
            fingerprint,
            alpn_protocols,
            cipher_suites,
            public_key,
            mldsa65_verify,
            short_id,
            sni_hostname,
            protocol,
            ..
        } => {
            crate::transport::rustls_config_util::validate_alpn_protocols(
                &alpn_protocols.clone().into_vec(),
            )?;
            if fingerprint.is_some() && source_contains_naive(protocol) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Naive uses its own TLS browser profile",
                ));
            }
            if let Some(profile) = fingerprint {
                crate::protocol::reality::validate_profile_suites(
                    &cipher_suites.clone().into_vec(),
                    *profile,
                )?;
            }
            crate::protocol::reality::decode_public_key(public_key)
                .map_err(std::io::Error::other)?;
            if let Some(key) = mldsa65_verify {
                crate::protocol::reality::decode_mldsa65_verify(key)?;
            }
            let sni = sni_hostname.as_deref().or(default_sni).ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "REALITY client requires sni_hostname",
                )
            })?;
            crate::protocol::reality::parse_server_name(sni)?;
            validate_reality_client_short_id(short_id)?;

            if short_id == DEFAULT_REALITY_SHORT_ID {
                log::warn!(
                    "Reality client using default short_id (all zeros). \
                     For better security in production, configure an explicit short_id that matches your server."
                );
            }

            validate_client_proxy_config(protocol, pems, None)?;
        }

        ClientProxyConfig::Tls(tls_config) => {
            if (tls_config.options.kernel_tx || tls_config.options.kernel_rx)
                && (tls_config.vision || tls_config.fragmentation.enabled())
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "kTLS cannot use legacy Vision or TLS fragmentation",
                ));
            }
            if tls_config.options.fingerprint.is_some()
                && source_contains_naive(&tls_config.protocol)
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Naive uses its own TLS browser profile",
                ));
            }
            let sni = match &tls_config.sni_hostname {
                NoneOrOne::Unspecified => default_sni,
                NoneOrOne::None => None,
                NoneOrOne::One(sni) => Some(sni.as_str()),
            };
            if let Some(sni) = sni {
                validate_sni(sni)?;
            }
            if let Some(ech) = &mut tls_config.options.ech {
                if let ClientPems::Prepared(_) = pems {
                    ech.embed()?;
                }
                if matches!(pems, ClientPems::Prepared(_)) || ech.config.is_some() {
                    ech.static_config()?;
                }
                validate_ech_identity(sni)?;
            }
            pems.prepare_credentials(&mut tls_config.cert, &mut tls_config.key);
            let options = pems.tls_options(&mut tls_config.options);
            if matches!(
                tls_config.protocol.as_ref(),
                ClientProxyConfig::Naiveproxy { .. }
            ) {
                crate::transport::rustls_config_util::naive::create_config(
                    &options,
                    false,
                    tls_config.verify,
                    &tls_config.server_fingerprints.clone().into_vec(),
                )?;
            } else {
                crate::transport::rustls_config_util::TlsClientParams {
                    verify_webpki: false,
                    alpn_protocols: tls_config.alpn_protocols.as_slice(),
                    tls13_only: tls_config.vision,
                    ..Default::default()
                }
                .build(&tls_config.key_exchange_groups, &options)?;
            }

            if tls_config.cert.is_none() != tls_config.key.is_none() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Both client cert and key have to be specified, or both have to be omitted",
                ));
            }
            normalize_fingerprints(&mut tls_config.server_fingerprints, "Server")?;
            pems.validate_credentials(tls_config.cert.as_deref(), tls_config.key.as_deref())?;

            validate_client_proxy_config(&mut tls_config.protocol, pems, None)?;
        }

        ClientProxyConfig::Multiplex(config) => {
            config.validate()?;
            validate_client_proxy_config(&mut config.protocol, pems, None)?;
        }
        ClientProxyConfig::Naiveproxy { settings, .. } => {
            settings.validate()?;
        }
        ClientProxyConfig::Http {
            settings,
            http_version,
            ..
        } => {
            settings.validate(*http_version)?;
        }
        ClientProxyConfig::Uot(config) => {
            config.validate()?;
            validate_client_proxy_config(&mut config.protocol, pems, None)?;
        }
        ClientProxyConfig::StreamTransport(config) => {
            config.validate()?;
            validate_client_proxy_config(&mut config.protocol, pems, None)?;
        }
        ClientProxyConfig::Websocket(ws_config) => {
            crate::transport::websocket::validate_client_early_data(
                ws_config.matching_path.as_deref(),
                ws_config.matching_headers.as_ref(),
                ws_config.max_early_data,
                ws_config.early_data_header_name.as_deref(),
            )?;
            validate_client_proxy_config(&mut ws_config.protocol, pems, None)?;
        }
        ClientProxyConfig::Xhttp(config) => {
            config.validate()?;
            validate_client_proxy_config(&mut config.protocol, pems, None)?;
        }

        ClientProxyConfig::Anytls {
            client_metadata,
            padding_scheme,
            ..
        } => {
            crate::protocol::anytls::validate_client_metadata(client_metadata)?;
            if let Some(lines) = padding_scheme {
                crate::protocol::anytls::PaddingFactory::new(lines.join("\n").as_bytes())
                    .map_err(std::io::Error::other)?;
            }
        }

        _ => {}
    }
    Ok(())
}

pub(super) fn validate_ech_identity(sni: Option<&str>) -> std::io::Result<()> {
    if sni
        .and_then(crate::network::dns::canonical_hostname)
        .is_none()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "ECH requires an enabled DNS server name",
        ));
    }
    Ok(())
}

pub(super) fn validate_sni(sni: &str) -> std::io::Result<()> {
    rustls::pki_types::ServerName::try_from(sni)
        .map(|_| ())
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid TLS server name")
        })
}

pub(super) fn validate_server_certificates(
    cert: &str,
    key: &str,
    ca: &NoneOrSome<String>,
    source: Option<&std::sync::Arc<crate::runtime::certificates::Source>>,
) -> std::io::Result<()> {
    crate::transport::rustls_config_util::try_create_server_config_with_source(
        cert.as_bytes(),
        key.as_bytes(),
        ca.iter().map(|pem| pem.as_bytes().to_vec()).collect(),
        &[],
        &[],
        &Default::default(),
        source,
    )
    .map(|_| ())
}

pub(super) fn validate_client_certificates(
    cert: Option<&str>,
    key: Option<&str>,
) -> std::io::Result<()> {
    if let (Some(cert), Some(key)) = (cert, key) {
        crate::transport::rustls_config_util::TlsClientParams {
            verify_webpki: false,
            client_key_and_cert: Some((key.as_bytes().to_vec(), cert.as_bytes().to_vec())),
            ..Default::default()
        }
        .build(&Default::default(), &Default::default())?;
    }
    Ok(())
}

pub(super) fn validate_vmess_cipher(cipher: &str) -> std::io::Result<()> {
    crate::protocol::vmess::DataCipher::try_from(cipher).map(|_| ())
}
