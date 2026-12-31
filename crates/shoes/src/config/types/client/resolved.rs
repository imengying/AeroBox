//! Resolved client proxy configuration enum and protocol inspection helpers.

use serde::Serialize;

use crate::config::types::common::{is_false, is_true};
use crate::config::types::quic_client::{Hysteria2ClientConfig, TuicClientConfig};
use crate::config::types::shadowsocks::ShadowsocksConfig;
use crate::config::types::tls::{TlsClientFingerprint, is_zero_timeout};
use crate::config::types::vless::VlessEncryptionSetting;
use crate::option_util::NoneOrSome;

use super::protocols::{H2MuxConfig, HttpVersion, MultiplexConfig, TsubasaClientConfig};
use super::serialize_shadowsocks_client;

impl crate::config::resolved::ResolvedClientConfig {
    pub fn validate_quic_key_exchange(&self, initial_hop: bool) -> std::io::Result<()> {
        self.validate_quic_key_exchange_settings(initial_hop, self.protocol.is_direct())?;
        if let crate::config::resolved::ResolvedClientProxyConfig::Tuic(settings) = &self.protocol
            && let Some(quic) = &self.quic_settings
        {
            quic.key_exchange_groups
                .validate_zero_rtt(settings.zero_rtt_handshake)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum ResolvedClientProxyConfig {
    Direct,

    Hysteria2(Hysteria2ClientConfig),
    Tuic(TuicClientConfig),
    Tsubasa(TsubasaClientConfig),
    Http {
        #[serde(default)]
        settings: crate::protocol::http_handler::HttpClientOptions,
        #[serde(skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(skip_serializing_if = "is_false")]
        resolve_hostname: bool,
        http_version: HttpVersion,
    },
    Socks {
        #[serde(skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(skip_serializing_if = "is_true")]
        udp_enabled: bool,
    },
    #[serde(serialize_with = "serialize_shadowsocks_client")]
    Shadowsocks {
        config: ShadowsocksConfig,
        udp_enabled: bool,
        plugin: Option<crate::protocol::ss_plugin::Config>,
    },

    Vless {
        user_id: String,
        #[serde(skip_serializing_if = "VlessEncryptionSetting::is_disabled")]
        encryption: VlessEncryptionSetting,
        #[serde(rename = "decryption", skip_serializing)]
        _invalid_decryption: (),
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        vision: bool,
        #[serde(skip_serializing_if = "is_true")]
        udp_enabled: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        h2mux: Option<H2MuxConfig>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        packet_encoding: Option<crate::packet_encoding::PacketEncoding>,
    },
    Trojan {
        password: String,
        #[serde(skip_serializing_if = "is_true")]
        udp_enabled: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        shadowsocks: Option<ShadowsocksConfig>,
        #[serde(skip_serializing_if = "Option::is_none")]
        h2mux: Option<H2MuxConfig>,
    },
    Reality {
        #[serde(default, skip_serializing_if = "is_zero_timeout")]
        handshake_timeout_ms: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fingerprint: Option<TlsClientFingerprint>,
        #[serde(
            default,
            alias = "alpn_protocol",
            skip_serializing_if = "NoneOrSome::is_unspecified"
        )]
        alpn_protocols: NoneOrSome<String>,
        #[serde(
            default,
            skip_serializing_if = "crate::transport::tls_fragment::TlsFragmentOptions::is_default"
        )]
        fragmentation: crate::transport::tls_fragment::TlsFragmentOptions,
        #[serde(skip_serializing_if = "Option::is_none")]
        mldsa65_verify: Option<String>,
        public_key: String,
        short_id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        sni_hostname: Option<String>,

        #[serde(skip_serializing_if = "NoneOrSome::is_unspecified")]
        cipher_suites: NoneOrSome<crate::protocol::reality::CipherSuite>,

        #[serde(skip_serializing_if = "is_false")]
        vision: bool,

        protocol: Box<ResolvedClientProxyConfig>,
    },

    Tls(crate::config::resolved::ResolvedTlsClientConfig),
    Vmess {
        cipher: String,
        user_id: String,
        #[serde(skip_serializing_if = "is_true")]
        udp_enabled: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        h2mux: Option<H2MuxConfig>,
        #[serde(default, skip_serializing_if = "is_false")]
        global_padding: bool,
        #[serde(default, skip_serializing_if = "is_false")]
        authenticated_length: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        packet_encoding: Option<crate::packet_encoding::PacketEncoding>,
    },
    Websocket(crate::config::resolved::ResolvedWebsocketClientConfig),
    #[serde(rename = "stream_transport")]
    StreamTransport(crate::transport::stream_transport::Config<ResolvedClientProxyConfig>),
    #[serde(rename = "udp_over_tcp")]
    Uot(crate::transport::uot::client::Config<ResolvedClientProxyConfig>),
    Multiplex(MultiplexConfig<ResolvedClientProxyConfig>),
    Xhttp(crate::config::resolved::ResolvedXhttpClientConfig),

    PortForward,
    Anytls {
        password: String,
        #[serde(skip_serializing_if = "String::is_empty")]
        client_metadata: String,
        #[serde(skip_serializing_if = "is_true")]
        udp_enabled: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        padding_scheme: Option<Vec<String>>,
        idle_session_check_interval_secs: u32,
        idle_session_timeout_secs: u32,
        min_idle_session: usize,
        #[serde(skip_serializing_if = "is_false")]
        disable_reuse: bool,
    },
    Naiveproxy {
        #[serde(default)]
        settings: crate::protocol::naiveproxy::options::Options,
        #[serde(skip_serializing_if = "is_true")]
        udp_enabled: bool,
        username: String,
        password: String,
        #[serde(skip_serializing_if = "is_true")]
        padding: bool,
    },
}

impl ResolvedClientProxyConfig {
    /// Administrative UDP policy is separate from protocol capability. An
    /// encapsulation such as UoT or multiplexing must not enable a disabled
    /// payload network just because its carrier uses TCP.
    pub(crate) fn udp_enabled(&self) -> bool {
        match self {
            Self::Socks { udp_enabled, .. }
            | Self::Shadowsocks { udp_enabled, .. }
            | Self::Vless { udp_enabled, .. }
            | Self::Trojan { udp_enabled, .. }
            | Self::Vmess { udp_enabled, .. }
            | Self::Anytls { udp_enabled, .. }
            | Self::Naiveproxy { udp_enabled, .. } => *udp_enabled,
            Self::Tls(config) => config.protocol.udp_enabled(),
            Self::Websocket(config) => config.protocol.udp_enabled(),
            Self::StreamTransport(config) => config.protocol.udp_enabled(),
            Self::Uot(config) => config.protocol.udp_enabled(),
            Self::Multiplex(config) => config.protocol.udp_enabled(),
            Self::Xhttp(config) => config.protocol.udp_enabled(),
            Self::Reality { protocol, .. } => protocol.udp_enabled(),
            Self::Direct
            | Self::Hysteria2(_)
            | Self::Tuic(_)
            | Self::Http { .. }
            | Self::PortForward => true,
            Self::Tsubasa(config) => config.udp_enabled,
        }
    }

    pub fn is_native_quic(&self) -> bool {
        matches!(self, Self::Hysteria2(_) | Self::Tuic(_))
            || matches!(self, Self::Naiveproxy { settings, .. } if settings.quic)
    }

    pub fn is_tsubasa(&self) -> bool {
        matches!(self, Self::Tsubasa(_))
    }

    pub fn is_direct(&self) -> bool {
        matches!(self, ResolvedClientProxyConfig::Direct)
    }

    /// Returns the protocol name for display/error messages
    pub fn protocol_name(&self) -> &str {
        match self {
            ResolvedClientProxyConfig::Direct => "Direct",

            ResolvedClientProxyConfig::Hysteria2(_) => "Hysteria2",
            ResolvedClientProxyConfig::Tuic(_) => "TUIC",
            ResolvedClientProxyConfig::Tsubasa(_) => "Tsubasa",
            ResolvedClientProxyConfig::Http { .. } => "HTTP",
            ResolvedClientProxyConfig::Socks { .. } => "SOCKS5",
            ResolvedClientProxyConfig::Shadowsocks { .. } => "Shadowsocks",

            ResolvedClientProxyConfig::Vless { .. } => "VLESS",
            ResolvedClientProxyConfig::Trojan { .. } => "Trojan",
            ResolvedClientProxyConfig::Reality { .. } => "Reality",
            ResolvedClientProxyConfig::Tls(..) => "TLS",

            ResolvedClientProxyConfig::Vmess { .. } => "VMess",
            ResolvedClientProxyConfig::Websocket(..) => "WebSocket",
            ResolvedClientProxyConfig::Uot(..) => "UDP over TCP",
            ResolvedClientProxyConfig::Multiplex(..) => "Multiplex",
            ResolvedClientProxyConfig::StreamTransport(..) => "HTTP stream transport",
            ResolvedClientProxyConfig::Xhttp(..) => "XHTTP",

            ResolvedClientProxyConfig::PortForward => "PortForward",
            ResolvedClientProxyConfig::Anytls { .. } => "AnyTLS",
            ResolvedClientProxyConfig::Naiveproxy { .. } => "NaiveProxy",
        }
    }
}
