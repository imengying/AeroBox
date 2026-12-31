//! Client configuration types.

mod protocols;
mod resolved;

pub use protocols::{
    H2MuxConfig, HttpVersion, MultiplexConfig, TlsClientConfig, TlsClientRecord,
    TsubasaClientConfig, TsubasaLookMode, TsubasaObfsMode, WebsocketClientConfig,
    WebsocketClientRecord,
};
pub use resolved::ResolvedClientProxyConfig;

use serde::{Deserialize, Serialize};

use crate::address::NetLocation;
use crate::option_util::{NoneOrOne, NoneOrSome};

use super::common::{
    default_reality_client_short_id, default_true, is_false, is_true, unspecified_address,
};
use super::shadowsocks::ShadowsocksConfig;
use super::transport::{ClientQuicConfig, TcpConfig, Transport};

/// Custom deserializer for ClientProxyConfig::Shadowsocks
fn deserialize_shadowsocks_client<'de, D>(
    deserializer: D,
) -> Result<
    (
        ShadowsocksConfig,
        bool,
        Option<crate::protocol::ss_plugin::Config>,
    ),
    D::Error,
>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::Error;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ShadowsocksClientTemp {
        cipher: String,
        password: String,
        #[serde(default = "default_true")]
        udp_enabled: bool,
        #[serde(default)]
        plugin: Option<crate::protocol::ss_plugin::Config>,
    }

    let temp = ShadowsocksClientTemp::deserialize(deserializer)?;
    let config = ShadowsocksConfig::from_client_fields(&temp.cipher, &temp.password)
        .map_err(Error::custom)?;

    Ok((config, temp.udp_enabled, temp.plugin))
}

/// Custom serializer for ClientProxyConfig::Shadowsocks - flattens config fields
pub(super) fn serialize_shadowsocks_client<S>(
    config: &ShadowsocksConfig,
    udp_enabled: &bool,
    plugin: &Option<crate::protocol::ss_plugin::Config>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    use serde::ser::SerializeStruct;

    // Only serialize udp_enabled if it's not the default (true)
    let field_count = (if *udp_enabled { 2 } else { 3 }) + usize::from(plugin.is_some());
    let mut state = serializer.serialize_struct("Shadowsocks", field_count)?;
    config.serialize_fields(&mut state)?;
    if !*udp_enabled {
        state.serialize_field("udp_enabled", udp_enabled)?;
    }
    if let Some(plugin) = plugin {
        state.serialize_field("plugin", plugin)?;
    }
    state.end()
}

/// Deserialize and validate the TLS client settings.
fn deserialize_tls_client_config<'de, D>(deserializer: D) -> Result<TlsClientConfig, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct TlsClientConfigTemp {
        #[serde(default)]
        fragmentation: crate::transport::tls_fragment::TlsFragmentOptions,
        #[serde(default)]
        options: super::tls::TlsClientOptions,
        #[serde(default)]
        key_exchange_groups: super::tls::TlsKeyExchangeGroups,
        #[serde(default = "default_true")]
        verify: bool,
        #[serde(default)]
        server_fingerprints: NoneOrSome<String>,
        #[serde(default)]
        sni_hostname: NoneOrOne<String>,
        #[serde(alias = "alpn_protocol", default)]
        alpn_protocols: NoneOrSome<String>,
        #[serde(default)]
        tls_buffer_size: Option<usize>,
        #[serde(default)]
        key: Option<String>,
        #[serde(default)]
        cert: Option<String>,

        #[serde(default)]
        vision: bool,
        protocol: Box<ClientProxyConfig>,
    }

    let temp = TlsClientConfigTemp::deserialize(deserializer)?;

    Ok(TlsClientConfig {
        fragmentation: temp.fragmentation,
        options: temp.options,
        key_exchange_groups: temp.key_exchange_groups,
        verify: temp.verify,
        server_fingerprints: temp.server_fingerprints,
        sni_hostname: temp.sni_hostname,
        alpn_protocols: temp.alpn_protocols,
        tls_buffer_size: temp.tls_buffer_size,
        key: temp.key,
        cert: temp.cert,
        vision: temp.vision,
        protocol: temp.protocol,
    })
}

/// Variant deserializer for Tls in ClientProxyConfig enum
fn deserialize_tls_variant<'de, D>(deserializer: D) -> Result<TlsClientConfig, D::Error>
where
    D: serde::Deserializer<'de>,
{
    deserialize_tls_client_config(deserializer)
}

#[derive(Debug, Clone, Serialize)]
pub struct ClientRecord<P> {
    #[serde(skip)]
    pub name: Option<String>,
    #[serde(skip)]
    pub control: Option<crate::runtime::control::catalog::MemberOrigin>,
    #[serde(default, skip_serializing_if = "NoneOrOne::is_unspecified")]
    pub bind_interface: NoneOrOne<String>,
    #[serde(
        default = "unspecified_address",
        skip_serializing_if = "NetLocation::is_unspecified"
    )]
    pub address: NetLocation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain_resolver: Option<super::dns::DomainResolverConfig>,
    #[serde(
        default,
        skip_serializing_if = "crate::network::dial_options::DialOptions::is_default"
    )]
    pub dial_options: crate::network::dial_options::DialOptions,
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub tcp_enabled: bool,
    pub protocol: P,
    #[serde(default, skip_serializing_if = "Transport::is_default")]
    pub transport: Transport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_settings: Option<TcpConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quic_settings: Option<ClientQuicConfig>,
}

pub type ClientConfig = ClientRecord<ClientProxyConfig>;

impl<'de> Deserialize<'de> for ClientConfig {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        fn explicit_transport<'de, D: serde::Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Option<Transport>, D::Error> {
            Transport::deserialize(deserializer).map(Some)
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            #[serde(default)]
            name: Option<String>,
            #[serde(default)]
            bind_interface: NoneOrOne<String>,
            #[serde(default = "unspecified_address")]
            address: NetLocation,
            #[serde(default)]
            domain_resolver: Option<super::dns::DomainResolverConfig>,
            #[serde(default)]
            dial_options: crate::network::dial_options::DialOptions,
            #[serde(default = "default_true")]
            tcp_enabled: bool,
            protocol: ClientProxyConfig,
            #[serde(default, deserialize_with = "explicit_transport")]
            transport: Option<Transport>,
            tcp_settings: Option<TcpConfig>,
            quic_settings: Option<ClientQuicConfig>,
        }
        let fields = Fields::deserialize(deserializer)?;
        let transport = fields.transport.unwrap_or_else(|| {
            if fields.protocol.is_tsubasa() {
                Transport::Udp
            } else if fields.protocol.is_native_quic()
                || crate::protocol::ss_plugin::quic::source(&fields.protocol).is_some()
            {
                Transport::Quic
            } else {
                Transport::Tcp
            }
        });
        Ok(Self {
            name: fields.name,
            control: None,
            bind_interface: fields.bind_interface,
            address: fields.address,
            domain_resolver: fields.domain_resolver,
            dial_options: fields.dial_options,
            tcp_enabled: fields.tcp_enabled,
            protocol: fields.protocol,
            transport,
            tcp_settings: fields.tcp_settings,
            quic_settings: fields.quic_settings,
        })
    }
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            name: None,
            control: None,
            bind_interface: NoneOrOne::None,
            address: unspecified_address(),
            domain_resolver: None,
            dial_options: Default::default(),
            tcp_enabled: true,
            protocol: ClientProxyConfig::Direct,
            transport: Transport::default(),
            tcp_settings: None,
            quic_settings: None,
        }
    }
}

impl ClientConfig {
    pub fn validate_quic_key_exchange(&self, initial_hop: bool) -> std::io::Result<()> {
        self.validate_quic_key_exchange_settings(initial_hop, self.protocol.is_direct())?;
        if let ClientProxyConfig::Tuic(settings) = &self.protocol
            && let Some(quic) = &self.quic_settings
        {
            quic.key_exchange_groups
                .validate_zero_rtt(settings.zero_rtt_handshake)?;
        }
        Ok(())
    }
}

impl<P> ClientRecord<P> {
    fn validate_quic_key_exchange_settings(
        &self,
        initial_hop: bool,
        direct: bool,
    ) -> std::io::Result<()> {
        let explicit_groups = self.quic_settings.as_ref().is_some_and(|settings| {
            !settings.key_exchange_groups.is_default() || !settings.options.is_default()
        });
        if explicit_groups && (!initial_hop || direct || self.transport != Transport::Quic) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "QUIC key_exchange_groups/options require a non-direct client at chain hop 0 with transport: quic",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub enum ClientProxyConfig {
    Direct,

    #[serde(alias = "hy2")]
    Hysteria2(super::quic_client::Hysteria2ClientConfig),
    Tuic(super::quic_client::TuicClientConfig),
    Tsubasa(TsubasaClientConfig),
    Http {
        #[serde(default)]
        settings: crate::protocol::http_handler::HttpClientOptions,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        /// When true, resolve hostnames to IP addresses before passing to HTTP CONNECT.
        /// Used when the upstream proxy blocks by hostname.
        #[serde(default, skip_serializing_if = "is_false")]
        resolve_hostname: bool,
        #[serde(default)]
        http_version: HttpVersion,
    },
    #[serde(alias = "socks5")]
    Socks {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(default = "default_true", skip_serializing_if = "is_true")]
        udp_enabled: bool,
    },
    #[serde(
        alias = "ss",
        deserialize_with = "deserialize_shadowsocks_client",
        serialize_with = "serialize_shadowsocks_client"
    )]
    Shadowsocks {
        config: ShadowsocksConfig,
        udp_enabled: bool,
        plugin: Option<crate::protocol::ss_plugin::Config>,
    },

    Vless {
        user_id: String,
        #[serde(
            default,
            skip_serializing_if = "super::vless::VlessEncryptionSetting::is_disabled"
        )]
        encryption: super::vless::VlessEncryptionSetting,
        #[serde(
            default,
            rename = "decryption",
            skip_serializing,
            deserialize_with = "super::vless::reject_client_decryption"
        )]
        _invalid_decryption: (),
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        vision: bool,
        #[serde(default = "default_true", skip_serializing_if = "is_true")]
        udp_enabled: bool,
        /// H2MUX multiplexing configuration
        #[serde(default, skip_serializing_if = "Option::is_none")]
        h2mux: Option<H2MuxConfig>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        packet_encoding: Option<crate::packet_encoding::PacketEncoding>,
    },
    Trojan {
        password: String,
        #[serde(default = "default_true", skip_serializing_if = "is_true")]
        udp_enabled: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        shadowsocks: Option<ShadowsocksConfig>,
        /// H2MUX multiplexing configuration
        #[serde(default, skip_serializing_if = "Option::is_none")]
        h2mux: Option<H2MuxConfig>,
    },
    Reality {
        #[serde(default, skip_serializing_if = "super::tls::is_zero_timeout")]
        handshake_timeout_ms: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fingerprint: Option<super::tls::TlsClientFingerprint>,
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mldsa65_verify: Option<String>,
        public_key: String,
        #[serde(default = "default_reality_client_short_id")]
        short_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sni_hostname: Option<String>,

        /// TLS 1.3 cipher suites to use (optional)
        /// Valid values: "TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"
        /// If empty or not specified, all three cipher suites are offered.
        #[serde(
            alias = "cipher_suite",
            default,
            skip_serializing_if = "NoneOrSome::is_unspecified"
        )]
        cipher_suites: NoneOrSome<crate::protocol::reality::CipherSuite>,

        /// Enable XTLS-Vision protocol for TLS-in-TLS optimization.
        /// When enabled, the inner protocol MUST be VLESS.
        #[serde(default, skip_serializing_if = "is_false")]
        vision: bool,

        protocol: Box<ClientProxyConfig>,
    },

    #[serde(deserialize_with = "deserialize_tls_variant")]
    Tls(TlsClientConfig),
    Vmess {
        cipher: String,
        user_id: String,
        #[serde(default = "default_true", skip_serializing_if = "is_true")]
        udp_enabled: bool,
        /// H2MUX multiplexing configuration
        #[serde(default, skip_serializing_if = "Option::is_none")]
        h2mux: Option<H2MuxConfig>,
        #[serde(default, skip_serializing_if = "is_false")]
        global_padding: bool,
        #[serde(default, skip_serializing_if = "is_false")]
        authenticated_length: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        packet_encoding: Option<crate::packet_encoding::PacketEncoding>,
    },
    #[serde(alias = "ws")]
    Websocket(WebsocketClientConfig),
    #[serde(rename = "stream_transport")]
    StreamTransport(crate::transport::stream_transport::Config<ClientProxyConfig>),
    #[serde(rename = "udp_over_tcp")]
    Uot(crate::transport::uot::client::Config<ClientProxyConfig>),
    Multiplex(MultiplexConfig<ClientProxyConfig>),
    #[serde(alias = "splithttp")]
    Xhttp(super::xhttp::XhttpClientConfig),

    #[serde(alias = "noop")]
    PortForward,
    /// AnyTLS outbound protocol
    Anytls {
        /// Authentication password
        password: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        client_metadata: String,
        /// UDP over TCP support (default: true)
        #[serde(default = "default_true", skip_serializing_if = "is_true")]
        udp_enabled: bool,
        /// Custom padding scheme (optional, uses default if not specified)
        /// Each line is a key=value pair like "stop=8" or "0=30-30"
        #[serde(default, skip_serializing_if = "Option::is_none")]
        padding_scheme: Option<Vec<String>>,
        /// Values <= 5 use the reference default of 30 seconds.
        #[serde(default = "default_anytls_idle_secs")]
        idle_session_check_interval_secs: u32,
        #[serde(default = "default_anytls_idle_secs")]
        idle_session_timeout_secs: u32,
        /// Retention floor, not proactive dialing or a connection limit.
        #[serde(default)]
        min_idle_session: usize,
        #[serde(default, skip_serializing_if = "is_false")]
        disable_reuse: bool,
    },
    /// NaiveProxy client protocol (HTTP/2 CONNECT with padding)
    #[serde(alias = "naive")]
    Naiveproxy {
        #[serde(default)]
        settings: crate::protocol::naiveproxy::options::Options,
        #[serde(default = "default_true", skip_serializing_if = "is_true")]
        udp_enabled: bool,
        /// Username for Basic Auth
        username: String,
        /// Password for Basic Auth
        password: String,
        /// Enable padding protocol (default: true)
        #[serde(default = "default_true", skip_serializing_if = "is_true")]
        padding: bool,
    },
}

fn default_anytls_idle_secs() -> u32 {
    30
}

impl ClientProxyConfig {
    pub fn is_native_quic(&self) -> bool {
        matches!(self, Self::Hysteria2(_) | Self::Tuic(_))
            || matches!(self,Self::Naiveproxy{settings,..} if settings.quic)
    }

    pub fn is_tsubasa(&self) -> bool {
        matches!(self, Self::Tsubasa(_))
    }

    pub fn is_direct(&self) -> bool {
        matches!(self, ClientProxyConfig::Direct)
    }

    /// Returns the protocol name for display/error messages
    pub fn protocol_name(&self) -> &str {
        match self {
            ClientProxyConfig::Direct => "Direct",

            ClientProxyConfig::Hysteria2(_) => "Hysteria2",
            ClientProxyConfig::Tuic(_) => "TUIC",
            ClientProxyConfig::Tsubasa(_) => "Tsubasa",
            ClientProxyConfig::Http { .. } => "HTTP",
            ClientProxyConfig::Socks { .. } => "SOCKS5",
            ClientProxyConfig::Shadowsocks { .. } => "Shadowsocks",

            ClientProxyConfig::Vless { .. } => "VLESS",
            ClientProxyConfig::Trojan { .. } => "Trojan",
            ClientProxyConfig::Reality { .. } => "Reality",
            ClientProxyConfig::Tls(..) => "TLS",

            ClientProxyConfig::Vmess { .. } => "VMess",
            ClientProxyConfig::Websocket(..) => "WebSocket",
            ClientProxyConfig::Uot(..) => "UDP over TCP",
            ClientProxyConfig::Multiplex(..) => "Multiplex",
            ClientProxyConfig::StreamTransport(..) => "HTTP stream transport",
            ClientProxyConfig::Xhttp(..) => "XHTTP",

            ClientProxyConfig::PortForward => "PortForward",
            ClientProxyConfig::Anytls { .. } => "AnyTLS",
            ClientProxyConfig::Naiveproxy { .. } => "NaiveProxy",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn create_test_client_config() -> ClientConfig {
        ClientConfig {
            domain_resolver: None,
            dial_options: Default::default(),
            tcp_enabled: true,
            name: None,
            control: None,
            bind_interface: NoneOrOne::One("eth0".to_string()),
            address: NetLocation::from_ip_addr(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 1080),
            protocol: ClientProxyConfig::Socks {
                username: Some("client_user".to_string()),
                password: Some("client_pass".to_string()),
                udp_enabled: true,
            },
            transport: Transport::Tcp,
            tcp_settings: None,
            quic_settings: None,
        }
    }

    #[test]
    fn test_client_config_serialization() {
        let original = create_test_client_config();
        let yaml_str = serde_yaml::to_string(&original).expect("Failed to serialize");
        println!("Client config YAML:\n{yaml_str}");
        let deserialized: ClientConfig =
            serde_yaml::from_str(&yaml_str).expect("Failed to deserialize");
        assert!(matches!(
            deserialized.protocol,
            ClientProxyConfig::Socks { .. }
        ));
    }

    #[test]
    fn test_rejects_unknown_field_in_vmess_client() {
        // Test ClientProxyConfig::Vmess directly
        let yaml = r#"
type: vmess
cipher: aes-128-gcm
user_id: "b0e80a62-8a51-47f0-91f1-f0f7faf8d9d4"
unknown_option: true
"#;
        let result: Result<ClientProxyConfig, _> = serde_yaml::from_str(yaml);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("unknown field `unknown_option`"),
            "Error should mention unknown field: {err}"
        );
    }

    #[test]
    fn test_rejects_unknown_field_in_tls_client_config() {
        // Test ClientProxyConfig::Tls directly
        let yaml = r#"
type: tls
verify: true
wrong_field: "oops"
protocol:
  type: socks
"#;
        let result: Result<ClientProxyConfig, _> = serde_yaml::from_str(yaml);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("unknown field `wrong_field`"),
            "Error should mention unknown field: {err}"
        );
    }

    #[test]
    fn test_rejects_unknown_field_in_client_config() {
        // Test ClientConfig directly
        let yaml = r#"
address: "127.0.0.1:9090"
protocol:
  type: socks
invalid_client_field: "bad"
"#;
        let result: Result<ClientConfig, _> = serde_yaml::from_str(yaml);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("unknown field `invalid_client_field`"),
            "Error should mention unknown field: {err}"
        );
    }

    #[test]
    fn test_client_proxy_config_direct() {
        let yaml = r#"
type: direct
"#;
        let result: Result<ClientProxyConfig, _> = serde_yaml::from_str(yaml);
        assert!(result.is_ok());
        assert!(result.unwrap().is_direct());
    }

    #[test]
    fn test_client_proxy_config_socks() {
        let yaml = r#"
type: socks
username: "user"
password: "pass"
"#;
        let result: Result<ClientProxyConfig, _> = serde_yaml::from_str(yaml);
        assert!(result.is_ok());
        assert!(matches!(result.unwrap(), ClientProxyConfig::Socks { .. }));
    }

    #[test]
    fn test_client_proxy_config_http() {
        let yaml = r#"
type: http
"#;
        let result: Result<ClientProxyConfig, _> = serde_yaml::from_str(yaml);
        assert!(result.is_ok());
        assert!(matches!(result.unwrap(), ClientProxyConfig::Http { .. }));
    }

    #[test]
    fn test_websocket_client_config() {
        let yaml = r#"
type: websocket
matching_path: "/ws"
protocol:
  type: direct
"#;
        let result: Result<ClientProxyConfig, _> = serde_yaml::from_str(yaml);
        assert!(result.is_ok());
        assert!(matches!(result.unwrap(), ClientProxyConfig::Websocket(_)));
    }
}
