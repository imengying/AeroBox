//! Protocol-specific client configuration records: H2Mux/Multiplex, Tsubasa, HTTP version,
//! TLS wrapper, and WebSocket wrapper configs.

use serde::{Deserialize, Serialize};

use crate::h2mux::{H2MuxOptions, MuxProtocol};
use crate::option_util::{NoneOrOne, NoneOrSome};

use super::ClientProxyConfig;
use crate::config::types::common::{default_true, is_false, is_true};
use crate::config::types::server::WebsocketPingType;
use crate::config::types::tls::{TlsClientOptions, TlsKeyExchangeGroups};

/// Configuration for h2mux (HTTP/2 multiplexing) on protocols that support it.
///
/// H2MUX multiplexes multiple proxy streams over a single HTTP/2 connection,
/// reducing connection overhead and improving performance for many concurrent streams.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct H2MuxConfig {
    #[serde(default)]
    pub protocol: MuxProtocol,
    /// Maximum number of connections to maintain
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_connections: Option<u32>,

    /// Minimum number of streams before opening a new connection
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_streams: Option<u32>,

    /// Stream threshold for opening another connection; 0 leaves it unspecified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_streams: Option<u32>,

    /// Enable padding for traffic obfuscation
    #[serde(default, skip_serializing_if = "is_false")]
    pub padding: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub brutal: Option<crate::h2mux::brutal::BrutalConfig>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MultiplexConfig<P> {
    pub settings: H2MuxConfig,
    pub protocol: Box<P>,
}

impl<P> MultiplexConfig<P> {
    pub fn validate(&self) -> std::io::Result<()> {
        self.settings.validate()
    }
    pub(crate) fn map<T>(self, f: impl FnOnce(P) -> T) -> MultiplexConfig<T> {
        MultiplexConfig {
            settings: self.settings,
            protocol: Box::new(f(*self.protocol)),
        }
    }
}

impl H2MuxConfig {
    pub fn validate(&self) -> std::io::Result<()> {
        if let Some(brutal) = &self.brutal {
            brutal.rates()?;
        }
        if self.max_connections.is_some_and(|n| n > 64)
            || self.max_streams.is_some_and(|n| n > 128)
            || self.min_streams.is_some_and(|n| n > 128)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "multiplex limits: at most 64 connections and 128 streams per connection",
            ));
        }
        if self.max_streams.is_some_and(|n| n > 0)
            && (self.max_connections.is_some_and(|n| n > 0)
                || self.min_streams.is_some_and(|n| n > 0))
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "multiplex max_streams conflicts with max_connections and min_streams",
            ));
        }
        Ok(())
    }

    /// Converts this config to H2MuxOptions for the client handler.
    pub fn to_options(&self) -> H2MuxOptions {
        H2MuxOptions {
            protocol: self.protocol,
            max_connections: self.max_connections.unwrap_or(0),
            min_streams: self.min_streams.unwrap_or(0),
            max_streams: self.max_streams.unwrap_or(0),
            padding: self.padding,
            brutal: self.brutal.clone(),
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TsubasaObfsMode {
    Plain,
    #[default]
    Tls,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TsubasaLookMode {
    #[default]
    None,
    Quic,
}

impl TsubasaLookMode {
    pub fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }
}

fn default_tsubasa_paths() -> u8 {
    1
}

fn is_one_u8(v: &u8) -> bool {
    *v == 1
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TsubasaClientConfig {
    pub password: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub obfs: bool,
    #[serde(default)]
    pub obfs_mode: TsubasaObfsMode,
    #[serde(default, skip_serializing_if = "TsubasaLookMode::is_none")]
    pub look: TsubasaLookMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub fec: bool,
    #[serde(default = "default_tsubasa_paths", skip_serializing_if = "is_one_u8")]
    pub paths: u8,
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub pq: bool,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub hop_secs: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub also: Vec<String>,
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub udp_enabled: bool,
}

impl TsubasaClientConfig {
    pub fn validate(&self) -> std::io::Result<()> {
        if self.password.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Tsubasa password must not be empty",
            ));
        }
        if !(1..=16).contains(&self.paths) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Tsubasa paths must be in 1..=16",
            ));
        }
        if self.look == TsubasaLookMode::Quic {
            if self.obfs {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Tsubasa look: quic cannot be combined with obfs: true",
                ));
            }
            if !self.pq {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Tsubasa look: quic requires pq: true",
                ));
            }
        } else if self.sni.as_deref().is_some_and(|s| !s.trim().is_empty()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Tsubasa sni requires look: quic",
            ));
        }
        if self.hop_secs > 0 && !(30..=86_400).contains(&self.hop_secs) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Tsubasa hop_secs must be 0 or in 30..=86400",
            ));
        }
        for entry in &self.also {
            let trimmed = entry.trim();
            let ok = trimmed.parse::<std::net::IpAddr>().is_ok()
                || trimmed
                    .parse::<std::net::SocketAddr>()
                    .is_ok_and(|a| a.port() != 0);
            if !ok {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("Tsubasa also entry must be IP or IP:port: {entry}"),
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum HttpVersion {
    #[default]
    H1,
    H2,
}

#[derive(Debug, Clone, Serialize)]
pub struct TlsClientRecord<P> {
    #[serde(
        default,
        skip_serializing_if = "crate::tls_fragment::TlsFragmentOptions::is_default"
    )]
    pub fragmentation: crate::tls_fragment::TlsFragmentOptions,
    #[serde(default, skip_serializing_if = "TlsClientOptions::is_default")]
    pub options: TlsClientOptions,
    #[serde(default, skip_serializing_if = "TlsKeyExchangeGroups::is_default")]
    pub key_exchange_groups: TlsKeyExchangeGroups,
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub verify: bool,
    #[serde(default, skip_serializing_if = "NoneOrSome::is_unspecified")]
    pub server_fingerprints: NoneOrSome<String>,
    #[serde(default, skip_serializing_if = "NoneOrOne::is_unspecified")]
    pub sni_hostname: NoneOrOne<String>,
    #[serde(
        alias = "alpn_protocol",
        default,
        skip_serializing_if = "NoneOrSome::is_unspecified"
    )]
    pub alpn_protocols: NoneOrSome<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_buffer_size: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<String>,

    /// Enable XTLS-Vision protocol for TLS-in-TLS optimization.
    /// When enabled, the inner protocol MUST be VLESS.
    /// Requires TLS 1.3.
    #[serde(default, skip_serializing_if = "is_false")]
    pub vision: bool,

    pub protocol: Box<P>,
}

pub type TlsClientConfig = TlsClientRecord<ClientProxyConfig>;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct WebsocketClientRecord<P> {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matching_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matching_headers: Option<crate::naiveproxy::options::Headers>,
    #[serde(default, skip_serializing_if = "crate::websocket::is_zero")]
    pub max_early_data: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub early_data_header_name: Option<String>,
    #[serde(default, skip_serializing_if = "WebsocketPingType::is_default")]
    pub ping_type: WebsocketPingType,
    pub protocol: Box<P>,
}

pub type WebsocketClientConfig = WebsocketClientRecord<ClientProxyConfig>;
