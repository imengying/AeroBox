//! Protocol-specific client configuration records: H2Mux/Multiplex, HTTP version,
//! TLS wrapper, and WebSocket wrapper configs.

pub use aerobox_config::tsubasa::{TsubasaClientConfig, TsubasaLookMode, TsubasaObfsMode};
use serde::{Deserialize, Serialize};

use crate::option_util::{NoneOrOne, NoneOrSome};
use crate::transport::h2mux::{H2MuxOptions, MuxProtocol};

use super::ClientProxyConfig;
use crate::config::types::common::{is_false, is_true};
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
    pub brutal: Option<crate::transport::h2mux::brutal::BrutalConfig>,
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
pub enum HttpVersion {
    #[default]
    H1,
    H2,
}

#[derive(Debug, Clone, Serialize)]
pub struct TlsClientRecord<P> {
    #[serde(
        default,
        skip_serializing_if = "crate::transport::tls_fragment::TlsFragmentOptions::is_default"
    )]
    pub fragmentation: crate::transport::tls_fragment::TlsFragmentOptions,
    #[serde(default, skip_serializing_if = "TlsClientOptions::is_default")]
    pub options: TlsClientOptions,
    #[serde(default, skip_serializing_if = "TlsKeyExchangeGroups::is_default")]
    pub key_exchange_groups: TlsKeyExchangeGroups,
    #[serde(skip_serializing_if = "is_true")]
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
    pub matching_headers: Option<crate::protocol::naiveproxy::options::Headers>,
    #[serde(default, skip_serializing_if = "crate::transport::websocket::is_zero")]
    pub max_early_data: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub early_data_header_name: Option<String>,
    #[serde(default, skip_serializing_if = "WebsocketPingType::is_default")]
    pub ping_type: WebsocketPingType,
    pub protocol: Box<P>,
}

pub type WebsocketClientConfig = WebsocketClientRecord<ClientProxyConfig>;
