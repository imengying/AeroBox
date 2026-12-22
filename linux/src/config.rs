use crate::model::Settings;
use anyhow::Result;

pub use aerobox_config::DnsServerSpec;

/// Parse UDP/TCP/TLS/HTTPS/QUIC/H3 DNS endpoints via the shared `aerobox-config` parser.
pub fn parse_dns_server(value: &str) -> Result<DnsServerSpec> {
    aerobox_config::parse_dns_server(value).map_err(anyhow::Error::from)
}

pub fn validate_dns_settings(settings: &Settings) -> Result<()> {
    parse_dns_server(&settings.direct_dns)?;
    parse_dns_server(&settings.remote_dns)?;
    Ok(())
}
