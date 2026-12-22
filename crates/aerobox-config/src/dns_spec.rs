//! Strict parser and normalizer for DNS upstream endpoints shared by Linux and Android.
use crate::{Result, error};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsServerSpec {
    pub kind: String,
    pub server: String,
    pub port: u16,
    pub path: Option<String>,
}

/// Parse UDP/TCP/TLS/HTTPS/QUIC/H3 DNS endpoints.
/// A bootstrap resolver is added to hostname-based endpoints by the caller.
pub fn parse_dns_server(value: &str) -> Result<DnsServerSpec> {
    let value = value.trim();
    if value.is_empty() {
        return Err(error("$.dns", "DNS 地址不能为空"));
    }
    if value.chars().any(char::is_whitespace) {
        return Err(error("$.dns", "DNS 地址不能包含空白字符"));
    }
    let (kind, raw) = match value.split_once("://") {
        Some((scheme, rest)) => (scheme.to_ascii_lowercase(), rest),
        None => ("udp".to_owned(), value),
    };
    if !matches!(
        kind.as_str(),
        "udp" | "tcp" | "tls" | "https" | "quic" | "h3"
    ) {
        return Err(error(
            "$.dns",
            "DNS 仅支持 UDP、TCP、TLS、HTTPS、QUIC 或 H3",
        ));
    }
    if raw.is_empty() {
        return Err(error("$.dns", "DNS 缺少主机名"));
    }
    if raw.contains(['@', '?', '#']) {
        return Err(error("$.dns", "DNS 不能包含凭据、查询参数或片段"));
    }
    let default_port = match kind.as_str() {
        "https" | "h3" => 443,
        "tls" | "quic" => 853,
        _ => 53,
    };
    let (authority, path) = if matches!(kind.as_str(), "https" | "h3") {
        match raw.find('/') {
            Some(index) => {
                let path = &raw[index..];
                (
                    &raw[..index],
                    Some(if path.is_empty() {
                        "/dns-query".to_owned()
                    } else {
                        path.to_owned()
                    }),
                )
            }
            None => (raw, Some("/dns-query".to_owned())),
        }
    } else {
        if raw.contains('/') {
            return Err(error("$.dns", "DNS 地址只能包含主机名和可选端口"));
        }
        (raw, None)
    };
    let (server, port) = parse_authority(authority, default_port)?;
    Ok(DnsServerSpec {
        kind,
        server,
        port,
        path,
    })
}

/// Normalize a remote DNS endpoint (defaults to Cloudflare DoH when blank) and
/// map well-known encrypted DNS public IPs to their TLS certificate hostnames.
pub fn normalize_remote_dns(value: &str) -> Result<DnsServerSpec> {
    let trimmed = value.trim();
    let effective = if trimmed.is_empty() {
        "https://cloudflare-dns.com/dns-query"
    } else {
        trimmed
    };
    let mut spec = parse_dns_server(effective)?;
    if matches!(spec.kind.as_str(), "https" | "h3" | "tls" | "quic")
        && let Some(mapped) = known_encrypted_dns_host(&spec.server)
    {
        spec.server = mapped.to_owned();
    }
    Ok(spec)
}

/// Normalize a direct DNS endpoint (defaults to AliDNS DoH when blank) without
/// rewriting explicit IP literals.
pub fn normalize_direct_dns(value: &str) -> Result<DnsServerSpec> {
    let trimmed = value.trim();
    let effective = if trimmed.is_empty() {
        "https://dns.alidns.com/dns-query"
    } else {
        trimmed
    };
    parse_dns_server(effective)
}

fn parse_authority(authority: &str, default_port: u16) -> Result<(String, u16)> {
    if authority.is_empty() {
        return Err(error("$.dns", "DNS 缺少主机名"));
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((host, after)) = rest.split_once(']') else {
            return Err(error("$.dns", "DNS 主机名或 IP 地址无效"));
        };
        let ip: Ipv6Addr = host
            .parse()
            .map_err(|_| error("$.dns", "DNS 主机名或 IP 地址无效"))?;
        let port = if after.is_empty() {
            default_port
        } else if let Some(port_text) = after.strip_prefix(':') {
            parse_port(port_text)?
        } else {
            return Err(error("$.dns", "DNS 地址无效"));
        };
        return Ok((ip.to_string(), port));
    }
    if authority.contains(['[', ']']) {
        return Err(error("$.dns", "DNS 主机名或 IP 地址无效"));
    }
    // Unbracketed IPv6 literal has 2+ colons and no explicit port.
    if authority.matches(':').count() >= 2 {
        let ip: Ipv6Addr = authority
            .parse()
            .map_err(|_| error("$.dns", "DNS 主机名或 IP 地址无效"))?;
        return Ok((ip.to_string(), default_port));
    }
    let (host, port) = match authority.split_once(':') {
        Some((host, port_text)) => (host, parse_port(port_text)?),
        None => (authority, default_port),
    };
    let server = validate_host_or_ipv4(host)?;
    Ok((server, port))
}

fn parse_port(text: &str) -> Result<u16> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(error("$.dns", "DNS 端口须在 1 到 65535 之间"));
    }
    let port: u16 = text
        .parse()
        .map_err(|_| error("$.dns", "DNS 端口须在 1 到 65535 之间"))?;
    if port == 0 {
        return Err(error("$.dns", "DNS 端口须在 1 到 65535 之间"));
    }
    Ok(port)
}

fn validate_host_or_ipv4(host: &str) -> Result<String> {
    if host.is_empty() {
        return Err(error("$.dns", "DNS 缺少主机名"));
    }
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Ok(ip.to_string());
    }
    if host.parse::<IpAddr>().is_ok() {
        return Err(error("$.dns", "DNS 主机名或 IP 地址无效"));
    }
    // Reject invalid dotted-decimal forms like "999.1.1.1".
    if host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return Err(error("$.dns", "DNS 主机名或 IP 地址无效"));
    }
    if host.len() > 253
        || !host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
    {
        return Err(error("$.dns", "DNS 主机名或 IP 地址无效"));
    }
    Ok(host.to_owned())
}

fn known_encrypted_dns_host(host: &str) -> Option<&'static str> {
    match host.to_ascii_lowercase().as_str() {
        "8.8.8.8" | "8.8.4.4" | "dns.google" => Some("dns.google"),
        "1.1.1.1" | "1.0.0.1" | "cloudflare-dns.com" | "one.one.one.one" => {
            Some("cloudflare-dns.com")
        }
        "9.9.9.9" | "149.112.112.112" | "dns.quad9.net" => Some("dns.quad9.net"),
        "223.5.5.5" | "223.6.6.6" | "dns.alidns.com" => Some("dns.alidns.com"),
        "119.29.29.29" | "182.254.116.116" | "doh.pub" => Some("doh.pub"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_supported_dns_endpoints() {
        let cases = [
            ("1.1.1.1", "udp", "1.1.1.1", 53, None),
            (
                "resolver.example:5353",
                "udp",
                "resolver.example",
                5353,
                None,
            ),
            ("2001:db8::53", "udp", "2001:db8::53", 53, None),
            ("[2001:db8::53]:5353", "udp", "2001:db8::53", 5353, None),
            ("udp://1.1.1.1:5353", "udp", "1.1.1.1", 5353, None),
            (
                "tcp://[2001:db8::53]:5353",
                "tcp",
                "2001:db8::53",
                5353,
                None,
            ),
            (
                "tls://resolver.example",
                "tls",
                "resolver.example",
                853,
                None,
            ),
            (
                "quic://resolver.example:8853",
                "quic",
                "resolver.example",
                8853,
                None,
            ),
            (
                "h3://resolver.example:8443/custom-dns",
                "h3",
                "resolver.example",
                8443,
                Some("/custom-dns"),
            ),
            (
                "https://resolver.example:8443/custom-dns",
                "https",
                "resolver.example",
                8443,
                Some("/custom-dns"),
            ),
            (
                "https://resolver.example",
                "https",
                "resolver.example",
                443,
                Some("/dns-query"),
            ),
            (
                "h3://resolver.example",
                "h3",
                "resolver.example",
                443,
                Some("/dns-query"),
            ),
        ];
        for (input, kind, server, port, path) in cases {
            let spec = parse_dns_server(input).unwrap_or_else(|e| panic!("{input}: {e}"));
            assert_eq!(spec.kind, kind, "{input}");
            assert_eq!(spec.server, server, "{input}");
            assert_eq!(spec.port, port, "{input}");
            assert_eq!(spec.path.as_deref(), path, "{input}");
        }
    }

    #[test]
    fn rejects_malformed_dns_endpoints() {
        for invalid in [
            "",
            "invalid://dns",
            "http://resolver.example/dns-query",
            "udp://1.1.1.1/path",
            "udp://user@1.1.1.1",
            "https://user@1.1.1.1/dns-query",
            "1.1.1.1#fragment",
            "1.1.1.1:0",
            "1.1.1.1:-1",
            "1.1.1.1:65536",
            "1.1.1.1:abc",
            "1.1.1.1:",
            "https://1.1.1.1:0/dns-query",
            "https://1.1.1.1:abc/dns-query",
            "https://",
            "udp://999.1.1.1",
            "2001:::53",
            "[2001:db8::53]:0",
            "resolver name",
            "[ipv4]",
            "[ipv6]",
        ] {
            assert!(parse_dns_server(invalid).is_err(), "accepted {invalid}");
        }
        assert!(
            parse_dns_server("udp://127.0.0.1:0")
                .unwrap_err()
                .to_string()
                .contains("DNS 端口")
        );
    }

    #[test]
    fn normalizes_known_encrypted_remote_dns_without_rewriting_direct_dns() {
        let remote = normalize_remote_dns("https://1.1.1.1/dns-query").unwrap();
        assert_eq!(remote.server, "cloudflare-dns.com");
        assert_eq!(remote.port, 443);
        let direct = normalize_direct_dns("udp://223.5.5.5:5353").unwrap();
        assert_eq!(direct.server, "223.5.5.5");
        assert_eq!(direct.port, 5353);
    }
}
