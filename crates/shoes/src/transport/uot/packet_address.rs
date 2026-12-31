//! sing UoT and h2mux packet addresses differ only in the address type byte.
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::address::{Address, NetLocation};

pub(crate) struct AddressCodec {
    name: &'static str,
    ipv4: u8,
    ipv6: u8,
    domain: u8,
}

pub(crate) const UOT: AddressCodec = AddressCodec {
    name: "UoT",
    ipv4: 0,
    ipv6: 1,
    domain: 2,
};

pub(super) const SOCKS: AddressCodec = AddressCodec {
    name: "SOCKS packet",
    ipv4: 1,
    ipv6: 4,
    domain: 3,
};

impl AddressCodec {
    /// Return the address and byte count, or None for an incomplete frame.
    pub(super) fn parse(&self, data: &[u8]) -> std::io::Result<Option<(NetLocation, usize)>> {
        if data.is_empty() {
            return Ok(None);
        }

        match data[0] {
            atyp if atyp == self.ipv4 => {
                // ATYP(1) + IPv4(4) + Port(2) = 7 bytes
                if data.len() < 7 {
                    return Ok(None);
                }
                let ip = Ipv4Addr::new(data[1], data[2], data[3], data[4]);
                let port = u16::from_be_bytes([data[5], data[6]]);
                Ok(Some((NetLocation::new(Address::Ipv4(ip), port), 7)))
            }
            atyp if atyp == self.ipv6 => {
                // ATYP(1) + IPv6(16) + Port(2) = 19 bytes
                if data.len() < 19 {
                    return Ok(None);
                }
                let ip_bytes: [u8; 16] = data[1..17].try_into().unwrap();
                let ip = Ipv6Addr::from(ip_bytes);
                let port = u16::from_be_bytes([data[17], data[18]]);
                Ok(Some((NetLocation::new(Address::Ipv6(ip), port), 19)))
            }
            atyp if atyp == self.domain => {
                // ATYP(1) + DomainLen(1) + Domain(variable) + Port(2)
                if data.len() < 2 {
                    return Ok(None);
                }
                let domain_len = data[1] as usize;
                let total_len = 1 + 1 + domain_len + 2; // ATYP + len + domain + port
                if data.len() < total_len {
                    return Ok(None);
                }
                let domain = std::str::from_utf8(&data[2..2 + domain_len])
                    .map_err(|e| std::io::Error::other(format!("invalid domain: {e}")))?;
                let port = u16::from_be_bytes([data[2 + domain_len], data[3 + domain_len]]);
                Ok(Some((
                    NetLocation::new(Address::Hostname(domain.to_string()), port),
                    total_len,
                )))
            }
            atyp => Err(std::io::Error::other(format!(
                "unknown {} ATYP: {atyp}",
                self.name
            ))),
        }
    }

    /// Write a packet address, including hostname reply identities.
    #[inline]
    pub(crate) fn write(&self, buf: &mut [u8], addr: &NetLocation) -> std::io::Result<usize> {
        let len = match addr.address() {
            Address::Ipv4(_) => 7,
            Address::Ipv6(_) => 19,
            Address::Hostname(name) if !name.is_empty() && name.len() <= 255 => 4 + name.len(),
            Address::Hostname(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "invalid packet hostname length",
                ));
            }
        };
        if buf.len() < len {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "packet address buffer too short",
            ));
        }
        match addr.address() {
            Address::Ipv4(ip) => {
                buf[0] = self.ipv4;
                buf[1..5].copy_from_slice(&ip.octets());
            }
            Address::Ipv6(ip) => {
                buf[0] = self.ipv6;
                buf[1..17].copy_from_slice(&ip.octets());
            }
            Address::Hostname(name) => {
                buf[0] = self.domain;
                buf[1] = name.len() as u8;
                buf[2..len - 2].copy_from_slice(name.as_bytes());
            }
        }
        buf[len - 2..len].copy_from_slice(&addr.port().to_be_bytes());
        Ok(len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_addresses_match_wire_format_and_wait_for_complete_frames() {
        for (codec, ipv4, ipv6, domain) in [(&UOT, 0, 1, 2), (&SOCKS, 1, 4, 3)] {
            for (address, expected) in [
                (
                    Address::Ipv4(Ipv4Addr::new(192, 168, 1, 1)),
                    vec![ipv4, 192, 168, 1, 1],
                ),
                (
                    Address::Ipv6(Ipv6Addr::LOCALHOST),
                    vec![ipv6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                ),
                (
                    Address::Hostname("example.com".into()),
                    [&[domain, 11][..], b"example.com"].concat(),
                ),
            ] {
                let location = NetLocation::new(address, 443);
                let mut wire = expected;
                wire.extend_from_slice(&[0x01, 0xbb]);
                let len = wire.len();
                let mut bytes = vec![0; len];
                assert_eq!(codec.write(&mut bytes, &location).unwrap(), len);
                assert_eq!(bytes, wire);
                assert!(codec.write(&mut bytes[..len - 1], &location).is_err());
                for end in 0..len {
                    assert!(codec.parse(&wire[..end]).unwrap().is_none());
                }
                wire.extend_from_slice(b"payload");
                assert_eq!(codec.parse(&wire).unwrap(), Some((location, len)));
            }
        }
    }

    #[test]
    fn invalid_hostnames_and_unknown_address_types_are_rejected() {
        for (codec, domain, invalid) in [(&UOT, 2, [3, 4, 255]), (&SOCKS, 3, [0, 2, 255])] {
            for atyp in invalid {
                assert!(codec.parse(&[atyp]).is_err());
            }
            assert!(codec.parse(&[domain, 1, 255, 0, 53]).is_err());
            for name in [String::new(), "x".repeat(256)] {
                let location = NetLocation::new(Address::Hostname(name), 53);
                assert!(codec.write(&mut [0; 300], &location).is_err());
            }
        }
    }
}
