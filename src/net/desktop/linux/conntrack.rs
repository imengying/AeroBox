//! Retire only this session's IPv6 link-local DNS DNAT bindings. Keeping a
//! stale UDP binding after its listener closes breaks DNS on stop/restart.
use std::{
    io,
    net::Ipv6Addr,
    os::fd::AsRawFd,
    time::{Duration, Instant},
};

use socket2::{Domain, Protocol, Socket, Type};

const SUBSYSTEM: u16 = 1 << 8;
const TUPLE_ORIGINAL: u16 = 1;
const STATUS: u16 = 3;
const MARK: u16 = 8;
const ID: u16 = 12;
const ZONE: u16 = 18;
const MARK_MASK: u16 = 21;
const DEADLINE: Duration = Duration::from_secs(10);

pub(crate) async fn clear_dns(mark: u32, mask: u32) -> io::Result<()> {
    if mark == 0 || mask == 0 || mark & !mask != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid DNS connection ownership mark",
        ));
    }
    tokio::task::spawn_blocking(move || clear(mark, mask))
        .await
        .map_err(io::Error::other)?
}

fn attributes(mut bytes: &[u8]) -> io::Result<Vec<(u16, &[u8])>> {
    let mut result = Vec::new();
    while !bytes.is_empty() {
        if bytes.len() < 4 {
            return Err(invalid("short conntrack attribute"));
        }
        let length = u16::from_ne_bytes(bytes[..2].try_into().unwrap()) as usize;
        if length < 4 || length > bytes.len() {
            return Err(invalid("invalid conntrack attribute length"));
        }
        let kind = u16::from_ne_bytes(bytes[2..4].try_into().unwrap()) & 0x3fff;
        result.push((kind, &bytes[4..length]));
        let aligned = (length + 3) & !3;
        if aligned > bytes.len() {
            return Err(invalid("missing conntrack attribute padding"));
        }
        bytes = &bytes[aligned..];
    }
    Ok(result)
}

fn attribute(output: &mut Vec<u8>, kind: u16, data: &[u8]) {
    output.extend_from_slice(&((data.len() + 4) as u16).to_ne_bytes());
    output.extend_from_slice(&kind.to_ne_bytes());
    output.extend_from_slice(data);
    output.resize((output.len() + 3) & !3, 0);
}

fn value<'a>(attributes: &[(u16, &'a [u8])], kind: u16) -> Option<&'a [u8]> {
    attributes
        .iter()
        .find_map(|(found, bytes)| (*found == kind).then_some(*bytes))
}

fn number(attributes: &[(u16, &[u8])], kind: u16) -> Option<u32> {
    value(attributes, kind)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u32::from_be_bytes)
}

fn owned_dns(bytes: &[u8], mark: u32, mask: u32) -> io::Result<Option<Vec<u8>>> {
    if bytes.len() < 4 || bytes[0] != libc::AF_INET6 as u8 {
        return Ok(None);
    }
    let attrs = attributes(&bytes[4..])?;
    if number(&attrs, MARK).is_none_or(|actual| actual & mask != mark)
        || number(&attrs, STATUS).is_none_or(|status| status & 32 == 0)
    {
        return Ok(None);
    }
    let Some(tuple) = value(&attrs, TUPLE_ORIGINAL) else {
        return Ok(None);
    };
    let fields = attributes(tuple)?;
    let (Some(ip), Some(protocol)) = (value(&fields, 1), value(&fields, 2)) else {
        return Ok(None);
    };
    let addresses = attributes(ip)?;
    let Some(destination) = value(&addresses, 4)
        .and_then(|bytes| <[u8; 16]>::try_from(bytes).ok())
        .map(Ipv6Addr::from)
    else {
        return Ok(None);
    };
    let protocol = attributes(protocol)?;
    if !destination.is_unicast_link_local()
        || !matches!(value(&protocol, 1), Some([6] | [17]))
        || value(&protocol, 3) != Some(53u16.to_be_bytes().as_slice())
    {
        return Ok(None);
    }
    // CTA_ID guards against a tuple being removed and reused between dump and
    // delete. The full original tuple and zone uniquely identify this flow.
    let Some(id) = value(&attrs, ID).filter(|id| id.len() == 4) else {
        return Err(invalid("conntrack entry has no identity"));
    };
    let mut request = bytes[..4].to_vec();
    attribute(&mut request, TUPLE_ORIGINAL | 0x8000, tuple);
    attribute(&mut request, ID, id);
    if let Some(zone) = value(&attrs, ZONE) {
        attribute(&mut request, ZONE, zone);
    }
    Ok(Some(request))
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

struct Netlink {
    socket: Socket,
    buffer: Vec<u8>,
    deadline: Instant,
    sequence: u32,
}

impl Netlink {
    fn new() -> io::Result<Self> {
        let socket = Socket::new(
            Domain::from(libc::AF_NETLINK),
            Type::from(libc::SOCK_RAW),
            Some(Protocol::from(libc::NETLINK_NETFILTER)),
        )?;
        let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        kernel.nl_family = libc::AF_NETLINK as u16;
        if unsafe {
            libc::connect(
                socket.as_raw_fd(),
                (&kernel as *const libc::sockaddr_nl).cast(),
                std::mem::size_of_val(&kernel) as u32,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            socket,
            buffer: vec![0; 256 * 1024],
            deadline: Instant::now() + DEADLINE,
            sequence: 0,
        })
    }

    fn exchange(
        &mut self,
        operation: u16,
        flags: u16,
        payload: &[u8],
        mut entry: impl FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        self.sequence += 1;
        let mut packet = Vec::with_capacity(16 + payload.len());
        packet.extend_from_slice(&((16 + payload.len()) as u32).to_ne_bytes());
        packet.extend_from_slice(&(SUBSYSTEM | operation).to_ne_bytes());
        packet.extend_from_slice(&flags.to_ne_bytes());
        packet.extend_from_slice(&self.sequence.to_ne_bytes());
        packet.extend_from_slice(&0u32.to_ne_bytes());
        packet.extend_from_slice(payload);
        let remaining = self
            .deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))?;
        self.socket.set_write_timeout(Some(remaining))?;
        self.socket.send(&packet)?;
        let buffer = &mut self.buffer;
        loop {
            let remaining = self
                .deadline
                .checked_duration_since(Instant::now())
                .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))?;
            self.socket.set_read_timeout(Some(remaining))?;
            let length = unsafe {
                libc::recv(
                    self.socket.as_raw_fd(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                    libc::MSG_TRUNC,
                )
            };
            if length < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if length == 0 || length as usize > buffer.len() {
                return Err(invalid("truncated conntrack message"));
            }
            let mut bytes = &buffer[..length as usize];
            while !bytes.is_empty() {
                if bytes.len() < 16 {
                    return Err(invalid("short conntrack header"));
                }
                let length = u32::from_ne_bytes(bytes[..4].try_into().unwrap()) as usize;
                if length < 16 || length > bytes.len() {
                    return Err(invalid("invalid conntrack message length"));
                }
                let kind = u16::from_ne_bytes(bytes[4..6].try_into().unwrap());
                let sequence = u32::from_ne_bytes(bytes[8..12].try_into().unwrap());
                if sequence != self.sequence {
                    return Err(invalid("unexpected conntrack response sequence"));
                }
                let payload = &bytes[16..length];
                match kind {
                    2 | 3 => {
                        let code = payload
                            .get(..4)
                            .map(|bytes| i32::from_ne_bytes(bytes.try_into().unwrap()))
                            .unwrap_or(0);
                        if code != 0 {
                            return Err(io::Error::from_raw_os_error(-code));
                        }
                        if u16::from_ne_bytes(bytes[6..8].try_into().unwrap()) & 0x10 != 0 {
                            return Err(io::Error::other("conntrack dump interrupted"));
                        }
                        return Ok(());
                    }
                    0x100 => entry(payload)?,
                    _ => return Err(invalid("unexpected conntrack response type")),
                }
                let aligned = (length + 3) & !3;
                if aligned > bytes.len() {
                    return Err(invalid("missing conntrack message padding"));
                }
                bytes = &bytes[aligned..];
            }
        }
    }
}

fn clear(mark: u32, mask: u32) -> io::Result<()> {
    let mut socket = Netlink::new()?;
    let mut filter = vec![libc::AF_INET6 as u8, 0, 0, 0];
    attribute(&mut filter, MARK, &mark.to_be_bytes());
    attribute(&mut filter, MARK_MASK, &mask.to_be_bytes());
    let mut pending = Vec::new();
    socket.exchange(1, 1 | 0x300, &filter, |entry| {
        if let Some(request) = owned_dns(entry, mark, mask)? {
            if pending.len() >= 65536 {
                return Err(io::Error::other("too many owned DNS conntrack entries"));
            }
            pending.push(request);
        }
        Ok(())
    })?;
    for entry in pending {
        match socket.exchange(2, 1 | 4, &entry, |_| {
            Err(invalid("unexpected conntrack delete response"))
        }) {
            Err(error) if error.raw_os_error() == Some(libc::ENOENT) => {}
            result => result?,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(mark: u32, status: u32, destination: &str, port: u16) -> Vec<u8> {
        let mut ip = Vec::new();
        attribute(&mut ip, 3, &"fe80::2".parse::<Ipv6Addr>().unwrap().octets());
        attribute(
            &mut ip,
            4,
            &destination.parse::<Ipv6Addr>().unwrap().octets(),
        );
        let mut proto = Vec::new();
        attribute(&mut proto, 1, &[17]);
        attribute(&mut proto, 2, &12345u16.to_be_bytes());
        attribute(&mut proto, 3, &port.to_be_bytes());
        let mut tuple = Vec::new();
        attribute(&mut tuple, 1 | 0x8000, &ip);
        attribute(&mut tuple, 2 | 0x8000, &proto);
        let mut message = vec![libc::AF_INET6 as u8, 0, 0, 0];
        attribute(&mut message, TUPLE_ORIGINAL | 0x8000, &tuple);
        attribute(&mut message, MARK, &mark.to_be_bytes());
        attribute(&mut message, STATUS, &status.to_be_bytes());
        attribute(&mut message, ID, &42u32.to_be_bytes());
        attribute(&mut message, ZONE, &7u16.to_be_bytes());
        message
    }

    #[test]
    fn cleanup_requires_owned_link_local_dns_dnat_and_preserves_tuple_identity() {
        let original = entry(1, 32, "fe80::1", 53);
        let delete = owned_dns(&original, 1, 3).unwrap().unwrap();
        let attrs = attributes(&delete[4..]).unwrap();
        let source = attributes(&original[4..]).unwrap();
        assert_eq!(attrs.len(), 3);
        assert_eq!(
            value(&attrs, TUPLE_ORIGINAL),
            value(&source, TUPLE_ORIGINAL)
        );
        assert_eq!(number(&attrs, ID), Some(42));
        assert_eq!(value(&attrs, ZONE), Some(7u16.to_be_bytes().as_slice()));
        for foreign in [
            entry(2, 32, "fe80::1", 53),
            entry(1, 0, "fe80::1", 53),
            entry(1, 32, "fd00::1", 53),
            entry(1, 32, "fe80::1", 80),
        ] {
            assert!(owned_dns(&foreign, 1, 3).unwrap().is_none());
        }
        assert!(owned_dns(&original[..9], 1, 3).is_err());
    }
}
