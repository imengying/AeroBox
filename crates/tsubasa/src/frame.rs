//! Inner (encrypted) Tsubasa frame codec (`0x01..=0x10`).
//!
//! AeroBox operates Tsubasa in stream-proxy mode (`0x0F STREAM` with stream-level
//! stripe FEC), so L3 TUN datagram/link-FEC frames are ignored cleanly on receipt
//! per `PROTOCOL.md` §5 ("A receiver ignores a frame whose type it does not know").

use crate::{Error, Result};

const TYPE_KEEPALIVE: u8 = 0x03;
const TYPE_PROBE_REQ: u8 = 0x04;
const TYPE_PROBE: u8 = 0x05;
const TYPE_SHAPE_CFG: u8 = 0x06;
const TYPE_ACK: u8 = 0x0A;
const TYPE_KEM: u8 = 0x0E;
const TYPE_STREAM: u8 = 0x0F;
const TYPE_PORTS: u8 = 0x10;

const PROBE_REQ_HDR: usize = 6;
const PROBE_HDR: usize = 7;
const SHAPE_CFG_LEN: usize = 7;
const ACK_LEN: usize = 38;
pub const KEM_HDR: usize = 9;
pub const STREAM_HDR: usize = 7;
pub const MAX_PORTS: usize = 64;

const KEEP_MOVED: u8 = 1;
const KEEP_IN_PLACE: u8 = 2;

pub const KEM_KEY_SOURCE: u8 = 1;
pub const KEM_KEY_REPAIR: u8 = 2;
pub const KEM_CIPHER_SOURCE: u8 = 3;
pub const KEM_CIPHER_REPAIR: u8 = 4;
pub const KEM_HAVE: u8 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeSpec {
    pub size: u16,
    pub count: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AckFrame {
    pub path: u8,
    pub ctr: u64,
    pub packets: u64,
    pub bytes: u64,
    pub recv_at: u64,
    pub hold: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeepaliveBody<'a> {
    Plain,
    Moved { new_sid: u32 },
    InPlace { sealed_old: &'a [u8] },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame<'a> {
    Keepalive(KeepaliveBody<'a>),
    ProbeReq {
        gen_id: u32,
        specs: Vec<ProbeSpec>,
    },
    ShapeCfg {
        win_lo: u16,
        win_hi: u16,
        max_wire: u16,
    },
    Ack(AckFrame),
    Kem {
        kind: u8,
        n: u8,
        idx: u8,
        seed: u32,
        data: &'a [u8],
    },
    Stream {
        token: u32,
        data: &'a [u8],
    },
    PortsAsk {
        carry: u8,
    },
    Ports(Vec<u16>),
    /// Valid wire frame type not used in stream-proxy mode (ignored per PROTOCOL.md §5).
    Ignored,
}

fn zero_pad(mut b: Vec<u8>, pad_to: usize) -> Vec<u8> {
    if b.len() < pad_to {
        b.resize(pad_to, 0);
    }
    b
}

pub fn build_keepalive(pad_to: usize) -> Vec<u8> {
    zero_pad(vec![TYPE_KEEPALIVE], pad_to.max(1))
}

pub fn build_keep_moved(new_sid: u32) -> Vec<u8> {
    let mut b = Vec::with_capacity(6);
    b.push(TYPE_KEEPALIVE);
    b.push(KEEP_MOVED);
    b.extend_from_slice(&new_sid.to_be_bytes());
    b
}

pub fn build_keep_in_place(datagram: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(4 + datagram.len());
    b.push(TYPE_KEEPALIVE);
    b.push(KEEP_IN_PLACE);
    b.extend_from_slice(&(datagram.len() as u16).to_be_bytes());
    b.extend_from_slice(datagram);
    b
}

pub fn build_ports_ask(carry: u8) -> Vec<u8> {
    vec![TYPE_PORTS, 0, carry]
}

pub fn build_ports(ports: &[u16]) -> Vec<u8> {
    let n = ports.len().min(MAX_PORTS);
    let mut b = Vec::with_capacity(2 + 2 * n);
    b.push(TYPE_PORTS);
    b.push(n as u8);
    for &p in &ports[..n] {
        b.extend_from_slice(&p.to_be_bytes());
    }
    b
}

pub fn build_probe(gen_id: u32, size: u16, pad_to: usize) -> Vec<u8> {
    let mut b = Vec::with_capacity(pad_to.max(PROBE_HDR));
    b.push(TYPE_PROBE);
    b.extend_from_slice(&gen_id.to_be_bytes());
    b.extend_from_slice(&size.to_be_bytes());
    zero_pad(b, pad_to)
}

pub fn build_ack(a: AckFrame, pad_to: usize) -> Vec<u8> {
    let mut b = Vec::with_capacity(pad_to.max(ACK_LEN));
    b.push(TYPE_ACK);
    b.push(a.path);
    b.extend_from_slice(&a.ctr.to_be_bytes());
    b.extend_from_slice(&a.packets.to_be_bytes());
    b.extend_from_slice(&a.bytes.to_be_bytes());
    b.extend_from_slice(&a.recv_at.to_be_bytes());
    b.extend_from_slice(&a.hold.to_be_bytes());
    zero_pad(b, pad_to)
}

pub fn build_kem(
    kind: u8,
    n: u8,
    idx: u8,
    seed: u32,
    data: &[u8],
    pad_to: usize,
) -> Result<Vec<u8>> {
    if data.len() > 255 {
        return Err(Error::FrameBounds);
    }
    let need = KEM_HDR + data.len();
    let mut b = Vec::with_capacity(pad_to.max(need));
    b.push(TYPE_KEM);
    b.push(kind);
    b.push(n);
    b.push(idx);
    b.extend_from_slice(&seed.to_be_bytes());
    b.push(data.len() as u8);
    b.extend_from_slice(data);
    Ok(zero_pad(b, pad_to))
}

pub fn build_stream(token: u32, data: &[u8], pad_to: usize) -> Result<Vec<u8>> {
    if data.len() > u16::MAX as usize {
        return Err(Error::FrameBounds);
    }
    let need = STREAM_HDR + data.len();
    let mut b = Vec::with_capacity(pad_to.max(need));
    b.push(TYPE_STREAM);
    b.extend_from_slice(&(data.len() as u16).to_be_bytes());
    b.extend_from_slice(&token.to_be_bytes());
    b.extend_from_slice(data);
    Ok(zero_pad(b, pad_to))
}

pub fn parse(plain: &[u8]) -> Result<Frame<'_>> {
    if plain.is_empty() {
        return Err(Error::ShortPacket);
    }
    match plain[0] {
        TYPE_KEEPALIVE => {
            if plain.len() >= 6 && plain[1] == KEEP_MOVED {
                let new_sid = u32::from_be_bytes(plain[2..6].try_into().unwrap());
                Ok(Frame::Keepalive(KeepaliveBody::Moved { new_sid }))
            } else if plain.len() >= 4 && plain[1] == KEEP_IN_PLACE {
                let n = u16::from_be_bytes([plain[2], plain[3]]) as usize;
                if 4 + n <= plain.len() {
                    Ok(Frame::Keepalive(KeepaliveBody::InPlace {
                        sealed_old: &plain[4..4 + n],
                    }))
                } else {
                    Ok(Frame::Keepalive(KeepaliveBody::Plain))
                }
            } else {
                Ok(Frame::Keepalive(KeepaliveBody::Plain))
            }
        }
        TYPE_PROBE_REQ => {
            if plain.len() < PROBE_REQ_HDR {
                return Err(Error::ShortPacket);
            }
            let gen_id = u32::from_be_bytes(plain[1..5].try_into().unwrap());
            let n = plain[5] as usize;
            if PROBE_REQ_HDR + 3 * n > plain.len() {
                return Err(Error::FrameBounds);
            }
            let mut specs = Vec::with_capacity(n);
            for i in 0..n {
                let o = PROBE_REQ_HDR + 3 * i;
                specs.push(ProbeSpec {
                    size: u16::from_be_bytes([plain[o], plain[o + 1]]),
                    count: plain[o + 2],
                });
            }
            Ok(Frame::ProbeReq { gen_id, specs })
        }
        TYPE_SHAPE_CFG => {
            if plain.len() < SHAPE_CFG_LEN {
                return Err(Error::ShortPacket);
            }
            Ok(Frame::ShapeCfg {
                win_lo: u16::from_be_bytes([plain[1], plain[2]]),
                win_hi: u16::from_be_bytes([plain[3], plain[4]]),
                max_wire: u16::from_be_bytes([plain[5], plain[6]]),
            })
        }
        TYPE_ACK => {
            if plain.len() < ACK_LEN {
                return Err(Error::ShortPacket);
            }
            Ok(Frame::Ack(AckFrame {
                path: plain[1],
                ctr: u64::from_be_bytes(plain[2..10].try_into().unwrap()),
                packets: u64::from_be_bytes(plain[10..18].try_into().unwrap()),
                bytes: u64::from_be_bytes(plain[18..26].try_into().unwrap()),
                recv_at: u64::from_be_bytes(plain[26..34].try_into().unwrap()),
                hold: u32::from_be_bytes(plain[34..38].try_into().unwrap()),
            }))
        }
        TYPE_KEM => {
            if plain.len() < KEM_HDR {
                return Err(Error::ShortPacket);
            }
            let n = plain[8] as usize;
            if KEM_HDR + n > plain.len() {
                return Err(Error::FrameBounds);
            }
            Ok(Frame::Kem {
                kind: plain[1],
                n: plain[2],
                idx: plain[3],
                seed: u32::from_be_bytes(plain[4..8].try_into().unwrap()),
                data: &plain[KEM_HDR..KEM_HDR + n],
            })
        }
        TYPE_STREAM => {
            if plain.len() < STREAM_HDR {
                return Err(Error::ShortPacket);
            }
            let n = u16::from_be_bytes([plain[1], plain[2]]) as usize;
            if STREAM_HDR + n > plain.len() {
                return Err(Error::FrameBounds);
            }
            Ok(Frame::Stream {
                token: u32::from_be_bytes(plain[3..7].try_into().unwrap()),
                data: &plain[STREAM_HDR..STREAM_HDR + n],
            })
        }
        TYPE_PORTS => {
            if plain.len() < 3 {
                return Err(Error::ShortPacket);
            }
            let n = plain[1] as usize;
            if n == 0 {
                return Ok(Frame::PortsAsk { carry: plain[2] });
            }
            if n > MAX_PORTS || 2 + 2 * n > plain.len() {
                return Err(Error::FrameBounds);
            }
            let mut ports = Vec::with_capacity(n);
            for i in 0..n {
                let o = 2 + 2 * i;
                ports.push(u16::from_be_bytes([plain[o], plain[o + 1]]));
            }
            Ok(Frame::Ports(ports))
        }
        _ => Ok(Frame::Ignored),
    }
}
