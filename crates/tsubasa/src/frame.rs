//! Inner (encrypted) Tsubasa frame codec (`0x01..=0x10`) and FRAG reassembler.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::{Error, Result};

pub const TYPE_DATA: u8 = 0x01;
pub const TYPE_FRAG: u8 = 0x02;
pub const TYPE_KEEPALIVE: u8 = 0x03;
pub const TYPE_PROBE_REQ: u8 = 0x04;
pub const TYPE_PROBE: u8 = 0x05;
pub const TYPE_SHAPE_CFG: u8 = 0x06;
pub const TYPE_FEC_DATA: u8 = 0x07;
pub const TYPE_FEC_REPAIR: u8 = 0x08;
pub const TYPE_FEC_CFG: u8 = 0x09;
pub const TYPE_ACK: u8 = 0x0A;
pub const TYPE_STATUS: u8 = 0x0B;
pub const TYPE_FEC_DATA_R: u8 = 0x0C;
pub const TYPE_NACK: u8 = 0x0D;
pub const TYPE_KEM: u8 = 0x0E;
pub const TYPE_STREAM: u8 = 0x0F;
pub const TYPE_PORTS: u8 = 0x10;

pub const DATA_HDR: usize = 7;
pub const FRAG_HDR: usize = 13;
pub const PROBE_REQ_HDR: usize = 6;
pub const PROBE_HDR: usize = 7;
pub const SHAPE_CFG_LEN: usize = 7;
pub const FEC_DATA_HDR: usize = 7;
pub const FEC_REPAIR_HDR: usize = 13;
pub const FEC_CFG_LEN: usize = 5;
pub const FEC_CFG_FLAGS_LEN: usize = 6;
pub const ACK_LEN: usize = 38;
pub const STATUS_LEN: usize = 14;
pub const FEC_DATA_R_HDR: usize = 9;
pub const EMB_REPAIR_HDR: usize = 12;
pub const NACK_HDR: usize = 2;
pub const NACK_ENTRY_LEN: usize = 7;
pub const KEM_HDR: usize = 9;
pub const STREAM_HDR: usize = 7;
pub const MAX_PORTS: usize = 64;

pub const FEC_CFG_HARQ: u8 = 1 << 0;
pub const FEC_CFG_REST: u8 = 1 << 1;
pub const FEC_CFG_KEEP: u8 = 1 << 2;
pub const FEC_CFG_WIDE: u8 = 1 << 3;

pub const KEEP_MOVED: u8 = 1;
pub const KEEP_IN_PLACE: u8 = 2;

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
pub struct NackEntry {
    pub gen_id: u32,
    pub have: u16,
    pub try_num: u8,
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
    Data {
        seq: u32,
        data: &'a [u8],
    },
    Frag {
        msg_id: u16,
        seq: u32,
        off: u16,
        total: u16,
        data: &'a [u8],
    },
    Keepalive(KeepaliveBody<'a>),
    ProbeReq {
        gen_id: u32,
        specs: Vec<ProbeSpec>,
    },
    Probe {
        gen_id: u32,
        size: u16,
    },
    ShapeCfg {
        win_lo: u16,
        win_hi: u16,
        max_wire: u16,
    },
    FecData {
        gen_id: u32,
        idx: u16,
        inner: &'a [u8],
    },
    FecRepair {
        gen_id: u32,
        k: u16,
        e: u16,
        seed: u32,
        coded: &'a [u8],
    },
    FecDataR {
        gen_id: u32,
        idx: u16,
        inner: &'a [u8],
        r_gen: u32,
        r_k: u16,
        r_e: u16,
        r_seed: u32,
        repair: &'a [u8],
    },
    FecCfg {
        redundancy: u16,
        loss_q16: u16,
        flags: u8,
    },
    Ack(AckFrame),
    Status {
        hop: u8,
        min_rtt_ms: u16,
        loss_q16: u16,
        btl_bw_kbps: u32,
        win_lo: u16,
        win_hi: u16,
    },
    Nack(Vec<NackEntry>),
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
}

fn zero_pad(mut b: Vec<u8>, pad_to: usize) -> Vec<u8> {
    if b.len() < pad_to {
        b.resize(pad_to, 0);
    }
    b
}

pub fn build_data(data: &[u8], seq: u32, pad_to: usize) -> Result<Vec<u8>> {
    if data.len() > u16::MAX as usize {
        return Err(Error::FrameBounds);
    }
    let cap = pad_to.max(DATA_HDR + data.len());
    let mut b = Vec::with_capacity(cap);
    b.push(TYPE_DATA);
    b.extend_from_slice(&(data.len() as u16).to_be_bytes());
    b.extend_from_slice(&seq.to_be_bytes());
    b.extend_from_slice(data);
    Ok(zero_pad(b, pad_to))
}

pub fn build_frag(
    msg_id: u16,
    seq: u32,
    off: u16,
    total: u16,
    data: &[u8],
    pad_to: usize,
) -> Result<Vec<u8>> {
    if data.len() > u16::MAX as usize || off as usize + data.len() > total as usize {
        return Err(Error::FrameBounds);
    }
    let cap = pad_to.max(FRAG_HDR + data.len());
    let mut b = Vec::with_capacity(cap);
    b.push(TYPE_FRAG);
    b.extend_from_slice(&msg_id.to_be_bytes());
    b.extend_from_slice(&seq.to_be_bytes());
    b.extend_from_slice(&off.to_be_bytes());
    b.extend_from_slice(&total.to_be_bytes());
    b.extend_from_slice(&(data.len() as u16).to_be_bytes());
    b.extend_from_slice(data);
    Ok(zero_pad(b, pad_to))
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

pub fn build_probe_req(gen_id: u32, specs: &[ProbeSpec], pad_to: usize) -> Result<Vec<u8>> {
    if specs.len() > 255 {
        return Err(Error::FrameBounds);
    }
    let need = PROBE_REQ_HDR + 3 * specs.len();
    let mut b = Vec::with_capacity(pad_to.max(need));
    b.push(TYPE_PROBE_REQ);
    b.extend_from_slice(&gen_id.to_be_bytes());
    b.push(specs.len() as u8);
    for s in specs {
        b.extend_from_slice(&s.size.to_be_bytes());
        b.push(s.count);
    }
    Ok(zero_pad(b, pad_to))
}

pub fn build_probe(gen_id: u32, size: u16, pad_to: usize) -> Vec<u8> {
    let mut b = Vec::with_capacity(pad_to.max(PROBE_HDR));
    b.push(TYPE_PROBE);
    b.extend_from_slice(&gen_id.to_be_bytes());
    b.extend_from_slice(&size.to_be_bytes());
    zero_pad(b, pad_to)
}

pub fn build_shape_cfg(win_lo: u16, win_hi: u16, max_wire: u16, pad_to: usize) -> Vec<u8> {
    let mut b = Vec::with_capacity(pad_to.max(SHAPE_CFG_LEN));
    b.push(TYPE_SHAPE_CFG);
    b.extend_from_slice(&win_lo.to_be_bytes());
    b.extend_from_slice(&win_hi.to_be_bytes());
    b.extend_from_slice(&max_wire.to_be_bytes());
    zero_pad(b, pad_to)
}

pub fn build_fec_data(gen_id: u32, idx: u16, inner: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(FEC_DATA_HDR + inner.len());
    b.push(TYPE_FEC_DATA);
    b.extend_from_slice(&gen_id.to_be_bytes());
    b.extend_from_slice(&idx.to_be_bytes());
    b.extend_from_slice(inner);
    b
}

pub fn build_fec_repair(
    gen_id: u32,
    k: u16,
    e: u16,
    seed: u32,
    coded: &[u8],
    pad_to: usize,
) -> Vec<u8> {
    let need = FEC_REPAIR_HDR + coded.len();
    let mut b = Vec::with_capacity(pad_to.max(need));
    b.push(TYPE_FEC_REPAIR);
    b.extend_from_slice(&gen_id.to_be_bytes());
    b.extend_from_slice(&k.to_be_bytes());
    b.extend_from_slice(&e.to_be_bytes());
    b.extend_from_slice(&seed.to_be_bytes());
    b.extend_from_slice(coded);
    zero_pad(b, pad_to)
}

#[allow(clippy::too_many_arguments)]
pub fn build_fec_data_r(
    gen_id: u32,
    idx: u16,
    inner: &[u8],
    r_gen: u32,
    r_k: u16,
    r_e: u16,
    r_seed: u32,
    coded: &[u8],
    pad_to: usize,
) -> Result<Vec<u8>> {
    if inner.len() > u16::MAX as usize || coded.len() != r_e as usize {
        return Err(Error::FrameBounds);
    }
    let need = FEC_DATA_R_HDR + inner.len() + EMB_REPAIR_HDR + coded.len();
    let mut b = Vec::with_capacity(pad_to.max(need));
    b.push(TYPE_FEC_DATA_R);
    b.extend_from_slice(&gen_id.to_be_bytes());
    b.extend_from_slice(&idx.to_be_bytes());
    b.extend_from_slice(&(inner.len() as u16).to_be_bytes());
    b.extend_from_slice(inner);
    b.extend_from_slice(&r_gen.to_be_bytes());
    b.extend_from_slice(&r_k.to_be_bytes());
    b.extend_from_slice(&r_e.to_be_bytes());
    b.extend_from_slice(&r_seed.to_be_bytes());
    b.extend_from_slice(coded);
    Ok(zero_pad(b, pad_to))
}

pub fn build_fec_cfg(redundancy: u16, loss_q16: u16, flags: u8, pad_to: usize) -> Vec<u8> {
    let mut b = Vec::with_capacity(pad_to.max(FEC_CFG_FLAGS_LEN));
    b.push(TYPE_FEC_CFG);
    b.extend_from_slice(&redundancy.to_be_bytes());
    b.extend_from_slice(&loss_q16.to_be_bytes());
    b.push(flags);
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

pub fn build_nack(entries: &[NackEntry], pad_to: usize) -> Result<Vec<u8>> {
    if entries.len() > 255 {
        return Err(Error::FrameBounds);
    }
    let need = NACK_HDR + NACK_ENTRY_LEN * entries.len();
    let mut b = Vec::with_capacity(pad_to.max(need));
    b.push(TYPE_NACK);
    b.push(entries.len() as u8);
    for e in entries {
        b.extend_from_slice(&e.gen_id.to_be_bytes());
        b.extend_from_slice(&e.have.to_be_bytes());
        b.push(e.try_num);
    }
    Ok(zero_pad(b, pad_to))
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
        TYPE_DATA => {
            if plain.len() < DATA_HDR {
                return Err(Error::ShortPacket);
            }
            let n = u16::from_be_bytes([plain[1], plain[2]]) as usize;
            if DATA_HDR + n > plain.len() {
                return Err(Error::FrameBounds);
            }
            let seq = u32::from_be_bytes(plain[3..7].try_into().unwrap());
            Ok(Frame::Data {
                seq,
                data: &plain[DATA_HDR..DATA_HDR + n],
            })
        }
        TYPE_FRAG => {
            if plain.len() < FRAG_HDR {
                return Err(Error::ShortPacket);
            }
            let msg_id = u16::from_be_bytes([plain[1], plain[2]]);
            let seq = u32::from_be_bytes(plain[3..7].try_into().unwrap());
            let off = u16::from_be_bytes([plain[7], plain[8]]);
            let total = u16::from_be_bytes([plain[9], plain[10]]);
            let n = u16::from_be_bytes([plain[11], plain[12]]) as usize;
            if FRAG_HDR + n > plain.len() || off as usize + n > total as usize {
                return Err(Error::FrameBounds);
            }
            Ok(Frame::Frag {
                msg_id,
                seq,
                off,
                total,
                data: &plain[FRAG_HDR..FRAG_HDR + n],
            })
        }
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
        TYPE_PROBE => {
            if plain.len() < PROBE_HDR {
                return Err(Error::ShortPacket);
            }
            Ok(Frame::Probe {
                gen_id: u32::from_be_bytes(plain[1..5].try_into().unwrap()),
                size: u16::from_be_bytes([plain[5], plain[6]]),
            })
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
        TYPE_FEC_DATA => {
            if plain.len() < FEC_DATA_HDR {
                return Err(Error::ShortPacket);
            }
            Ok(Frame::FecData {
                gen_id: u32::from_be_bytes(plain[1..5].try_into().unwrap()),
                idx: u16::from_be_bytes([plain[5], plain[6]]),
                inner: &plain[FEC_DATA_HDR..],
            })
        }
        TYPE_FEC_REPAIR => {
            if plain.len() < FEC_REPAIR_HDR {
                return Err(Error::ShortPacket);
            }
            let e = u16::from_be_bytes([plain[7], plain[8]]);
            if FEC_REPAIR_HDR + e as usize > plain.len() {
                return Err(Error::FrameBounds);
            }
            Ok(Frame::FecRepair {
                gen_id: u32::from_be_bytes(plain[1..5].try_into().unwrap()),
                k: u16::from_be_bytes([plain[5], plain[6]]),
                e,
                seed: u32::from_be_bytes(plain[9..13].try_into().unwrap()),
                coded: &plain[FEC_REPAIR_HDR..FEC_REPAIR_HDR + e as usize],
            })
        }
        TYPE_FEC_DATA_R => {
            if plain.len() < FEC_DATA_R_HDR {
                return Err(Error::ShortPacket);
            }
            let inner_len = u16::from_be_bytes([plain[7], plain[8]]) as usize;
            let off = FEC_DATA_R_HDR + inner_len;
            if off + EMB_REPAIR_HDR > plain.len() {
                return Err(Error::FrameBounds);
            }
            let r_e = u16::from_be_bytes([plain[off + 6], plain[off + 7]]);
            if off + EMB_REPAIR_HDR + r_e as usize > plain.len() {
                return Err(Error::FrameBounds);
            }
            Ok(Frame::FecDataR {
                gen_id: u32::from_be_bytes(plain[1..5].try_into().unwrap()),
                idx: u16::from_be_bytes([plain[5], plain[6]]),
                inner: &plain[FEC_DATA_R_HDR..off],
                r_gen: u32::from_be_bytes(plain[off..off + 4].try_into().unwrap()),
                r_k: u16::from_be_bytes([plain[off + 4], plain[off + 5]]),
                r_e,
                r_seed: u32::from_be_bytes(plain[off + 8..off + 12].try_into().unwrap()),
                repair: &plain[off + EMB_REPAIR_HDR..off + EMB_REPAIR_HDR + r_e as usize],
            })
        }
        TYPE_FEC_CFG => {
            if plain.len() < FEC_CFG_LEN {
                return Err(Error::ShortPacket);
            }
            let flags = if plain.len() >= FEC_CFG_FLAGS_LEN {
                plain[5]
            } else {
                0
            };
            Ok(Frame::FecCfg {
                redundancy: u16::from_be_bytes([plain[1], plain[2]]),
                loss_q16: u16::from_be_bytes([plain[3], plain[4]]),
                flags,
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
        TYPE_STATUS => {
            if plain.len() < STATUS_LEN {
                return Err(Error::ShortPacket);
            }
            Ok(Frame::Status {
                hop: plain[1],
                min_rtt_ms: u16::from_be_bytes([plain[2], plain[3]]),
                loss_q16: u16::from_be_bytes([plain[4], plain[5]]),
                btl_bw_kbps: u32::from_be_bytes(plain[6..10].try_into().unwrap()),
                win_lo: u16::from_be_bytes([plain[10], plain[11]]),
                win_hi: u16::from_be_bytes([plain[12], plain[13]]),
            })
        }
        TYPE_NACK => {
            if plain.len() < NACK_HDR {
                return Err(Error::ShortPacket);
            }
            let n = plain[1] as usize;
            if NACK_HDR + NACK_ENTRY_LEN * n > plain.len() {
                return Err(Error::FrameBounds);
            }
            let mut entries = Vec::with_capacity(n);
            for i in 0..n {
                let o = NACK_HDR + NACK_ENTRY_LEN * i;
                entries.push(NackEntry {
                    gen_id: u32::from_be_bytes(plain[o..o + 4].try_into().unwrap()),
                    have: u16::from_be_bytes([plain[o + 4], plain[o + 5]]),
                    try_num: plain[o + 6],
                });
            }
            Ok(Frame::Nack(entries))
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
        _ => Err(Error::UnknownFrameType(plain[0])),
    }
}

struct FragBuf {
    buf: Vec<u8>,
    filled: Vec<bool>,
    have: usize,
    created: Instant,
}

/// Bounded fragment reassembler for `0x02 FRAG` frames.
pub struct Reassembler {
    entries: HashMap<u16, FragBuf>,
    max_entries: usize,
    ttl: Duration,
}

impl Default for Reassembler {
    fn default() -> Self {
        Self::new(256)
    }
}

impl Reassembler {
    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            max_entries: max_entries.max(32),
            ttl: Duration::from_secs(5),
        }
    }

    pub fn push(&mut self, msg_id: u16, off: u16, total: u16, data: &[u8]) -> Option<Vec<u8>> {
        let total = total as usize;
        let off = off as usize;
        if total == 0 || off + data.len() > total {
            return None;
        }
        let now = Instant::now();
        if self.entries.len() >= self.max_entries {
            self.entries
                .retain(|_, v| now.saturating_duration_since(v.created) < self.ttl);
            if self.entries.len() >= self.max_entries
                && let Some(&oldest_id) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, v)| v.created)
                    .map(|(k, _)| k)
            {
                self.entries.remove(&oldest_id);
            }
        }
        let entry = self.entries.entry(msg_id).or_insert_with(|| FragBuf {
            buf: vec![0u8; total],
            filled: vec![false; total],
            have: 0,
            created: now,
        });
        if entry.buf.len() != total {
            self.entries.remove(&msg_id);
            return None;
        }
        for (i, &b) in data.iter().enumerate() {
            let pos = off + i;
            if !entry.filled[pos] {
                entry.buf[pos] = b;
                entry.filled[pos] = true;
                entry.have += 1;
            }
        }
        if entry.have == total {
            self.entries.remove(&msg_id).map(|e| e.buf)
        } else {
            None
        }
    }
}
