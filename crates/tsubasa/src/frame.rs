//! Inner (encrypted) Tsubasa wire protocol v2 frame and trailing-field codec (`PROTOCOL.md` §5).
//!
//! Plaintext layout:
//! ```text
//! frame: type_and_flags u8 | payload | zero padding
//! if FLAG_FIELDS (0x80) is set:
//!        field ... field | fields_len u16
//! ```
//! Each field is `tag u8 | len u8 | value[len]`. Declarations (`0x10..=0x17`)
//! prefix their value with a big-endian `version u16`.
//!
//! AeroBox operates Tsubasa in stream-proxy mode (`0x0F STREAM` with stream-level
//! stripe FEC), so L3 TUN datagram/link-FEC frames are ignored cleanly on receipt
//! per `PROTOCOL.md` §5 while still applying any trailing fields.

use crate::{Error, Result};

/// Bit 7: trailing TLV fields follow frame + padding, ending with `u16` length.
pub const FLAG_FIELDS: u8 = 0x80;
/// Bit 6: sender requests an immediate `FIELD_REPORT` for this path.
pub const FLAG_WANT: u8 = 0x40;
/// Low 6 bits carry the frame type.
pub const TYPE_MASK: u8 = 0x3F;

pub const TYPE_NONE: u8 = 0x00;
const TYPE_KEEPALIVE: u8 = 0x03;
const TYPE_PROBE_REQ: u8 = 0x04;
const TYPE_PROBE: u8 = 0x05;
const TYPE_KEM: u8 = 0x0E;
const TYPE_STREAM: u8 = 0x0F;

/// Trailing control field tags (`PROTOCOL.md` §5.2).
pub const FIELD_REPORT: u8 = 0x01;
pub const FIELD_SEEN: u8 = 0x02;
#[allow(dead_code)]
pub const FIELD_WANT_HOPS: u8 = 0x03;
#[allow(dead_code)]
pub const FIELD_HOPS: u8 = 0x04;

/// Declaration tags (`0x10..=0x17`): value starts with `version: u16`.
#[allow(dead_code)]
pub const FIELD_FEC: u8 = 0x10;
pub const FIELD_SHAPE: u8 = 0x11;
pub const FIELD_CARRY: u8 = 0x12;
pub const FIELD_PORTS: u8 = 0x13;
#[allow(dead_code)]
pub const FIELD_ADDRS4: u8 = 0x14;
#[allow(dead_code)]
pub const FIELD_ADDRS6: u8 = 0x15;
pub const FIELD_PLACE: u8 = 0x16;
pub const FIELD_EVERY: u8 = 0x17;

pub const FIELD_DECL_LO: u8 = FIELD_FEC;
pub const FIELD_DECL_HI: u8 = FIELD_EVERY;
pub const NUM_DECLS: usize = (FIELD_DECL_HI - FIELD_DECL_LO) as usize + 1;

const PROBE_REQ_HDR: usize = 6;
const PROBE_HDR: usize = 7;
pub const ACK_LEN: usize = 37;
pub const KEM_HDR: usize = 9;
pub const STREAM_HDR: usize = 7;
pub const MAX_PORTS: usize = 64;

const KEEP_MOVED: u8 = 1;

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
pub struct AckReport {
    pub path: u8,
    pub ctr: u64,
    pub packets: u64,
    pub bytes: u64,
    pub recv_at: u64,
    pub hold: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeepaliveBody {
    Plain,
    Moved { new_sid: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame<'a> {
    None,
    Keepalive(KeepaliveBody),
    ProbeReq {
        gen_id: u32,
        specs: Vec<ProbeSpec>,
    },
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
    /// Valid wire frame type not used in stream-proxy mode (ignored per PROTOCOL.md §5).
    Ignored,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitPlain<'a> {
    pub frame_type: u8,
    pub body: &'a [u8],
    pub fields: &'a [u8],
    pub want: bool,
}

/// Splits a decrypted v2 plaintext into its frame body, optional trailing TLV
/// fields, and `FLAG_WANT` report-request bit.
pub fn split(plain: &[u8]) -> Result<SplitPlain<'_>> {
    if plain.is_empty() {
        return Err(Error::ShortPacket);
    }
    let first = plain[0];
    let want = (first & FLAG_WANT) != 0;
    let frame_type = first & TYPE_MASK;
    if (first & FLAG_FIELDS) != 0 {
        if plain.len() < 3 {
            return Err(Error::FrameBounds);
        }
        let n = u16::from_be_bytes([plain[plain.len() - 2], plain[plain.len() - 1]]) as usize;
        if n > plain.len() - 3 {
            return Err(Error::FrameBounds);
        }
        let fields_start = plain.len() - 2 - n;
        Ok(SplitPlain {
            frame_type,
            body: &plain[..fields_start],
            fields: &plain[fields_start..plain.len() - 2],
            want,
        })
    } else {
        Ok(SplitPlain {
            frame_type,
            body: plain,
            fields: &[],
            want,
        })
    }
}

/// Attaches encoded TLV `fields` behind `body`, setting `FLAG_FIELDS` on byte 0.
pub fn join(body: &[u8], fields: &[u8]) -> Vec<u8> {
    debug_assert!(!body.is_empty());
    debug_assert!(fields.len() <= u16::MAX as usize);
    let mut out = Vec::with_capacity(body.len() + fields.len() + 2);
    out.extend_from_slice(body);
    out.extend_from_slice(fields);
    out.extend_from_slice(&(fields.len() as u16).to_be_bytes());
    out[0] |= FLAG_FIELDS;
    out
}

pub fn append_field(out: &mut Vec<u8>, tag: u8, value: &[u8]) {
    debug_assert!(value.len() <= 255);
    out.push(tag);
    out.push(value.len() as u8);
    out.extend_from_slice(value);
}

pub fn next_field(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    if b.len() < 2 {
        return None;
    }
    let len = b[1] as usize;
    if 2 + len > b.len() {
        return None;
    }
    Some((b[0], &b[2..2 + len], &b[2 + len..]))
}

pub fn append_ack(out: &mut Vec<u8>, a: AckReport) {
    out.push(a.path);
    out.extend_from_slice(&a.ctr.to_be_bytes());
    out.extend_from_slice(&a.packets.to_be_bytes());
    out.extend_from_slice(&a.bytes.to_be_bytes());
    out.extend_from_slice(&a.recv_at.to_be_bytes());
    out.extend_from_slice(&a.hold.to_be_bytes());
}

pub fn parse_ack(v: &[u8]) -> Option<AckReport> {
    if v.len() < ACK_LEN {
        return None;
    }
    Some(AckReport {
        path: v[0],
        ctr: u64::from_be_bytes(v[1..9].try_into().unwrap()),
        packets: u64::from_be_bytes(v[9..17].try_into().unwrap()),
        bytes: u64::from_be_bytes(v[17..25].try_into().unwrap()),
        recv_at: u64::from_be_bytes(v[25..33].try_into().unwrap()),
        hold: u32::from_be_bytes(v[33..37].try_into().unwrap()),
    })
}

fn zero_pad(mut b: Vec<u8>, pad_to: usize) -> Vec<u8> {
    if b.len() < pad_to {
        b.resize(pad_to, 0);
    }
    b
}

pub fn build_none(pad_to: usize) -> Vec<u8> {
    zero_pad(vec![TYPE_NONE], pad_to.max(1))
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

pub fn build_probe(gen_id: u32, size: u16, pad_to: usize) -> Vec<u8> {
    let mut b = Vec::with_capacity(pad_to.max(PROBE_HDR));
    b.push(TYPE_PROBE);
    b.extend_from_slice(&gen_id.to_be_bytes());
    b.extend_from_slice(&size.to_be_bytes());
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

/// Parses a frame body (returned by [`split`]). Masks out the top 2 flag bits.
pub fn parse(body: &[u8]) -> Result<Frame<'_>> {
    if body.is_empty() {
        return Err(Error::ShortPacket);
    }
    match body[0] & TYPE_MASK {
        TYPE_NONE => Ok(Frame::None),
        TYPE_KEEPALIVE => {
            if body.len() >= 6 && body[1] == KEEP_MOVED {
                let new_sid = u32::from_be_bytes(body[2..6].try_into().unwrap());
                Ok(Frame::Keepalive(KeepaliveBody::Moved { new_sid }))
            } else {
                Ok(Frame::Keepalive(KeepaliveBody::Plain))
            }
        }
        TYPE_PROBE_REQ => {
            if body.len() < PROBE_REQ_HDR {
                return Err(Error::ShortPacket);
            }
            let gen_id = u32::from_be_bytes(body[1..5].try_into().unwrap());
            let n = body[5] as usize;
            if PROBE_REQ_HDR + 3 * n > body.len() {
                return Err(Error::FrameBounds);
            }
            let mut specs = Vec::with_capacity(n);
            for i in 0..n {
                let o = PROBE_REQ_HDR + 3 * i;
                specs.push(ProbeSpec {
                    size: u16::from_be_bytes([body[o], body[o + 1]]),
                    count: body[o + 2],
                });
            }
            Ok(Frame::ProbeReq { gen_id, specs })
        }
        TYPE_KEM => {
            if body.len() < KEM_HDR {
                return Err(Error::ShortPacket);
            }
            let n = body[8] as usize;
            if KEM_HDR + n > body.len() {
                return Err(Error::FrameBounds);
            }
            Ok(Frame::Kem {
                kind: body[1],
                n: body[2],
                idx: body[3],
                seed: u32::from_be_bytes(body[4..8].try_into().unwrap()),
                data: &body[KEM_HDR..KEM_HDR + n],
            })
        }
        TYPE_STREAM => {
            if body.len() < STREAM_HDR {
                return Err(Error::ShortPacket);
            }
            let n = u16::from_be_bytes([body[1], body[2]]) as usize;
            if STREAM_HDR + n > body.len() {
                return Err(Error::FrameBounds);
            }
            Ok(Frame::Stream {
                token: u32::from_be_bytes(body[3..7].try_into().unwrap()),
                data: &body[STREAM_HDR..STREAM_HDR + n],
            })
        }
        _ => Ok(Frame::Ignored),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_and_join_roundtrip_with_flags_and_fields() {
        let mut fields = Vec::new();
        let ack = AckReport {
            path: 2,
            ctr: 0x0200_0000_0000_0009,
            packets: 42,
            bytes: 12_345,
            recv_at: 999_000,
            hold: 150,
        };
        let mut ack_val = Vec::with_capacity(ACK_LEN);
        append_ack(&mut ack_val, ack);
        append_field(&mut fields, FIELD_REPORT, &ack_val);
        append_field(&mut fields, FIELD_SEEN, &[FIELD_CARRY, 0, 1]);

        let body = build_stream(0xDEAD_BEEF, b"hello", 16).unwrap();
        let mut joined = join(&body, &fields);
        joined[0] |= FLAG_WANT;

        let sp = split(&joined).unwrap();
        assert_eq!(sp.frame_type, TYPE_STREAM);
        assert!(sp.want);
        assert_eq!(sp.body.len(), body.len());
        assert_eq!(
            parse(sp.body).unwrap(),
            Frame::Stream {
                token: 0xDEAD_BEEF,
                data: b"hello"
            }
        );

        let (t1, v1, rest) = next_field(sp.fields).unwrap();
        assert_eq!(t1, FIELD_REPORT);
        assert_eq!(parse_ack(v1), Some(ack));
        let (t2, v2, rest) = next_field(rest).unwrap();
        assert_eq!(t2, FIELD_SEEN);
        assert_eq!(v2, &[FIELD_CARRY, 0, 1]);
        assert!(rest.is_empty());
    }

    #[test]
    fn split_rejects_out_of_bounds_fields_trailer() {
        assert!(split(&[]).is_err());
        assert!(split(&[FLAG_FIELDS]).is_err());
        assert!(split(&[FLAG_FIELDS, 0, 1]).is_err());
        let ok = split(&[FLAG_FIELDS | TYPE_NONE, 0, 0]).unwrap();
        assert_eq!(ok.frame_type, TYPE_NONE);
        assert!(ok.fields.is_empty());
        assert_eq!(parse(ok.body).unwrap(), Frame::None);
    }
}
