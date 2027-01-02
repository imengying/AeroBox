//! Inner (encrypted) Tsubasa wire protocol v2 frame and trailing-field codec (`PROTOCOL.md` §5).
//!
//! Under `Cap312` (`PROTOCOL.md` §5.11), `TYPE_STREAM_SHORT (0x13)` omits the length
//! field and high token bytes (`0x13 | token_u8 | data`), with no padding.

use super::{Error, Result};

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
const TYPE_STREAM: u8 = 0x0F;
const TYPE_STREAM_SHORT: u8 = 0x13;

/// Trailing control field tags (`PROTOCOL.md` §5.2).
pub const FIELD_REPORT: u8 = 0x01;
pub const FIELD_SEEN: u8 = 0x02;
pub const FIELD_BRIEF: u8 = 0x05;

/// Declaration tags (`0x10..=0x1d`): value starts with `version: u16`.
pub const FIELD_SHAPE: u8 = 0x11;
pub const FIELD_CARRY: u8 = 0x12;
pub const FIELD_PORTS: u8 = 0x13;
pub const FIELD_PLACE: u8 = 0x16;
pub const FIELD_EVERY: u8 = 0x17;
pub const FIELD_CREDIT: u8 = 0x1a;
pub const FIELD_LINE: u8 = 0x1b;
pub const FIELD_KNOCK: u8 = 0x1c;
pub const FIELD_KNOCKED: u8 = 0x1d;

pub const FIELD_DECL_LO: u8 = 0x10;
pub const FIELD_DECL_HI: u8 = FIELD_KNOCKED;
pub const NUM_DECLS: usize = (FIELD_DECL_HI - FIELD_DECL_LO) as usize + 1;

const PROBE_REQ_HDR: usize = 6;
const PROBE_HDR: usize = 7;
pub const ACK_LEN: usize = 37;
pub const BRIEF_LEN: usize = 17;
const BRIEF_MASK: u32 = (1 << 24) - 1;
pub const KNOCK_MAX: usize = 8;
pub const STREAM_HDR: usize = 7;
pub const STREAM_SHORT_HDR: usize = 2;
pub const MAX_PORTS: usize = 64;

const KEEP_MOVED: u8 = 1;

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
pub struct Knock {
    pub port: u16,
    pub server: u16,
    pub nonce: u16,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LineHint {
    pub bandwidth_bps: f64,
    pub min_rtt_ms: u16,
    pub loss: f64,
    pub seen: f64,
    pub all_bps: f64,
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
    Stream {
        token: u32,
        data: &'a [u8],
        short: bool,
    },
    Ignored,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitPlain<'a> {
    pub frame_type: u8,
    pub body: &'a [u8],
    pub fields: &'a [u8],
    pub want: bool,
}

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

pub fn append_field(dst: &mut Vec<u8>, tag: u8, val: &[u8]) {
    debug_assert!(val.len() <= 255);
    dst.push(tag);
    dst.push(val.len() as u8);
    dst.extend_from_slice(val);
}

pub fn next_field(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    if b.len() < 2 {
        return None;
    }
    let len = b[1] as usize;
    if b.len() < 2 + len {
        return None;
    }
    Some((b[0], &b[2..2 + len], &b[2 + len..]))
}

pub fn append_ack(dst: &mut Vec<u8>, a: AckReport) {
    dst.push(a.path);
    dst.extend_from_slice(&a.ctr.to_be_bytes());
    dst.extend_from_slice(&a.packets.to_be_bytes());
    dst.extend_from_slice(&a.bytes.to_be_bytes());
    dst.extend_from_slice(&a.recv_at.to_be_bytes());
    dst.extend_from_slice(&a.hold.to_be_bytes());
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

/// Appends a compact `FIELD_BRIEF` (17-byte, `CapBrief`) report value.
pub fn append_brief(dst: &mut Vec<u8>, a: AckReport) {
    let w0 = ((a.path as u32) << 24) | ((a.ctr as u32) & BRIEF_MASK);
    let w1 = ((a.packets as u32) << 8) | (((a.bytes >> 24) as u32) & 0xff);
    dst.extend_from_slice(&w0.to_be_bytes());
    dst.extend_from_slice(&w1.to_be_bytes());
    dst.push((a.bytes >> 16) as u8);
    dst.push((a.bytes >> 8) as u8);
    dst.push(a.bytes as u8);
    dst.push((a.recv_at >> 16) as u8);
    dst.push((a.recv_at >> 8) as u8);
    dst.push(a.recv_at as u8);
    let hold = a.hold.min(BRIEF_MASK);
    dst.push((hold >> 16) as u8);
    dst.push((hold >> 8) as u8);
    dst.push(hold as u8);
}

/// Parses a `FIELD_BRIEF` value into truncated low-bit fields (reconstructed via `near`).
pub fn parse_brief(v: &[u8]) -> Option<AckReport> {
    if v.len() < BRIEF_LEN {
        return None;
    }
    let u24 =
        |i: usize| -> u32 { ((v[i] as u32) << 16) | ((v[i + 1] as u32) << 8) | (v[i + 2] as u32) };
    let mut hold = u24(14);
    if hold == BRIEF_MASK {
        hold = u32::MAX;
    }
    Some(AckReport {
        path: v[0],
        ctr: u24(1) as u64,
        packets: u24(4) as u64,
        bytes: u32::from_be_bytes(v[7..11].try_into().unwrap()) as u64,
        recv_at: u24(11) as u64,
        hold,
    })
}

/// Returns the integer nearest to `by` whose lowest `bits` match `low`.
pub fn near(by: u64, low: u64, bits: u32) -> u64 {
    let half = 1u64 << (bits - 1);
    let mask = (half << 1).wrapping_sub(1);
    by.wrapping_sub(half)
        .wrapping_add(low.wrapping_sub(by).wrapping_add(half) & mask)
}

/// Appends up to `KNOCK_MAX` knocks (`FIELD_KNOCK` / `FIELD_KNOCKED`).
pub fn append_knocks(dst: &mut Vec<u8>, ks: &[Knock]) {
    for k in ks.iter().take(KNOCK_MAX) {
        dst.extend_from_slice(&k.port.to_be_bytes());
        dst.extend_from_slice(&k.server.to_be_bytes());
        dst.extend_from_slice(&k.nonce.to_be_bytes());
    }
}

/// Parses knocks from `FIELD_KNOCK` / `FIELD_KNOCKED` (up to `KNOCK_MAX`).
pub fn parse_knocks(mut v: &[u8]) -> Vec<Knock> {
    let mut out = Vec::with_capacity((v.len() / 6).min(KNOCK_MAX));
    while v.len() >= 6 && out.len() < KNOCK_MAX {
        out.push(Knock {
            port: u16::from_be_bytes([v[0], v[1]]),
            server: u16::from_be_bytes([v[2], v[3]]),
            nonce: u16::from_be_bytes([v[4], v[5]]),
        });
        v = &v[6..];
    }
    out
}

/// Appends `FIELD_CREDIT` (`n * (path: u8, packets: u16)`).
pub fn append_credit(dst: &mut Vec<u8>, entries: &[(u8, u16)]) {
    for &(path, packets) in entries {
        if packets > 0 {
            dst.push(path);
            dst.extend_from_slice(&packets.to_be_bytes());
        }
    }
}

/// Parses `FIELD_CREDIT` entries.
pub fn parse_credit(mut v: &[u8]) -> Vec<(u8, u16)> {
    let mut out = Vec::with_capacity(v.len() / 3);
    while v.len() >= 3 {
        out.push((v[0], u16::from_be_bytes([v[1], v[2]])));
        v = &v[3..];
    }
    out
}

/// Appends `FIELD_LINE` (14 bytes: rate kbit/s, min_rtt ms, loss q16, seen q16, all kbit/s).
pub fn append_line(dst: &mut Vec<u8>, hint: LineHint) {
    let kbit = |bps: f64| -> u32 {
        if !bps.is_finite() || bps <= 0.0 {
            0
        } else {
            (bps * 8.0 / 1000.0 + 0.5).clamp(0.0, u32::MAX as f64) as u32
        }
    };
    let q16 = |share: f64| -> u16 {
        if !share.is_finite() {
            0
        } else {
            (share.clamp(0.0, 1.0) * 65535.0 + 0.5) as u16
        }
    };
    dst.extend_from_slice(&kbit(hint.bandwidth_bps).to_be_bytes());
    dst.extend_from_slice(&hint.min_rtt_ms.max(1).to_be_bytes());
    dst.extend_from_slice(&q16(hint.loss).to_be_bytes());
    dst.extend_from_slice(&q16(hint.seen).to_be_bytes());
    dst.extend_from_slice(&kbit(hint.all_bps).to_be_bytes());
}

/// Parses `FIELD_LINE` (10 or 14 bytes).
pub fn parse_line(v: &[u8]) -> Option<LineHint> {
    if v.len() < 10 {
        return None;
    }
    let bandwidth_bps = (u32::from_be_bytes(v[0..4].try_into().unwrap()) as f64) * 1000.0 / 8.0;
    let min_rtt_ms = u16::from_be_bytes([v[4], v[5]]);
    let loss = (u16::from_be_bytes([v[6], v[7]]) as f64) / 65535.0;
    let seen = (u16::from_be_bytes([v[8], v[9]]) as f64) / 65535.0;
    let all_bps = if v.len() >= 14 {
        (u32::from_be_bytes(v[10..14].try_into().unwrap()) as f64) * 1000.0 / 8.0
    } else {
        0.0
    };
    Some(LineHint {
        bandwidth_bps,
        min_rtt_ms,
        loss,
        seen,
        all_bps,
    })
}

pub fn build_none(pad_to: usize) -> Vec<u8> {
    let mut b = vec![0u8; pad_to.max(1)];
    b[0] = TYPE_NONE;
    b
}

pub fn build_keepalive(pad_to: usize) -> Vec<u8> {
    let mut b = vec![0u8; pad_to.max(1)];
    b[0] = TYPE_KEEPALIVE;
    b
}

pub fn build_keep_moved(new_sid: u32) -> Vec<u8> {
    let mut b = Vec::with_capacity(6);
    b.push(TYPE_KEEPALIVE);
    b.push(KEEP_MOVED);
    b.extend_from_slice(&new_sid.to_be_bytes());
    b
}

pub fn build_probe(gen_id: u32, size: u16, pad_to: usize) -> Vec<u8> {
    let total = pad_to.max(PROBE_HDR);
    let mut b = vec![0u8; total];
    b[0] = TYPE_PROBE;
    b[1..5].copy_from_slice(&gen_id.to_be_bytes());
    b[5..7].copy_from_slice(&size.to_be_bytes());
    b
}

pub fn build_stream(token: u32, data: &[u8], pad_to: usize) -> Result<Vec<u8>> {
    if data.len() > u16::MAX as usize {
        return Err(Error::FrameBounds);
    }
    let min_len = STREAM_HDR + data.len();
    let total = pad_to.max(min_len);
    let mut b = vec![0u8; total];
    b[0] = TYPE_STREAM;
    b[1..3].copy_from_slice(&(data.len() as u16).to_be_bytes());
    b[3..7].copy_from_slice(&token.to_be_bytes());
    b[STREAM_HDR..min_len].copy_from_slice(data);
    Ok(b)
}

/// Encodes a `Cap312` short stream frame (`0x13 | token_u8 | data`, no padding).
pub fn build_stream_short(token: u32, data: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(STREAM_SHORT_HDR + data.len());
    b.push(TYPE_STREAM_SHORT);
    b.push(token as u8);
    b.extend_from_slice(data);
    b
}

/// Parses a frame body (its first byte may still carry flag bits).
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
            if body.len() < PROBE_REQ_HDR + n * 3 {
                return Err(Error::FrameBounds);
            }
            let mut specs = Vec::with_capacity(n);
            for i in 0..n {
                let off = PROBE_REQ_HDR + i * 3;
                specs.push(ProbeSpec {
                    size: u16::from_be_bytes([body[off], body[off + 1]]),
                    count: body[off + 2],
                });
            }
            Ok(Frame::ProbeReq { gen_id, specs })
        }
        TYPE_STREAM => {
            if body.len() < STREAM_HDR {
                return Err(Error::ShortPacket);
            }
            let real_len = u16::from_be_bytes([body[1], body[2]]) as usize;
            if STREAM_HDR + real_len > body.len() {
                return Err(Error::FrameBounds);
            }
            let token = u32::from_be_bytes(body[3..7].try_into().unwrap());
            Ok(Frame::Stream {
                token,
                data: &body[STREAM_HDR..STREAM_HDR + real_len],
                short: false,
            })
        }
        TYPE_STREAM_SHORT => {
            if body.len() < STREAM_SHORT_HDR {
                return Err(Error::ShortPacket);
            }
            Ok(Frame::Stream {
                token: body[1] as u32,
                data: &body[STREAM_SHORT_HDR..],
                short: true,
            })
        }
        _ => Ok(Frame::Ignored),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_join_stream_full_and_short_with_fields() {
        let raw = build_stream(0x1122_3344, b"stream-payload", 64).unwrap();
        let mut fields = Vec::new();
        append_field(&mut fields, FIELD_CARRY, &[0, 1, 4]);
        let mut combined = join(&raw, &fields);
        combined[0] |= FLAG_WANT;

        let sp = split(&combined).unwrap();
        assert!(sp.want);
        assert_eq!(sp.frame_type, TYPE_STREAM);
        assert_eq!(
            parse(sp.body).unwrap(),
            Frame::Stream {
                token: 0x1122_3344,
                data: b"stream-payload",
                short: false,
            }
        );

        let short_raw = build_stream_short(0x1122_3344, b"compact");
        let short_combined = join(&short_raw, &fields);
        let sp2 = split(&short_combined).unwrap();
        assert_eq!(sp2.frame_type, TYPE_STREAM_SHORT);
        assert_eq!(
            parse(sp2.body).unwrap(),
            Frame::Stream {
                token: 0x44,
                data: b"compact",
                short: true,
            }
        );
    }

    #[test]
    fn brief_knock_line_credit_roundtrip() {
        let ack = AckReport {
            path: 3,
            ctr: 0x0300_0001_0012_3456,
            packets: 0x00ab_cdef,
            bytes: 0x1234_5678,
            recv_at: 0x0077_8899,
            hold: 42_000,
        };
        let mut buf = Vec::new();
        append_brief(&mut buf, ack);
        assert_eq!(buf.len(), BRIEF_LEN);
        let parsed = parse_brief(&buf).unwrap();
        assert_eq!(parsed.path, 3);
        assert_eq!(parsed.ctr, 0x12_3456);
        assert_eq!(parsed.packets, 0xab_cdef);
        assert_eq!(parsed.bytes, 0x1234_5678);
        assert_eq!(parsed.recv_at, 0x77_8899);
        assert_eq!(parsed.hold, 42_000);
        buf.clear();
        append_brief(
            &mut buf,
            AckReport {
                hold: u32::MAX,
                ..ack
            },
        );
        assert_eq!(parse_brief(&buf).unwrap().hold, u32::MAX);

        assert_eq!(near((1 << 24) + 5, (1 << 24) - 3, 24), (1 << 24) - 3);
        assert_eq!(near((1 << 24) - 3, 5, 24), (1 << 24) + 5);

        let ks = vec![
            Knock {
                port: 41000,
                server: 443,
                nonce: 1,
            },
            Knock {
                port: 41001,
                server: 8443,
                nonce: 2,
            },
        ];
        buf.clear();
        append_knocks(&mut buf, &ks);
        assert_eq!(parse_knocks(&buf), ks);

        buf.clear();
        append_credit(&mut buf, &[(0, 120), (2, 0), (3, 45)]);
        assert_eq!(parse_credit(&buf), vec![(0, 120), (3, 45)]);

        let hint = LineHint {
            bandwidth_bps: 12_500_000.0,
            min_rtt_ms: 85,
            loss: 0.01,
            seen: 0.02,
            all_bps: 25_000_000.0,
        };
        buf.clear();
        append_line(&mut buf, hint);
        assert_eq!(buf.len(), 14);
        let decoded = parse_line(&buf).unwrap();
        assert!((decoded.bandwidth_bps - hint.bandwidth_bps).abs() < 200.0);
        assert_eq!(decoded.min_rtt_ms, 85);
        assert!((decoded.loss - 0.01).abs() < 1e-4);
        assert!((decoded.seen - 0.02).abs() < 1e-4);
        assert!((decoded.all_bps - hint.all_bps).abs() < 200.0);
    }
}
