//! Wire codec for Tsubasa's reliable stream layer (carried inside `0x0F` / `0x13` STREAM).
//!
//! Uses unsigned LEB128 varints (Go `binary.Uvarint`), NOT QUIC varints.
//! Supports stream frames (`0x10..=0x1F`: brief/whole repairs, fused `LAST`/`LREPAIR`,
//! `AGAIN`, `WAYS`, `COPY`).

use crate::protocol::tsubasa::gf256::repair_seed;
use crate::protocol::tsubasa::stream::tally::{Tally, read_tally};
use crate::protocol::tsubasa::{Error, Result};

pub const F_STREAM: u8 = 0x01;
pub const F_MAX_DATA: u8 = 0x03;
pub const F_RESET: u8 = 0x04;
pub const F_OPEN: u8 = 0x05;
pub const F_PING: u8 = 0x06;
pub const F_REPAIR: u8 = 0x07;
pub const F_ACK_FREQ: u8 = 0x09;
pub const F_DATAGRAM: u8 = 0x0A;
pub const F_MEMBER: u8 = 0x0B;
pub const F_TALLY: u8 = 0x0D;
pub const F_WINDOWS: u8 = 0x0E;
pub const F_GONE: u8 = 0x0F;

// v312 stream frames (`Cap312`):
pub const F_BRIEF_MEMBER: u8 = 0x10;
pub const F_BRIEF_REPAIR: u8 = 0x11;
pub const F_AGAIN: u8 = 0x12;
pub const F_WAYS: u8 = 0x13;
pub const F_WHOLE_REPAIR: u8 = 0x14;
pub const F_COPY: u8 = 0x15;
pub const F_LAST: u8 = 0x18;
pub const F_LAST_REPAIR: u8 = 0x1C;

pub const FLAG_FIN: u8 = 0x01;
pub const FLAG_UNCUT: u8 = 0x01;
pub const FLAG_BRIEF: u8 = 0x02;
/// Maximum valid stream packet number matching upstream `stream.lastNumber` (and QUIC).
pub const LAST_NUMBER: u64 = (1u64 << 62) - 1;

pub const STREAM_FRAME_OVERHEAD: usize = 1 + 1 + 10 + 10 + 10;
pub const MEMBER_ROOM: usize = 1 + 2 + 3;
pub const REPAIR_HEADER: usize = 1 + 10 + 2 + 2 + 4 + 3;
pub const LAST_TAIL: usize = 1 + 2;
/// Inline frame capacity avoiding heap allocations for common stream packets.
pub const INLINE_FRAMES: usize = 4;

#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum InlineFrames<'a> {
    Inline {
        len: usize,
        items: [StreamFrame<'a>; INLINE_FRAMES],
    },
    Heap(Vec<StreamFrame<'a>>),
}

impl<'a> Default for InlineFrames<'a> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> InlineFrames<'a> {
    #[inline]
    pub fn new() -> Self {
        Self::Inline {
            len: 0,
            items: [
                StreamFrame::Ping,
                StreamFrame::Ping,
                StreamFrame::Ping,
                StreamFrame::Ping,
            ],
        }
    }

    #[inline]
    pub fn push(&mut self, frame: StreamFrame<'a>) {
        match self {
            Self::Inline { len, items } => {
                if *len < INLINE_FRAMES {
                    items[*len] = frame;
                    *len += 1;
                } else {
                    let mut v = Vec::with_capacity(INLINE_FRAMES * 2);
                    for slot in items.iter_mut() {
                        v.push(std::mem::replace(slot, StreamFrame::Ping));
                    }
                    v.push(frame);
                    *self = Self::Heap(v);
                }
            }
            Self::Heap(v) => v.push(frame),
        }
    }

    #[inline]
    pub fn as_slice(&self) -> &[StreamFrame<'a>] {
        match self {
            Self::Inline { len, items } => &items[..*len],
            Self::Heap(v) => v.as_slice(),
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.as_slice().len()
    }
}

impl<'a> std::ops::Deref for InlineFrames<'a> {
    type Target = [StreamFrame<'a>];

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl<'a, 'b> IntoIterator for &'b InlineFrames<'a> {
    type Item = &'b StreamFrame<'a>;
    type IntoIter = std::slice::Iter<'b, StreamFrame<'a>>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.as_slice().iter()
    }
}

#[inline]
pub fn put_uv(b: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        b.push((v as u8) | 0x80);
        v >>= 7;
    }
    b.push(v as u8);
}

#[inline]
pub fn uv_len(mut v: u64) -> usize {
    let mut n = 1;
    while v >= 0x80 {
        v >>= 7;
        n += 1;
    }
    n
}

pub struct WireReader<'a> {
    pub b: &'a [u8],
}

impl<'a> WireReader<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Self { b }
    }

    pub fn uv(&mut self) -> Result<u64> {
        let mut x: u64 = 0;
        let mut s: u32 = 0;
        for (i, &byte) in self.b.iter().enumerate() {
            if i == 10 {
                return Err(Error::StreamFrame);
            }
            if byte < 0x80 {
                if i == 9 && byte > 1 {
                    return Err(Error::StreamFrame);
                }
                self.b = &self.b[i + 1..];
                return Ok(x | ((byte as u64) << s));
            }
            x |= ((byte & 0x7f) as u64) << s;
            s += 7;
        }
        Err(Error::StreamFrame)
    }

    pub fn byte(&mut self) -> Result<u8> {
        let (&v, rest) = self.b.split_first().ok_or(Error::StreamFrame)?;
        self.b = rest;
        Ok(v)
    }

    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.b.len() {
            return Err(Error::StreamFrame);
        }
        let (v, rest) = self.b.split_at(n);
        self.b = rest;
        Ok(v)
    }
}

#[derive(Debug, Clone)]
pub enum StreamFrame<'a> {
    Stream {
        fin: bool,
        id: u64,
        off: u64,
        data: &'a [u8],
    },
    MaxData {
        id: u64,
        max: u64,
    },
    Windows {
        stream_win: u64,
        conn_win: u64,
    },
    Reset {
        id: u64,
        code: u8,
    },
    Open {
        id: u64,
        addr: String,
    },
    Ping,
    Gone,
    Copy,
    Again,
    Ways,
    Tally(Tally),
    AckFreq {
        seq: u64,
        every: u64,
        delay_us: u64,
    },
    Datagram {
        id: u64,
        data: &'a [u8],
    },
    Member {
        index: u64,
        off: u64,
        brief: bool,
    },
    Repair {
        first: u64,
        span: u64,
        k: u64,
        seed: u32,
        coded: &'a [u8],
        brief: bool,
        uncut: bool,
    },
}

pub fn is_report_type(typ: u8) -> bool {
    matches!(typ, F_TALLY | F_GONE | F_AGAIN | F_WAYS | F_COPY)
}

pub fn append_stream_header(b: &mut Vec<u8>, id: u64, off: u64, len: u64, fin: bool) {
    b.push(F_STREAM);
    b.push(if fin { FLAG_FIN } else { 0 });
    put_uv(b, id);
    put_uv(b, off);
    put_uv(b, len);
}

#[allow(clippy::too_many_arguments)]
pub fn append_repair(
    b: &mut Vec<u8>,
    first: u64,
    span: u64,
    k: usize,
    brief: bool,
    uncut: bool,
    seed: u32,
    coded: &[u8],
) {
    let (typ, n) = if brief {
        (F_BRIEF_REPAIR, ((k as u64) << 1) | u64::from(uncut))
    } else if uncut {
        (F_WHOLE_REPAIR, k as u64)
    } else {
        (F_REPAIR, k as u64)
    };
    b.push(typ);
    put_uv(b, first);
    put_uv(b, span);
    put_uv(b, n);
    b.extend_from_slice(&seed.to_be_bytes());
    put_uv(b, coded.len() as u64);
    b.extend_from_slice(coded);
}

#[allow(clippy::too_many_arguments)]
pub fn append_last_repair(
    b: &mut Vec<u8>,
    back: u64,
    span: u64,
    k: usize,
    brief: bool,
    uncut: bool,
    r: usize,
    coded: &[u8],
) {
    let mut typ = F_LAST_REPAIR;
    if brief {
        typ |= FLAG_BRIEF;
    }
    if uncut {
        typ |= FLAG_UNCUT;
    }
    b.push(typ);
    b.push((back >> 16) as u8);
    b.push((back >> 8) as u8);
    b.push(back as u8);
    b.extend_from_slice(&(span as u16).to_be_bytes());
    b.push((k - 1) as u8);
    b.extend_from_slice(&(r as u16).to_be_bytes());
    b.extend_from_slice(coded);
}

pub fn append_member(b: &mut Vec<u8>, index: usize, brief: bool, off: u64) {
    b.push(if brief { F_BRIEF_MEMBER } else { F_MEMBER });
    put_uv(b, index as u64);
    put_uv(b, off);
}

pub fn append_datagram(b: &mut Vec<u8>, id: u64, p: &[u8]) {
    b.push(F_DATAGRAM);
    put_uv(b, id);
    put_uv(b, p.len() as u64);
    b.extend_from_slice(p);
}

pub fn append_open(b: &mut Vec<u8>, id: u64, addr: &str) {
    let bytes = addr.as_bytes();
    b.push(F_OPEN);
    put_uv(b, id);
    b.push(bytes.len() as u8);
    b.extend_from_slice(bytes);
}

pub fn append_windows(b: &mut Vec<u8>, stream_win: u64, conn_win: u64) {
    b.push(F_WINDOWS);
    put_uv(b, stream_win);
    put_uv(b, conn_win);
}

pub fn append_max_data(b: &mut Vec<u8>, id: u64, max: u64) {
    b.push(F_MAX_DATA);
    put_uv(b, id);
    put_uv(b, max);
}

pub fn append_ack_freq(b: &mut Vec<u8>, seq: u64, every: u64, delay_us: u64) {
    b.push(F_ACK_FREQ);
    put_uv(b, seq);
    put_uv(b, every);
    put_uv(b, delay_us);
}

pub fn append_reset(b: &mut Vec<u8>, id: u64, code: u8) {
    b.push(F_RESET);
    put_uv(b, id);
    b.push(code);
}

pub fn append_report_part(b: &mut Vec<u8>, reports: &[u8]) {
    if reports.is_empty() {
        return;
    }
    b.push(0);
    put_uv(b, reports.len() as u64);
    b.extend_from_slice(reports);
}

pub fn own_part(p: &[u8]) -> &[u8] {
    if p.is_empty() || p[0] != 0 {
        return p;
    }
    let mut r = WireReader::new(&p[1..]);
    let Ok(n) = r.uv() else { return &[] };
    let n = n as usize;
    if n > r.b.len() {
        return &[];
    }
    &r.b[n..]
}

pub struct ParsedPacket<'a> {
    pub pn: u64,
    pub below: u64,
    pub reports: InlineFrames<'a>,
    pub frames: InlineFrames<'a>,
}

pub fn parse_packet(p: &[u8]) -> Result<ParsedPacket<'_>> {
    let mut r = WireReader::new(p);
    let mut reports = InlineFrames::new();
    if p.first() == Some(&0) {
        let _ = r.byte()?;
        let n = r.uv()? as usize;
        let rep_slice = r.bytes(n)?;
        let mut rep_reader = WireReader::new(rep_slice);
        parse_frames(&mut rep_reader, 0, &mut reports, true)?;
        if r.b.is_empty() {
            return Ok(ParsedPacket {
                pn: 0,
                below: 0,
                reports,
                frames: InlineFrames::new(),
            });
        }
    }
    let pn = r.uv()?;
    let below = r.uv()?;
    if pn == 0 || pn > LAST_NUMBER {
        return Err(Error::StreamFrame);
    }
    let mut frames = InlineFrames::new();
    parse_frames(&mut r, pn, &mut frames, false)?;
    Ok(ParsedPacket {
        pn,
        below,
        reports,
        frames,
    })
}

fn parse_frames<'a>(
    r: &mut WireReader<'a>,
    pn: u64,
    out: &mut InlineFrames<'a>,
    reports: bool,
) -> Result<()> {
    while !r.b.is_empty() {
        let typ = r.byte()?;
        if is_report_type(typ) != reports {
            return Err(Error::StreamFrame);
        }
        let frame = match typ {
            F_STREAM => {
                let flags = r.byte()?;
                let id = r.uv()?;
                let off = r.uv()?;
                let n = r.uv()? as usize;
                let data = r.bytes(n)?;
                StreamFrame::Stream {
                    fin: (flags & FLAG_FIN) != 0,
                    id,
                    off,
                    data,
                }
            }
            F_MAX_DATA => {
                let id = r.uv()?;
                let max = r.uv()?;
                StreamFrame::MaxData { id, max }
            }
            F_WINDOWS => {
                let stream_win = r.uv()?;
                let conn_win = r.uv()?;
                StreamFrame::Windows {
                    stream_win,
                    conn_win,
                }
            }
            F_RESET => {
                let id = r.uv()?;
                let code = r.byte()?;
                StreamFrame::Reset { id, code }
            }
            F_OPEN => {
                let id = r.uv()?;
                let n = r.byte()? as usize;
                let addr_bytes = r.bytes(n)?;
                let addr = String::from_utf8_lossy(addr_bytes).into_owned();
                StreamFrame::Open { id, addr }
            }
            F_PING => StreamFrame::Ping,
            F_GONE => StreamFrame::Gone,
            F_COPY => StreamFrame::Copy,
            F_AGAIN => {
                let _ = r.uv()?;
                StreamFrame::Again
            }
            F_WAYS => {
                let count = r.uv()?;
                for _ in 0..count {
                    let _ = r.byte()?;
                    let _ = r.uv()?;
                }
                StreamFrame::Ways
            }
            F_TALLY => StreamFrame::Tally(read_tally(r)?),
            F_ACK_FREQ => {
                let seq = r.uv()?;
                let every = r.uv()?;
                let delay_us = r.uv()?;
                StreamFrame::AckFreq {
                    seq,
                    every,
                    delay_us,
                }
            }
            F_DATAGRAM => {
                let id = r.uv()?;
                let n = r.uv()? as usize;
                let data = r.bytes(n)?;
                StreamFrame::Datagram { id, data }
            }
            F_MEMBER | F_BRIEF_MEMBER => {
                let index = r.uv()?;
                let off = r.uv()?;
                StreamFrame::Member {
                    index,
                    off,
                    brief: typ == F_BRIEF_MEMBER,
                }
            }
            F_REPAIR | F_BRIEF_REPAIR | F_WHOLE_REPAIR => {
                let brief = typ == F_BRIEF_REPAIR;
                let mut uncut = typ == F_WHOLE_REPAIR;
                let raw_first = r.uv()?;
                let first = if raw_first >= pn { 0 } else { raw_first };
                let span = r.uv()?;
                let raw_k = r.uv()?;
                let k = if brief {
                    uncut = (raw_k & 1) != 0;
                    raw_k >> 1
                } else {
                    raw_k
                };
                let sb = r.bytes(4)?;
                let seed = u32::from_be_bytes([sb[0], sb[1], sb[2], sb[3]]);
                let n = (r.uv()? as usize).min(1 << 16);
                let coded = r.bytes(n)?;
                StreamFrame::Repair {
                    first,
                    span,
                    k,
                    seed,
                    coded,
                    brief,
                    uncut,
                }
            }
            t if (F_LAST..=F_LAST | FLAG_FIN | FLAG_BRIEF).contains(&t) => {
                let fin = (t & FLAG_FIN) != 0;
                let brief = (t & FLAG_BRIEF) != 0;
                let id = r.uv()?;
                let off = r.uv()?;
                if r.b.len() < LAST_TAIL {
                    return Err(Error::StreamFrame);
                }
                let data = r.bytes(r.b.len() - LAST_TAIL)?;
                let tail = r.bytes(LAST_TAIL)?;
                out.push(StreamFrame::Stream { fin, id, off, data });
                StreamFrame::Member {
                    index: tail[0] as u64,
                    off: u16::from_be_bytes([tail[1], tail[2]]) as u64,
                    brief,
                }
            }
            t if (F_LAST_REPAIR..=F_LAST_REPAIR | FLAG_UNCUT | FLAG_BRIEF).contains(&t) => {
                let uncut = (t & FLAG_UNCUT) != 0;
                let brief = (t & FLAG_BRIEF) != 0;
                let h = r.bytes(8)?;
                let back = ((h[0] as u64) << 16) | ((h[1] as u64) << 8) | (h[2] as u64);
                let first = if back == 0 || back >= pn {
                    0
                } else {
                    pn - back
                };
                let span = u16::from_be_bytes([h[3], h[4]]) as u64;
                let k = (h[5] as u64) + 1;
                let r_idx = u16::from_be_bytes([h[6], h[7]]) as usize;
                let coded = r.bytes(r.b.len())?;
                StreamFrame::Repair {
                    first,
                    span,
                    k,
                    seed: repair_seed(0, r_idx),
                    coded,
                    brief,
                    uncut,
                }
            }
            _ => return Err(Error::StreamFrame),
        };
        out.push(frame);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v312_last_and_last_repair_roundtrip() {
        let mut pkt = Vec::new();
        append_report_part(&mut pkt, &[F_COPY, F_AGAIN, 120]);
        put_uv(&mut pkt, 50);
        put_uv(&mut pkt, 10);
        // Fused LAST (STREAM + MEMBER)
        pkt.push(F_LAST | FLAG_FIN | FLAG_BRIEF);
        put_uv(&mut pkt, 3);
        put_uv(&mut pkt, 100);
        pkt.extend_from_slice(b"hello-v312");
        pkt.push(4);
        pkt.extend_from_slice(&12u16.to_be_bytes());

        let parsed = parse_packet(&pkt).unwrap();
        assert_eq!(parsed.pn, 50);
        assert_eq!(parsed.below, 10);
        assert_eq!(parsed.reports.len(), 2);
        assert_eq!(parsed.frames.len(), 2);
        assert!(matches!(
            parsed.frames[0],
            StreamFrame::Stream { fin: true, id: 3, off: 100, data } if data == b"hello-v312"
        ));
        assert!(matches!(
            parsed.frames[1],
            StreamFrame::Member {
                index: 4,
                off: 12,
                brief: true
            }
        ));

        // Fused LAST_REPAIR (uncut)
        let mut rpkt = Vec::new();
        put_uv(&mut rpkt, 100);
        put_uv(&mut rpkt, 20);
        append_last_repair(&mut rpkt, 15, 25, 8, false, true, 3, b"coded-sym");
        let rparsed = parse_packet(&rpkt).unwrap();
        assert_eq!(rparsed.frames.len(), 1);
        assert!(matches!(
            rparsed.frames[0],
            StreamFrame::Repair {
                first: 85,
                span: 25,
                k: 8,
                seed,
                coded,
                brief: false,
                uncut: true,
            } if seed == repair_seed(0, 3) && coded == b"coded-sym"
        ));
    }

    #[test]
    fn rejects_oversized_pn_and_sanitizes_future_repair_first() {
        let mut bad = Vec::new();
        put_uv(&mut bad, LAST_NUMBER + 1);
        put_uv(&mut bad, 0);
        assert!(parse_packet(&bad).is_err());

        let mut raw = Vec::new();
        put_uv(&mut raw, 10);
        put_uv(&mut raw, 0);
        raw.push(F_REPAIR);
        put_uv(&mut raw, 10); // first == pn -> sanitized to 0
        raw.push(2);
        raw.push(1);
        raw.extend_from_slice(&0u32.to_be_bytes());
        put_uv(&mut raw, 4);
        raw.extend_from_slice(b"abcd");
        let parsed = parse_packet(&raw).unwrap();
        assert!(matches!(
            parsed.frames[0],
            StreamFrame::Repair { first: 0, .. }
        ));
    }
}
