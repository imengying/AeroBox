//! Wire codec for Tsubasa's reliable stream layer (carried inside `0x0F STREAM`).
//!
//! Uses unsigned LEB128 varints (Go `binary.Uvarint`), NOT QUIC varints.

use crate::stream::tally::{Tally, read_tally};
use crate::{Error, Result};

pub const F_STREAM: u8 = 0x01;
pub const F_MAX_DATA: u8 = 0x03;
pub const F_RESET: u8 = 0x04;
pub const F_OPEN: u8 = 0x05;
pub const F_PING: u8 = 0x06;
pub const F_REPAIR: u8 = 0x07;
pub const F_ACK_FREQ: u8 = 0x09;
pub const F_DATAGRAM: u8 = 0x0A;
pub const F_MEMBER: u8 = 0x0B;
pub const F_SEEN: u8 = 0x0C;
pub const F_TALLY: u8 = 0x0D;
pub const F_WINDOWS: u8 = 0x0E;
pub const F_GONE: u8 = 0x0F;

pub const FLAG_FIN: u8 = 0x01;

pub const STREAM_FRAME_OVERHEAD: usize = 1 + 1 + 10 + 10 + 10;
pub const MEMBER_ROOM: usize = 1 + 2 + 3;
pub const REPAIR_HEADER: usize = 1 + 10 + 2 + 2 + 4 + 3;
pub const SEEN_ROOM: usize = 5;
/// Inline frame capacity avoiding heap allocations for common stream packets (`v301.01`).
pub const INLINE_FRAMES: usize = 4;

/// Stack-backed frame list holding up to [`INLINE_FRAMES`] frames without heap allocation,
/// spilling cleanly to a `Vec` only when a packet carries more frames.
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

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub fn is_inline(&self) -> bool {
        matches!(self, Self::Inline { .. })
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
    Tally(Tally),
    Seen {
        lost: u64,
        of: u64,
    },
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
    },
    Repair {
        first: u64,
        span: u64,
        k: u64,
        seed: u32,
        coded: &'a [u8],
    },
}

pub fn is_report_type(typ: u8) -> bool {
    matches!(typ, F_TALLY | F_SEEN | F_GONE)
}

pub fn append_stream(b: &mut Vec<u8>, id: u64, off: u64, data: &[u8], fin: bool) {
    append_stream_header(b, id, off, data.len() as u64, fin);
    b.extend_from_slice(data);
}

pub fn append_stream_header(b: &mut Vec<u8>, id: u64, off: u64, len: u64, fin: bool) {
    b.push(F_STREAM);
    b.push(if fin { FLAG_FIN } else { 0 });
    put_uv(b, id);
    put_uv(b, off);
    put_uv(b, len);
}

pub fn append_repair(b: &mut Vec<u8>, first: u64, span: u64, k: usize, seed: u32, coded: &[u8]) {
    b.push(F_REPAIR);
    put_uv(b, first);
    put_uv(b, span);
    put_uv(b, k as u64);
    b.extend_from_slice(&seed.to_be_bytes());
    put_uv(b, coded.len() as u64);
    b.extend_from_slice(coded);
}

pub fn append_seen(b: &mut Vec<u8>, lost: u64, of: u64) {
    b.push(F_SEEN);
    put_uv(b, lost);
    put_uv(b, of);
}

pub fn append_member(b: &mut Vec<u8>, index: usize, off: u64) {
    b.push(F_MEMBER);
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

/// Returns the packet without its `0x00 | report_len | reports` prefix (empty if reports-only).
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

/// Parsed stream packet: `(pn, below, report_frames, numbered_frames)`.
/// For reports-only packets, `pn == 0` and `numbered_frames` is empty.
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
        parse_frames(&mut rep_reader, &mut reports, true)?;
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
    if pn == 0 {
        return Err(Error::StreamFrame);
    }
    let mut frames = InlineFrames::new();
    parse_frames(&mut r, &mut frames, false)?;
    Ok(ParsedPacket {
        pn,
        below,
        reports,
        frames,
    })
}

fn parse_frames<'a>(
    r: &mut WireReader<'a>,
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
                let raw = r.bytes(n)?;
                let addr = String::from_utf8_lossy(raw).into_owned();
                StreamFrame::Open { id, addr }
            }
            F_PING => StreamFrame::Ping,
            F_GONE => StreamFrame::Gone,
            F_TALLY => StreamFrame::Tally(read_tally(r)?),
            F_SEEN => {
                let lost = r.uv()?;
                let of = r.uv()?;
                if lost > of {
                    return Err(Error::StreamFrame);
                }
                StreamFrame::Seen { lost, of }
            }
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
            F_MEMBER => {
                let index = r.uv()?;
                let off = r.uv()?;
                StreamFrame::Member { index, off }
            }
            F_REPAIR => {
                let first = r.uv()?;
                let span = r.uv()?;
                let k = r.uv()?;
                let sb = r.bytes(4)?;
                let seed = u32::from_be_bytes(sb.try_into().unwrap());
                let n = r.uv()?.min(1 << 16) as usize;
                let coded = r.bytes(n)?;
                StreamFrame::Repair {
                    first,
                    span,
                    k,
                    seed,
                    coded,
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
    fn inline_frames_stay_inline_up_to_four_and_spill_above() {
        for empty in [&[0u8, 0][..], &[1u8, 0][..]] {
            let p = parse_packet(empty).unwrap();
            assert!(p.reports.is_empty());
            assert!(p.frames.is_empty());
            assert!(p.frames.is_inline());
        }
        let mut rep = Vec::new();
        append_seen(&mut rep, 1, 2);
        for count in 1..=12usize {
            let mut pkt = Vec::new();
            append_report_part(&mut pkt, &rep);
            put_uv(&mut pkt, 7);
            put_uv(&mut pkt, 1);
            for i in 0..count {
                append_datagram(&mut pkt, 3, &[i as u8]);
            }
            let parsed = parse_packet(&pkt).unwrap();
            assert_eq!(parsed.pn, 7);
            assert_eq!(parsed.below, 1);
            assert_eq!(parsed.reports.len(), 1);
            assert!(parsed.reports.is_inline());
            assert_eq!(parsed.frames.len(), count);
            assert_eq!(parsed.frames.is_inline(), count <= INLINE_FRAMES);
        }
    }
}
