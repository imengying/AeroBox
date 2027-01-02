//! 1-RTT post-quantum handshake in pieces (`crypto/pieces.go`, v313+).
//!
//! Splits the ML-KEM-768 encapsulation key (in Handshake-Init) and ciphertext
//! (in Handshake-Resp) into `8..=10` GF(256)-coded pieces carried in `FIELD_PIECE`,
//! completing PQ key establishment in one round trip over bare and obfuscated UDP.

use std::net::IpAddr;

use crate::protocol::tsubasa::gf256::{FecBlock, Repair, rebuild_mixed_each, repair_seed};

use super::{FIELD_LONG_PIECE, FIELD_PIECE, find_field, random_bytes};

pub(super) const PIECES_LEAST: usize = 8;
pub(super) const PIECES_MOST: usize = 10;
pub(super) const THIRDS: usize = 3;
pub(super) const PIECE_HEAD: usize = 4; // type(1) + len(1) + n(1) + idx(1)
pub(super) const ANSWERED_FOR: i64 = 30;

/// Produces source pieces followed by GF(256) repair pieces on demand.
pub(super) struct Cut {
    block: FecBlock,
    next: usize,
}

impl Cut {
    pub(super) fn new(value: &[u8], n: usize) -> Self {
        let each = value.len().div_ceil(n);
        let mut padded = vec![0u8; n * each];
        padded[..value.len()].copy_from_slice(value);
        let src: Vec<Vec<u8>> = padded.chunks_exact(each).map(|c| c.to_vec()).collect();
        Self {
            block: FecBlock::new(src),
            next: 0,
        }
    }

    pub(super) fn random_cut(value: &[u8]) -> Self {
        let pick = random_bytes::<1>().map(|b| b[0] as usize).unwrap_or(0);
        let n = PIECES_LEAST + (pick % (PIECES_MOST - PIECES_LEAST + 1));
        Self::new(value, n)
    }

    pub(super) fn in_thirds(value: &[u8]) -> Self {
        Self::new(value, THIRDS)
    }

    pub(super) fn k(&self) -> usize {
        self.block.k()
    }

    fn is_long(&self) -> bool {
        2 + self.block.e() > u8::MAX as usize
    }

    pub(super) fn room(&self) -> usize {
        if self.is_long() {
            // `FIELD_LONG_PIECE(1) | len=2(1) | n(1) | i(1) | FIELD_END(0)` + tail payload.
            PIECE_HEAD + 1 + self.block.e()
        } else {
            PIECE_HEAD + self.block.e()
        }
    }

    pub(super) fn put(&mut self, dst: &mut [u8]) {
        let n = self.block.k();
        let i = self.next & 0xff;
        self.next = self.next.wrapping_add(1);
        let piece_owned;
        let p: &[u8] = if i < n {
            self.block.source(i)
        } else {
            piece_owned = self.block.repair(i - n).coded;
            &piece_owned
        };
        if self.is_long() {
            dst[0] = FIELD_LONG_PIECE;
            dst[1] = 2;
            dst[2] = n as u8;
            dst[3] = i as u8;
            let start = dst.len() - p.len();
            dst[start..].copy_from_slice(p);
            return;
        }
        dst[0] = FIELD_PIECE;
        dst[1] = (2 + p.len()) as u8;
        dst[2] = n as u8;
        dst[3] = i as u8;
        dst[PIECE_HEAD..PIECE_HEAD + p.len()].copy_from_slice(p);
    }
}

pub(super) fn piece_len(size: usize, n: usize, i: usize) -> usize {
    let each = size.div_ceil(n);
    if i >= n { each + 2 } else { each }
}

/// Extracts either a `FIELD_LONG_PIECE` (CapThirds) or regular `FIELD_PIECE` payload
/// normalized as `[n, i, payload..]`.
pub(super) fn piece_in(fields: &[u8], size: usize) -> Option<Vec<u8>> {
    if let Some(h) = find_field(fields, FIELD_LONG_PIECE)
        && h.len() == 2
        && h[0] != 0
    {
        let n = piece_len(size, h[0] as usize, h[1] as usize);
        if n <= fields.len() {
            let mut out = Vec::with_capacity(2 + n);
            out.extend_from_slice(h);
            out.extend_from_slice(&fields[fields.len() - n..]);
            return Some(out);
        }
        return None;
    }
    find_field(fields, FIELD_PIECE).map(ToOwned::to_owned)
}

/// Reassembles a `size`-byte value from source and repair `FIELD_PIECE` payloads.
pub(super) struct Pieces {
    size: usize,
    have: Vec<Option<Vec<u8>>>,
    sums: Vec<Repair>,
    had: [u64; 4],
}

impl Pieces {
    pub(super) fn new(size: usize) -> Self {
        Self {
            size,
            have: Vec::new(),
            sums: Vec::new(),
            had: [0u64; 4],
        }
    }

    pub(super) fn n(&self) -> usize {
        self.have.len()
    }

    pub(super) fn add(&mut self, v: &[u8]) -> bool {
        if v.len() < 2 {
            return false;
        }
        let n = v[0] as usize;
        if n == 0 || n > 2 * PIECES_MOST {
            return false;
        }
        let i = v[1] as usize;
        if self.have.is_empty() {
            self.have = vec![None; n];
        }
        let want = piece_len(self.size, n, i);
        if n != self.have.len() || v.len() - 2 != want || ((self.had[i / 64] >> (i % 64)) & 1) != 0
        {
            return false;
        }
        self.had[i / 64] |= 1u64 << (i % 64);
        let payload = v[2..].to_vec();
        if i < n {
            self.have[i] = Some(payload);
        } else {
            self.sums.push(Repair {
                seed: repair_seed(0, i - n),
                coded: payload,
            });
        }
        true
    }

    pub(super) fn whole(&mut self) -> Option<Vec<u8>> {
        let n = self.have.len();
        if n == 0 {
            return None;
        }
        let missing = self.have.iter().filter(|s| s.is_none()).count();
        if missing > 0 {
            if self.sums.len() < missing {
                return None;
            }
            let e = self.size.div_ceil(n) + 2;
            let have_refs: Vec<Option<&[u8]>> = self.have.iter().map(|o| o.as_deref()).collect();
            let mut recovered: Vec<(usize, Vec<u8>)> = Vec::with_capacity(missing);
            let ok = rebuild_mixed_each(&have_refs, &self.sums, e, |idx, sym| {
                recovered.push((idx, sym.to_vec()));
            });
            if !ok {
                return None;
            }
            for (idx, sym) in recovered {
                self.have[idx] = Some(sym);
            }
        }
        let mut joined = Vec::with_capacity(self.size + n);
        for slot in &self.have {
            joined.extend_from_slice(slot.as_deref()?);
        }
        if joined.len() < self.size {
            return None;
        }
        joined.truncate(self.size);
        Some(joined)
    }

    pub(super) fn clear_buffers(&mut self) {
        let n = self.have.len();
        self.have = vec![None; n];
        self.sums.clear();
    }
}

/// Server-side in-progress or recently answered handshake-in-pieces state.
pub(super) struct Began {
    pub(super) from: IpAddr,
    pub(super) key: usize,
    pub(super) in_pieces: Pieces,
    pub(super) out: Option<Cut>,
    pub(super) eph_s: [u8; 32],
    pub(super) sid: u32,
    pub(super) version: u8,
}
