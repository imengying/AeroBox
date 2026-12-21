//! GF(256) Random Linear Network Coding (RLNC) FEC engine.
//!
//! Uses primitive polynomial `0x11D` (generator `2`), MurmurHash3 fmix64 repair seeds,
//! and supports both Tsubasa coefficient schemes:
//! - Scheme A (`mixed = false`, xorshift64): used by in-session ML-KEM-768 upgrade (`0x0E`).
//! - Scheme B (`mixed = true`, SplitMix64): used by Stream Stripe FEC (`0x07 REPAIR`).

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

/// Length-prefix bytes prepended to every source symbol before coding.
pub const SYM_LEN_HDR: usize = 2;
/// Maximum sources per generation accepted by the single-generation decoder.
const MAX_GEN_K: usize = 1024;
/// Maximum coded symbol size in bytes.
const MAX_SYM_E: usize = 65535;
/// Number of repairs batched per source pass (`v300.05` / `v301.01`).
pub const FEC_TOGETHER: usize = 4;

struct GfTables {
    exp: [u8; 512],
    log: [u8; 256],
    mul: Box<[[u8; 256]; 256]>,
}

static GF: LazyLock<GfTables> = LazyLock::new(|| {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: usize = 1;
    for (i, slot) in exp.iter_mut().enumerate().take(255) {
        *slot = x as u8;
        log[x] = i as u8;
        x <<= 1;
        if (x & 0x100) != 0 {
            x ^= 0x11D;
        }
    }
    for i in 255..512 {
        exp[i] = exp[i - 255];
    }
    let mut mul = Box::new([[0u8; 256]; 256]);
    for c in 1..256 {
        for v in 1..256 {
            mul[c][v] = exp[log[c] as usize + log[v] as usize];
        }
    }
    GfTables { exp, log, mul }
});

#[inline]
fn ginv(a: u8) -> u8 {
    debug_assert_ne!(a, 0);
    let gf = &*GF;
    gf.exp[255 - gf.log[a as usize] as usize]
}

#[inline]
fn add_mul(dst: &mut [u8], src: &[u8], c: u8) {
    if c == 0 {
        return;
    }
    let n = dst.len().min(src.len());
    let dst = &mut dst[..n];
    let src = &src[..n];
    if c == 1 {
        let (d_chunks, d_rem) = dst.as_chunks_mut::<8>();
        let (s_chunks, s_rem) = src.as_chunks::<8>();
        for (dc, sc) in d_chunks.iter_mut().zip(s_chunks.iter()) {
            let a = u64::from_ne_bytes(*dc);
            let b = u64::from_ne_bytes(*sc);
            *dc = (a ^ b).to_ne_bytes();
        }
        for (d, &s) in d_rem.iter_mut().zip(s_rem) {
            *d ^= s;
        }
        return;
    }
    let row = &GF.mul[c as usize];
    let (d_chunks, d_rem) = dst.as_chunks_mut::<8>();
    let (s_chunks, s_rem) = src.as_chunks::<8>();
    for (dc, sc) in d_chunks.iter_mut().zip(s_chunks.iter()) {
        dc[0] ^= row[sc[0] as usize];
        dc[1] ^= row[sc[1] as usize];
        dc[2] ^= row[sc[2] as usize];
        dc[3] ^= row[sc[3] as usize];
        dc[4] ^= row[sc[4] as usize];
        dc[5] ^= row[sc[5] as usize];
        dc[6] ^= row[sc[6] as usize];
        dc[7] ^= row[sc[7] as usize];
    }
    for (d, &s) in d_rem.iter_mut().zip(s_rem) {
        *d ^= row[s as usize];
    }
}

/// Reads `src` once and accumulates `c[k] * src` into up to 4 destination buffers.
fn add_mul_multi(dsts: &mut [&mut [u8]], src: &[u8], coeffs: &[u8]) {
    match dsts {
        [] => {}
        [d0] => add_mul(d0, src, coeffs[0]),
        [d0, d1] => {
            let r0 = &GF.mul[coeffs[0] as usize];
            let r1 = &GF.mul[coeffs[1] as usize];
            let n = src.len().min(d0.len()).min(d1.len());
            for i in 0..n {
                let s = src[i] as usize;
                d0[i] ^= r0[s];
                d1[i] ^= r1[s];
            }
        }
        [d0, d1, d2] => {
            let r0 = &GF.mul[coeffs[0] as usize];
            let r1 = &GF.mul[coeffs[1] as usize];
            let r2 = &GF.mul[coeffs[2] as usize];
            let n = src.len().min(d0.len()).min(d1.len()).min(d2.len());
            for i in 0..n {
                let s = src[i] as usize;
                d0[i] ^= r0[s];
                d1[i] ^= r1[s];
                d2[i] ^= r2[s];
            }
        }
        [d0, d1, d2, d3] => {
            let r0 = &GF.mul[coeffs[0] as usize];
            let r1 = &GF.mul[coeffs[1] as usize];
            let r2 = &GF.mul[coeffs[2] as usize];
            let r3 = &GF.mul[coeffs[3] as usize];
            let n = src
                .len()
                .min(d0.len())
                .min(d1.len())
                .min(d2.len())
                .min(d3.len());
            for i in 0..n {
                let s = src[i] as usize;
                d0[i] ^= r0[s];
                d1[i] ^= r1[s];
                d2[i] ^= r2[s];
                d3[i] ^= r3[s];
            }
        }
        _ => {
            for (d, &c) in dsts.iter_mut().zip(coeffs.iter()) {
                add_mul(d, src, c);
            }
        }
    }
}

/// Accumulates length-prefixed `src` into up to `FEC_TOGETHER` coded symbols in a single pass.
fn accumulate_source_batch(coded: &mut [Vec<u8>], src: &[u8], coeffs: &[u8]) {
    let hi = src.len() >> 8;
    let lo = src.len() & 0xff;
    let mut dst_slices: [&mut [u8]; FEC_TOGETHER] = [&mut [], &mut [], &mut [], &mut []];
    let mut active_coeffs = [0u8; FEC_TOGETHER];
    let mut count = 0usize;
    for (sym, &c) in coded.iter_mut().zip(coeffs.iter()) {
        if c == 0 {
            continue;
        }
        let row = &GF.mul[c as usize];
        sym[0] ^= row[hi];
        sym[1] ^= row[lo];
        let end = (SYM_LEN_HDR + src.len()).min(sym.len());
        if end > SYM_LEN_HDR {
            dst_slices[count] = &mut sym[SYM_LEN_HDR..end];
            active_coeffs[count] = c;
            count += 1;
        }
    }
    if count > 0 {
        add_mul_multi(&mut dst_slices[..count], src, &active_coeffs[..count]);
    }
}

#[inline]
fn scale(v: &mut [u8], c: u8) {
    if c == 1 {
        return;
    }
    if c == 0 {
        v.fill(0);
        return;
    }
    let row = &GF.mul[c as usize];
    for b in v.iter_mut() {
        *b = row[*b as usize];
    }
}

/// MurmurHash3 fmix64 seed hash matching Go `internal/fec.repairSeed`.
#[inline]
fn repair_seed(gen_id: u32, r: usize) -> u32 {
    let mut z = ((gen_id as u64) << 32) | (r as u32 as u64);
    z = (z ^ (z >> 33)).wrapping_mul(0xff51_afd7_ed55_8ccd);
    z = (z ^ (z >> 33)).wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    z ^= z >> 33;
    z as u32
}

fn fill_coeffs(dst: &mut [u8], seed: u32, mixed: bool) {
    if mixed {
        fill_coeffs_mixed(dst, seed);
        return;
    }
    let mut s = ((seed as u64) << 1) | 1;
    for b in dst.iter_mut() {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        let c = s as u8;
        *b = if c == 0 { 1 } else { c };
    }
}

fn fill_coeffs_mixed(dst: &mut [u8], seed: u32) {
    const LO7: u64 = 0x7f7f_7f7f_7f7f_7f7f;
    let mut x = (seed as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let mut i = 0;
    while i < dst.len() {
        x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        let zero = !(((z & LO7).wrapping_add(LO7)) | z | LO7);
        let mut v = z | (zero >> 7);
        let take = (dst.len() - i).min(8);
        if take == 8 {
            dst[i..i + 8].copy_from_slice(&v.to_le_bytes());
        } else {
            for slot in &mut dst[i..i + take] {
                *slot = v as u8;
                v >>= 8;
            }
        }
        i += 8;
    }
}

fn coeffs_for(seed: u32, n: usize, mixed: bool) -> Vec<u8> {
    let mut out = vec![0u8; n];
    fill_coeffs(&mut out, seed, mixed);
    out
}

fn symbol_size(src: &[Vec<u8>]) -> usize {
    src.iter().map(|s| s.len() + SYM_LEN_HDR).max().unwrap_or(0)
}

/// One coded repair symbol (`seed` + GF(256) linear combination bytes).
#[derive(Debug, Clone)]
pub struct Repair {
    pub seed: u32,
    pub coded: Vec<u8>,
}

fn encode_batch(src: &[Vec<u8>], e: usize, r0: usize, n: usize, mixed: bool) -> Vec<Repair> {
    let k = src.len();
    let mut out = Vec::with_capacity(n);
    let mut coeff_buf = vec![0u8; FEC_TOGETHER * k];
    let mut offset = 0;
    while offset < n {
        let batch = (n - offset).min(FEC_TOGETHER);
        let mut seeds = [0u32; FEC_TOGETHER];
        for i in 0..batch {
            let seed = repair_seed(0, r0 + offset + i);
            seeds[i] = seed;
            fill_coeffs(&mut coeff_buf[i * k..(i + 1) * k], seed, mixed);
        }
        let mut coded: Vec<Vec<u8>> = (0..batch).map(|_| vec![0u8; e]).collect();
        let mut src_coeffs = [0u8; FEC_TOGETHER];
        for (j, s) in src.iter().enumerate() {
            for i in 0..batch {
                src_coeffs[i] = coeff_buf[i * k + j];
            }
            accumulate_source_batch(&mut coded, s, &src_coeffs[..batch]);
        }
        for (i, sym) in coded.into_iter().enumerate() {
            out.push(Repair {
                seed: seeds[i],
                coded: sym,
            });
        }
        offset += batch;
    }
    out
}

/// Fixed set of source symbols for on-demand SplitMix64 (`mixed = true`) repair generation
/// used by the stream stripe layer.
pub struct FecBlock {
    e: usize,
    src: Vec<Vec<u8>>,
}

impl FecBlock {
    pub fn new(src: Vec<Vec<u8>>) -> Self {
        let e = symbol_size(&src);
        Self { e, src }
    }

    #[cfg(test)]
    pub fn e(&self) -> usize {
        self.e
    }

    /// Produces `n` SplitMix64 repairs starting at index `r0` (gen `0`).
    pub fn repairs(&self, r0: usize, n: usize) -> Vec<Repair> {
        encode_batch(&self.src, self.e, r0, n, true)
    }
}

/// Generates `n` Scheme A (xorshift64, `mixed = false`) repairs for a single PQ KEM generation.
pub fn encode_kem_repairs(src: &[Vec<u8>], n: usize) -> Vec<Repair> {
    if src.is_empty() || n == 0 {
        return Vec::new();
    }
    let e = symbol_size(src);
    encode_batch(src, e, 0, n, false)
}

/// Rebuilds missing source symbols from SplitMix64 (`mixed = true`) stripe repairs.
pub fn rebuild_mixed(
    have: &[Option<&[u8]>],
    repairs: &[Repair],
    e: usize,
) -> Option<HashMap<usize, Vec<u8>>> {
    rebuild_internal(have, repairs, e, true)
}

fn rebuild_internal(
    have: &[Option<&[u8]>],
    reps: &[Repair],
    e: usize,
    mixed: bool,
) -> Option<HashMap<usize, Vec<u8>>> {
    let missing: Vec<usize> = have
        .iter()
        .enumerate()
        .filter_map(|(i, p)| p.is_none().then_some(i))
        .collect();
    let m = missing.len();
    if m == 0 || reps.len() < m {
        return None;
    }

    let mut picked: Vec<&Repair> = Vec::with_capacity(m);
    let mut rows: Vec<Vec<u8>> = Vec::with_capacity(m);
    let mut a: Vec<Vec<u8>> = Vec::with_capacity(m);
    let mut basis: Vec<Vec<u8>> = Vec::with_capacity(m);
    let mut lead: Vec<usize> = Vec::with_capacity(m);

    for rp in reps {
        if rp.coded.len() != e {
            continue;
        }
        let c = coeffs_for(rp.seed, have.len(), mixed);
        let mut row = Vec::with_capacity(m);
        for &idx in &missing {
            row.push(c[idx]);
        }
        let mut red = row.clone();
        for (j, br) in basis.iter().enumerate() {
            let f = red[lead[j]];
            if f != 0 {
                add_mul(&mut red, br, f);
            }
        }
        let Some(col) = red.iter().position(|&v| v != 0) else {
            continue;
        };
        let inv = ginv(red[col]);
        scale(&mut red, inv);
        basis.push(red);
        lead.push(col);
        picked.push(rp);
        rows.push(c);
        a.push(row);
        if picked.len() == m {
            break;
        }
    }

    if picked.len() < m {
        return None;
    }

    // Subtract known sources from picked repairs in batches of up to FEC_TOGETHER.
    let mut b: Vec<Vec<u8>> = picked.iter().map(|rp| rp.coded.clone()).collect();
    let mut offset = 0;
    let mut src_coeffs = [0u8; FEC_TOGETHER];
    while offset < m {
        let batch = (m - offset).min(FEC_TOGETHER);
        for (i, opt_p) in have.iter().enumerate() {
            let Some(p) = opt_p else { continue };
            for k in 0..batch {
                src_coeffs[k] = rows[offset + k][i];
            }
            let n = p.len().min(e.saturating_sub(SYM_LEN_HDR));
            accumulate_source_batch(
                &mut b[offset..offset + batch],
                &p[..n],
                &src_coeffs[..batch],
            );
        }
        offset += batch;
    }

    // Gauss-Jordan elimination over GF(256).
    for col in 0..m {
        let mut sel = col;
        while sel < m && a[sel][col] == 0 {
            sel += 1;
        }
        if sel == m {
            return None;
        }
        if sel != col {
            a.swap(col, sel);
            b.swap(col, sel);
        }
        let inv = ginv(a[col][col]);
        scale(&mut a[col], inv);
        scale(&mut b[col], inv);
        let pivot_a = a[col].clone();
        let pivot_b = b[col].clone();
        for i in 0..m {
            if i == col {
                continue;
            }
            let f = a[i][col];
            if f != 0 {
                add_mul(&mut a[i], &pivot_a, f);
                add_mul(&mut b[i], &pivot_b, f);
            }
        }
    }

    let mut out = HashMap::with_capacity(m);
    for (t, &idx) in missing.iter().enumerate() {
        if b[t].len() < SYM_LEN_HDR {
            return None;
        }
        let n = u16::from_be_bytes([b[t][0], b[t][1]]) as usize;
        if SYM_LEN_HDR + n > b[t].len() {
            return None;
        }
        out.insert(idx, b[t][SYM_LEN_HDR..SYM_LEN_HDR + n].to_vec());
    }
    Some(out)
}

/// Single-generation Scheme A (xorshift64) RLNC decoder used by in-session ML-KEM-768 upgrade.
#[derive(Default)]
pub struct KemFecDecoder {
    k: usize,
    e: usize,
    known: bool,
    solved: bool,
    have: HashMap<usize, Vec<u8>>,
    repairs: Vec<Repair>,
    repair_seeds: HashSet<u32>,
    delivered: HashSet<usize>,
}

impl KemFecDecoder {
    pub fn add_source(&mut self, idx: usize, payload: &[u8]) -> Vec<(usize, Vec<u8>)> {
        if idx >= MAX_GEN_K || self.solved || (self.known && idx >= self.k) {
            return Vec::new();
        }
        let mut out = Vec::new();
        if self.delivered.insert(idx) {
            self.have.insert(idx, payload.to_vec());
            out.push((idx, payload.to_vec()));
        }
        out.extend(self.try_solve());
        out
    }

    pub fn add_repair(
        &mut self,
        k: usize,
        e: usize,
        seed: u32,
        coded: &[u8],
    ) -> Vec<(usize, Vec<u8>)> {
        if self.solved
            || k == 0
            || k > MAX_GEN_K
            || e == 0
            || e > MAX_SYM_E
            || coded.len() != e
            || (self.known && (k != self.k || e != self.e))
            || self.repair_seeds.contains(&seed)
            || self.repairs.len() >= k + 8
        {
            return Vec::new();
        }
        self.known = true;
        self.k = k;
        self.e = e;
        self.have.retain(|&i, _| i < k);
        self.repair_seeds.insert(seed);
        self.repairs.push(Repair {
            seed,
            coded: coded.to_vec(),
        });
        self.try_solve()
    }

    fn try_solve(&mut self) -> Vec<(usize, Vec<u8>)> {
        if !self.known || self.solved {
            return Vec::new();
        }
        if self.have.len() >= self.k {
            self.solved = true;
            self.release();
            return Vec::new();
        }
        if self.have.len() + self.repairs.len() < self.k {
            return Vec::new();
        }
        let mut have: Vec<Option<&[u8]>> = vec![None; self.k];
        for (&idx, payload) in &self.have {
            if idx < self.k {
                have[idx] = Some(payload.as_slice());
            }
        }
        let Some(sol) = rebuild_internal(&have, &self.repairs, self.e, false) else {
            return Vec::new();
        };
        self.solved = true;
        let mut out = Vec::new();
        for idx in 0..self.k {
            if let Some(p) = sol.get(&idx)
                && self.delivered.insert(idx)
            {
                out.push((idx, p.clone()));
            }
        }
        self.release();
        out
    }

    fn release(&mut self) {
        self.have.clear();
        self.repairs.clear();
        self.repair_seeds.clear();
        self.delivered.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kem_fec_encoder_decoder_recovers_missing_sources_scheme_a() {
        let sources: Vec<Vec<u8>> = (0..8)
            .map(|i| vec![(i * 17 + 3) as u8; 40 + i * 7])
            .collect();
        let repairs = encode_kem_repairs(&sources, 4);
        assert_eq!(repairs.len(), 4);

        let mut dec = KemFecDecoder::default();
        // Deliver only 5 of 8 sources (drop 1, 3, 6).
        for (i, s) in sources.iter().enumerate() {
            if i == 1 || i == 3 || i == 6 {
                continue;
            }
            let r = dec.add_source(i, s);
            assert_eq!(r.len(), 1);
            assert_eq!(r[0].0, i);
        }

        let mut rebuilt = HashMap::new();
        for rep in &repairs {
            for (idx, payload) in
                dec.add_repair(sources.len(), rep.coded.len(), rep.seed, &rep.coded)
            {
                rebuilt.insert(idx, payload);
            }
        }
        assert_eq!(rebuilt.len(), 3);
        assert_eq!(rebuilt[&1], sources[1]);
        assert_eq!(rebuilt[&3], sources[3]);
        assert_eq!(rebuilt[&6], sources[6]);
    }

    #[test]
    fn fec_block_splitmix_recovers_two_halves_stripe() {
        let pkts: Vec<Vec<u8>> = (0..10).map(|i| vec![(i + 1) as u8; 100 + i * 11]).collect();
        let mut halves = Vec::with_capacity(20);
        for p in &pkts {
            let h = p.len().div_ceil(2);
            halves.push(p[..h].to_vec());
            halves.push(p[h..].to_vec());
        }
        let blk = FecBlock::new(halves.clone());
        let reps = blk.repairs(0, 8);

        // Drop packets 2, 5, 8 (6 missing halves).
        let mut have: Vec<Option<&[u8]>> = halves.iter().map(|h| Some(h.as_slice())).collect();
        for dropped in [2usize, 5, 8] {
            have[2 * dropped] = None;
            have[2 * dropped + 1] = None;
        }
        let sol = rebuild_mixed(&have, &reps, blk.e()).expect("stripe rebuild");
        for dropped in [2usize, 5, 8] {
            let mut full = sol[&(2 * dropped)].clone();
            full.extend_from_slice(&sol[&(2 * dropped + 1)]);
            assert_eq!(full, pkts[dropped]);
        }
    }
}
