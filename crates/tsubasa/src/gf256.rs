//! GF(256) Random Linear Network Coding (RLNC) FEC engine.
//!
//! Uses primitive polynomial `0x11D` (generator `2`), MurmurHash3 fmix64 repair seeds,
//! and supports both Tsubasa coefficient schemes:
//! - Scheme A (`mixed = false`, xorshift64): in-session ML-KEM-768 upgrade (`0x0E`).
//! - Scheme B (`mixed = true`, SplitMix64): stream stripe FEC (`0x07` / `0x11` / `0x14` / `0x1C`).

#[cfg(test)]
use std::collections::HashMap;
use std::sync::LazyLock;

/// Length-prefix bytes prepended to every source symbol before coding.
pub const SYM_LEN_HDR: usize = 2;
/// Maximum sources per generation accepted by the single-generation decoder.
/// Maximum coded symbol size in bytes.
/// Number of repairs batched per source pass.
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

/// MurmurHash3 fmix64 seed hash matching Go `internal/fec.RepairSeed`.
#[inline]
pub(crate) fn repair_seed(gen_id: u32, r: usize) -> u32 {
    let mut z = ((gen_id as u64) << 32) | (r as u32 as u64);
    z = (z ^ (z >> 33)).wrapping_mul(0xff51_afd7_ed55_8ccd);
    z = (z ^ (z >> 33)).wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    z ^= z >> 33;
    z as u32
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

fn symbol_size(src: &[Vec<u8>]) -> usize {
    src.iter().map(|s| s.len() + SYM_LEN_HDR).max().unwrap_or(0)
}

/// One coded repair symbol (`seed` + GF(256) linear combination bytes).
#[derive(Debug, Clone)]
pub struct Repair {
    pub seed: u32,
    pub coded: Vec<u8>,
}

fn encode_batch(src: &[Vec<u8>], e: usize, r0: usize, n: usize) -> Vec<Repair> {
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
            fill_coeffs_mixed(&mut coeff_buf[i * k..(i + 1) * k], seed);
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

/// Sealed source block for Scheme-B (SplitMix64) stream stripe FEC.
pub struct FecBlock {
    src: Vec<Vec<u8>>,
    e: usize,
}

impl FecBlock {
    pub fn new(src: Vec<Vec<u8>>) -> Self {
        let e = symbol_size(&src);
        Self { src, e }
    }

    pub fn k(&self) -> usize {
        self.src.len()
    }

    pub fn e(&self) -> usize {
        self.e
    }

    pub fn source(&self, i: usize) -> &[u8] {
        &self.src[i]
    }

    pub fn repair(&self, r: usize) -> Repair {
        self.repairs(r, 1)
            .pop()
            .expect("non-empty FEC block always yields a repair")
    }

    pub fn repairs(&self, r0: usize, n: usize) -> Vec<Repair> {
        if self.src.is_empty() || n == 0 || self.e == 0 {
            return Vec::new();
        }
        encode_batch(&self.src, self.e, r0, n)
    }
}

/// Rebuilds missing Scheme-B symbols, emitting `(idx, payload)` in ascending index order.
/// Uses single-pass incremental row-echelon elimination, precomputed inverse, and flat scratch buffers.
pub fn rebuild_mixed_each(
    have: &[Option<&[u8]>],
    repairs: &[Repair],
    e: usize,
    emit: impl FnMut(usize, &[u8]),
) -> bool {
    rebuild_internal_each(have, repairs, e, emit)
}

#[cfg(test)]
pub fn rebuild_mixed(
    have: &[Option<&[u8]>],
    repairs: &[Repair],
    e: usize,
) -> Option<HashMap<usize, Vec<u8>>> {
    let mut out = HashMap::new();
    let ok = rebuild_mixed_each(have, repairs, e, |idx, sym| {
        out.insert(idx, sym.to_vec());
    });
    ok.then_some(out)
}

fn rebuild_internal_each(
    have: &[Option<&[u8]>],
    repairs: &[Repair],
    e: usize,
    mut emit: impl FnMut(usize, &[u8]),
) -> bool {
    let k = have.len();
    let mut missing = Vec::new();
    for (i, slot) in have.iter().enumerate() {
        if slot.is_none() {
            missing.push(i);
        }
    }
    let m = missing.len();
    if m == 0 || repairs.len() < m || e < SYM_LEN_HDR {
        return false;
    }

    // Single flat work buffer: m rows * (k coeffs + m ops + m reduced).
    let row_stride = k + 2 * m;
    let mut work = vec![0u8; m * row_stride];
    let mut picked: Vec<&[u8]> = Vec::with_capacity(m);
    let mut lead: Vec<usize> = Vec::with_capacity(m);

    for rep in repairs {
        if rep.coded.len() != e {
            continue;
        }
        let r_idx = picked.len();
        let base = r_idx * row_stride;
        fill_coeffs_mixed(&mut work[base..base + k], rep.seed);

        work[base + k..base + k + m].fill(0);
        work[base + k + r_idx] = 1;
        for (t, &idx) in missing.iter().enumerate() {
            work[base + k + m + t] = work[base + idx];
        }

        for j in 0..r_idx {
            let j_base = j * row_stride;
            let pivot_col = lead[j];
            let f = work[base + k + m + pivot_col];
            if f != 0 {
                let (prev_part, cur_part) = work.split_at_mut(base);
                let br = &prev_part[j_base + k + m..j_base + k + 2 * m];
                let a_j = &prev_part[j_base + k..j_base + k + j + 1];
                add_mul(&mut cur_part[k + m..k + 2 * m], br, f);
                add_mul(&mut cur_part[k..k + j + 1], a_j, f);
            }
        }

        let Some(col) = (0..m).find(|&t| work[base + k + m + t] != 0) else {
            continue;
        };
        let unit = ginv(work[base + k + m + col]);
        scale(&mut work[base + k + m..base + k + 2 * m], unit);
        scale(&mut work[base + k..base + k + r_idx + 1], unit);

        lead.push(col);
        picked.push(&rep.coded);
        if picked.len() == m {
            break;
        }
    }
    if picked.len() < m {
        return false;
    }

    // Back-substitute basis -> compute inverse rows directly in `ops`, then map by `lead[i]`.
    for i in (0..m).rev() {
        for j in (i + 1)..m {
            let f = work[i * row_stride + k + m + lead[j]];
            if f != 0 {
                let (head, tail) = work.split_at_mut(j * row_stride);
                let ops_j = &tail[k..k + m];
                let ops_i = &mut head[i * row_stride + k..i * row_stride + k + m];
                add_mul(ops_i, ops_j, f);
            }
        }
    }
    let mut inv_row_for_missing = vec![0usize; m];
    for (i, &col) in lead.iter().enumerate() {
        inv_row_for_missing[col] = i;
    }

    // Build RHS in flat scratch buffer and subtract arrived sources.
    let mut rhs = vec![0u8; m * e];
    for (j, coded) in picked.iter().enumerate() {
        rhs[j * e..(j + 1) * e].copy_from_slice(coded);
    }
    for (i, slot) in have.iter().enumerate() {
        let Some(src) = slot else { continue };
        let hi = (src.len() >> 8) as u8;
        let lo = (src.len() & 0xff) as u8;
        let copy_len = src.len().min(e - SYM_LEN_HDR);
        for j in 0..m {
            let c = work[j * row_stride + i];
            if c == 0 {
                continue;
            }
            let row = &GF.mul[c as usize];
            let dst = &mut rhs[j * e..(j + 1) * e];
            dst[0] ^= row[hi as usize];
            dst[1] ^= row[lo as usize];
            if copy_len > 0 {
                add_mul(
                    &mut dst[SYM_LEN_HDR..SYM_LEN_HDR + copy_len],
                    &src[..copy_len],
                    c,
                );
            }
        }
    }

    // Apply precomputed inverse `inv * rhs` into flat output buffer.
    let mut out = vec![0u8; m * e];
    for (t, &ops_row_idx) in inv_row_for_missing.iter().enumerate() {
        let inv_row = &work[ops_row_idx * row_stride + k..ops_row_idx * row_stride + k + m];
        let dst = &mut out[t * e..(t + 1) * e];
        for (j, &c) in inv_row.iter().enumerate() {
            if c != 0 {
                add_mul(dst, &rhs[j * e..(j + 1) * e], c);
            }
        }
    }

    for t in 0..m {
        let sym = &out[t * e..(t + 1) * e];
        let n = u16::from_be_bytes([sym[0], sym[1]]) as usize;
        if SYM_LEN_HDR + n > sym.len() {
            return false;
        }
    }
    for (t, &idx) in missing.iter().enumerate() {
        let sym = &out[t * e..(t + 1) * e];
        let n = u16::from_be_bytes([sym[0], sym[1]]) as usize;
        emit(idx, &sym[SYM_LEN_HDR..SYM_LEN_HDR + n]);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fec_block_splitmix_recovers_two_halves_and_whole_stripe() {
        let pkts: Vec<Vec<u8>> = (0..10).map(|i| vec![(i + 1) as u8; 100 + i * 11]).collect();

        let mut halves = Vec::with_capacity(20);
        for p in &pkts {
            let h = p.len().div_ceil(2);
            halves.push(p[..h].to_vec());
            halves.push(p[h..].to_vec());
        }
        let blk = FecBlock::new(halves.clone());
        let reps = blk.repairs(0, 8);
        let mut have: Vec<Option<&[u8]>> = halves.iter().map(|h| Some(h.as_slice())).collect();
        for dropped in [2usize, 5, 8] {
            have[2 * dropped] = None;
            have[2 * dropped + 1] = None;
        }
        let sol = rebuild_mixed(&have, &reps, blk.e()).expect("two-halves rebuild");
        for dropped in [2usize, 5, 8] {
            let mut full = sol[&(2 * dropped)].clone();
            full.extend_from_slice(&sol[&(2 * dropped + 1)]);
            assert_eq!(full, pkts[dropped]);
        }

        let whole_blk = FecBlock::new(pkts.clone());
        let whole_reps = whole_blk.repairs(0, 4);
        let mut whole_have: Vec<Option<&[u8]>> = pkts.iter().map(|p| Some(p.as_slice())).collect();
        for dropped in [0usize, 4, 9] {
            whole_have[dropped] = None;
        }
        let whole_sol =
            rebuild_mixed(&whole_have, &whole_reps, whole_blk.e()).expect("whole rebuild");
        for dropped in [0usize, 4, 9] {
            assert_eq!(whole_sol[&dropped], pkts[dropped]);
        }
    }
}
