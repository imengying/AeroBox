//! GF(256) Random Linear Network Coding (RLNC) FEC engine.
//!
//! Uses primitive polynomial `0x11D` (generator `2`), MurmurHash3 fmix64 repair seeds,
//! and supports BOTH Tsubasa coefficient schemes:
//! - Scheme A (`mixed = false`, xorshift64): used by Link FEC (`0x08`/`0x0C`) and PQ KEM (`0x0E`).
//! - Scheme B (`mixed = true`, SplitMix64): used by Stream Stripe FEC (`0x07 REPAIR`).

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

/// Length-prefix bytes prepended to every source symbol before coding.
pub const SYM_LEN_HDR: usize = 2;
/// Maximum sources per generation accepted by the decoder.
pub const MAX_GEN_K: usize = 1024;
/// Maximum coded symbol size in bytes.
pub const MAX_SYM_E: usize = 65535;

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
pub fn ginv(a: u8) -> u8 {
    debug_assert_ne!(a, 0);
    let gf = &*GF;
    gf.exp[255 - gf.log[a as usize] as usize]
}

#[inline]
pub fn add_mul(dst: &mut [u8], src: &[u8], c: u8) {
    if c == 0 {
        return;
    }
    if c == 1 {
        for (d, &s) in dst.iter_mut().zip(src.iter()) {
            *d ^= s;
        }
        return;
    }
    let row = &GF.mul[c as usize];
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d ^= row[s as usize];
    }
}

#[inline]
pub fn scale(v: &mut [u8], c: u8) {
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
pub fn repair_seed(gen_id: u32, r: usize) -> u32 {
    let mut z = ((gen_id as u64) << 32) | (r as u32 as u64);
    z = (z ^ (z >> 33)).wrapping_mul(0xff51_afd7_ed55_8ccd);
    z = (z ^ (z >> 33)).wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    z ^= z >> 33;
    z as u32
}

/// Fills `dst` with non-zero GF(256) coefficients under Scheme A (`mixed = false`)
/// or Scheme B (`mixed = true`).
pub fn fill_coeffs(dst: &mut [u8], seed: u32, mixed: bool) {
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

pub fn coeffs_for(seed: u32, n: usize, mixed: bool) -> Vec<u8> {
    let mut out = vec![0u8; n];
    fill_coeffs(&mut out, seed, mixed);
    out
}

pub fn symbol_size(src: &[Vec<u8>]) -> usize {
    src.iter().map(|s| s.len() + SYM_LEN_HDR).max().unwrap_or(0)
}

/// Metadata accompanying a single Link/PQ repair symbol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RepairMeta {
    pub gen_id: u32,
    pub k: u16,
    pub e: u16,
    pub seed: u32,
    pub mixed: bool,
}

/// One coded repair symbol (used for Stream Stripe `FecBlock`).
#[derive(Debug, Clone)]
pub struct Repair {
    pub seed: u32,
    pub coded: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct Recovered {
    pub gen_id: u32,
    pub idx: usize,
    pub payload: Vec<u8>,
    pub reconstructed: bool,
}

/// Fixed set of source symbols for on-demand SplitMix64 (`mixed = true`) repair generation
/// used by the stream stripe layer.
pub struct FecBlock {
    k: usize,
    e: usize,
    src: Vec<Vec<u8>>,
}

impl FecBlock {
    pub fn new(src: Vec<Vec<u8>>) -> Self {
        let k = src.len();
        let e = symbol_size(&src);
        Self { k, e, src }
    }

    pub fn k(&self) -> usize {
        self.k
    }

    pub fn e(&self) -> usize {
        self.e
    }

    /// Produces `n` SplitMix64 repairs starting at index `r0` (gen `0`).
    pub fn repairs(&self, r0: usize, n: usize) -> Vec<Repair> {
        let mut out = Vec::with_capacity(n);
        let mut coeffs = vec![0u8; self.k];
        for i in 0..n {
            let seed = repair_seed(0, r0 + i);
            fill_coeffs(&mut coeffs, seed, true);
            let mut coded = vec![0u8; self.e];
            for (j, s) in self.src.iter().enumerate() {
                let f = coeffs[j];
                if f == 0 {
                    continue;
                }
                let row = &GF.mul[f as usize];
                coded[0] ^= row[s.len() >> 8];
                coded[1] ^= row[s.len() & 0xff];
                add_mul(&mut coded[SYM_LEN_HDR..SYM_LEN_HDR + s.len()], s, f);
            }
            out.push(Repair { seed, coded });
        }
        out
    }
}

/// Rebuilds missing source symbols from SplitMix64 (`mixed = true`) stripe repairs.
pub fn rebuild_mixed(
    have: &[Option<&[u8]>],
    repairs: &[Repair],
    e: usize,
) -> Option<HashMap<usize, Vec<u8>>> {
    let rows: Vec<RepairRow> = repairs
        .iter()
        .map(|r| RepairRow {
            seed: r.seed,
            coded: r.coded.clone(),
            mixed: true,
        })
        .collect();
    rebuild_internal(have, &rows, e)
}

#[derive(Clone)]
struct RepairRow {
    seed: u32,
    coded: Vec<u8>,
    mixed: bool,
}

fn rebuild_internal(
    have: &[Option<&[u8]>],
    reps: &[RepairRow],
    e: usize,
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

    let mut picked: Vec<&RepairRow> = Vec::with_capacity(m);
    let mut rows: Vec<Vec<u8>> = Vec::with_capacity(m);
    let mut a: Vec<Vec<u8>> = Vec::with_capacity(m);
    let mut basis: Vec<Vec<u8>> = Vec::with_capacity(m);
    let mut lead: Vec<usize> = Vec::with_capacity(m);

    for rp in reps {
        if rp.coded.len() != e {
            continue;
        }
        let c = coeffs_for(rp.seed, have.len(), rp.mixed);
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

    // Subtract known sources from each picked repair.
    let mut b: Vec<Vec<u8>> = Vec::with_capacity(m);
    for (j, rp) in picked.iter().enumerate() {
        let c = &rows[j];
        let mut rhs = rp.coded.clone();
        for (i, opt_p) in have.iter().enumerate() {
            let f = c[i];
            let Some(p) = opt_p else { continue };
            if f == 0 {
                continue;
            }
            let hdr = (p.len() as u16).to_be_bytes();
            add_mul(&mut rhs[..SYM_LEN_HDR], &hdr, f);
            let n = p.len().min(e.saturating_sub(SYM_LEN_HDR));
            if n > 0 {
                add_mul(&mut rhs[SYM_LEN_HDR..SYM_LEN_HDR + n], &p[..n], f);
            }
        }
        b.push(rhs);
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

fn encode_repairs(
    gen_id: u32,
    start_r: usize,
    n: usize,
    src: &[Vec<u8>],
    e: usize,
    mixed: bool,
) -> (Vec<RepairMeta>, Vec<Vec<u8>>) {
    let k = src.len();
    let mut metas = Vec::with_capacity(n);
    let mut coded = Vec::with_capacity(n);
    let mut coeffs = vec![0u8; k];
    for i in 0..n {
        let seed = repair_seed(gen_id, start_r + i);
        fill_coeffs(&mut coeffs, seed, mixed);
        let mut sym = vec![0u8; e];
        for (j, s) in src.iter().enumerate() {
            let f = coeffs[j];
            if f == 0 {
                continue;
            }
            let row = &GF.mul[f as usize];
            sym[0] ^= row[s.len() >> 8];
            sym[1] ^= row[s.len() & 0xff];
            add_mul(&mut sym[SYM_LEN_HDR..SYM_LEN_HDR + s.len()], s, f);
        }
        metas.push(RepairMeta {
            gen_id,
            k: k as u16,
            e: e as u16,
            seed,
            mixed,
        });
        coded.push(sym);
    }
    (metas, coded)
}

struct SealedGen {
    gen_id: u32,
    src: Vec<Vec<u8>>,
    e: usize,
    next_r: usize,
    bytes: usize,
    sealed_at: Instant,
}

/// Generation-based Link/PQ RLNC encoder with optional HARQ retention.
pub struct FecEncoder {
    gen_id: u32,
    cur: Vec<Vec<u8>>,
    keep_gens: usize,
    keep_bytes: usize,
    keep_age: Duration,
    kept: Vec<SealedGen>,
    kept_head: usize,
    kept_bytes: usize,
    pub mixed: bool,
}

impl Default for FecEncoder {
    fn default() -> Self {
        Self::new()
    }
}

impl FecEncoder {
    pub fn new() -> Self {
        Self {
            gen_id: 0,
            cur: Vec::new(),
            keep_gens: 0,
            keep_bytes: 0,
            keep_age: Duration::ZERO,
            kept: Vec::new(),
            kept_head: 0,
            kept_bytes: 0,
            mixed: false,
        }
    }

    pub fn set_retention(&mut self, gens: usize, max_bytes: usize, max_age: Duration) {
        if gens == 0 {
            self.keep_gens = 0;
            self.keep_bytes = 0;
            self.keep_age = Duration::ZERO;
            self.kept.clear();
            self.kept_head = 0;
            self.kept_bytes = 0;
            return;
        }
        self.keep_gens = gens;
        self.keep_bytes = max_bytes;
        self.keep_age = max_age;
        self.trim_kept();
    }

    pub fn expire(&mut self) {
        self.trim_kept();
    }

    pub fn add_source(&mut self, payload: &[u8]) -> (u32, usize) {
        let gen_id = self.gen_id;
        let idx = self.cur.len();
        self.cur.push(payload.to_vec());
        (gen_id, idx)
    }

    pub fn pending(&self) -> usize {
        self.cur.len()
    }

    pub fn seal(&mut self, n: usize) -> (Vec<RepairMeta>, Vec<Vec<u8>>) {
        if self.cur.is_empty() {
            return (Vec::new(), Vec::new());
        }
        let e = symbol_size(&self.cur);
        let (metas, coded) = if n > 0 {
            encode_repairs(self.gen_id, 0, n, &self.cur, e, self.mixed)
        } else {
            (Vec::new(), Vec::new())
        };
        if self.keep_gens > 0 {
            let src = std::mem::take(&mut self.cur);
            let bytes: usize = src.iter().map(Vec::len).sum();
            self.kept.push(SealedGen {
                gen_id: self.gen_id,
                src,
                e,
                next_r: n,
                bytes,
                sealed_at: Instant::now(),
            });
            self.kept_bytes += bytes;
            self.trim_kept();
        } else {
            self.cur.clear();
        }
        self.gen_id = self.gen_id.wrapping_add(1);
        (metas, coded)
    }

    pub fn kept_k(&self, gen_id: u32) -> Option<usize> {
        self.kept_gen(gen_id).map(|sg| sg.src.len())
    }

    pub fn more_repairs(&mut self, gen_id: u32, mut n: usize) -> (Vec<RepairMeta>, Vec<Vec<u8>>) {
        self.trim_kept();
        let mixed = self.mixed;
        let Some(sg) = self.kept_gen_mut(gen_id) else {
            return (Vec::new(), Vec::new());
        };
        let room = (sg.src.len() + 8).saturating_sub(sg.next_r);
        n = n.min(room);
        if n == 0 {
            return (Vec::new(), Vec::new());
        }
        let (metas, coded) = encode_repairs(sg.gen_id, sg.next_r, n, &sg.src, sg.e, mixed);
        sg.next_r += n;
        (metas, coded)
    }

    fn kept_gen(&self, gen_id: u32) -> Option<&SealedGen> {
        let live = self.kept.len().saturating_sub(self.kept_head);
        if live == 0 {
            return None;
        }
        let off = gen_id.wrapping_sub(self.kept[self.kept_head].gen_id) as usize;
        if off >= live {
            return None;
        }
        let sg = &self.kept[self.kept_head + off];
        if !self.keep_age.is_zero() && sg.sealed_at.elapsed() > self.keep_age {
            return None;
        }
        Some(sg)
    }

    fn kept_gen_mut(&mut self, gen_id: u32) -> Option<&mut SealedGen> {
        let live = self.kept.len().saturating_sub(self.kept_head);
        if live == 0 {
            return None;
        }
        let off = gen_id.wrapping_sub(self.kept[self.kept_head].gen_id) as usize;
        if off >= live {
            return None;
        }
        let keep_age = self.keep_age;
        let sg = &mut self.kept[self.kept_head + off];
        if !keep_age.is_zero() && sg.sealed_at.elapsed() > keep_age {
            return None;
        }
        Some(sg)
    }

    fn trim_kept(&mut self) {
        let now = Instant::now();
        while self.kept.len() > self.kept_head {
            let live = self.kept.len() - self.kept_head;
            let stale = !self.keep_age.is_zero()
                && now.saturating_duration_since(self.kept[self.kept_head].sealed_at)
                    > self.keep_age;
            if live <= self.keep_gens
                && (self.keep_bytes == 0 || self.kept_bytes <= self.keep_bytes)
                && !stale
            {
                break;
            }
            self.kept_bytes = self
                .kept_bytes
                .saturating_sub(self.kept[self.kept_head].bytes);
            self.kept[self.kept_head].src.clear();
            self.kept_head += 1;
        }
        if self.kept_head > 0 && self.kept_head >= self.kept.len() - self.kept_head {
            self.kept.drain(..self.kept_head);
            self.kept_head = 0;
        }
    }
}

struct GenState {
    k: usize,
    e: usize,
    known: bool,
    have: HashMap<usize, Vec<u8>>,
    repairs: Vec<RepairRow>,
    repair_ids: HashSet<u32>,
    delivered: HashSet<usize>,
    solved: bool,
    arrived: usize,
    seen_bits: Vec<u64>,
    counted: bool,
    opened: Instant,
    last: Instant,
    solved_at: Option<Instant>,
}

impl GenState {
    fn new(now: Instant) -> Self {
        Self {
            k: 0,
            e: 0,
            known: false,
            have: HashMap::new(),
            repairs: Vec::new(),
            repair_ids: HashSet::new(),
            delivered: HashSet::new(),
            solved: false,
            arrived: 0,
            seen_bits: Vec::new(),
            counted: false,
            opened: now,
            last: now,
            solved_at: None,
        }
    }

    fn arrive(&mut self, idx: usize) {
        let w = idx / 64;
        if self.seen_bits.len() <= w {
            self.seen_bits.resize(w + 1, 0);
        }
        let bit = 1u64 << (idx % 64);
        if (self.seen_bits[w] & bit) == 0 {
            self.seen_bits[w] |= bit;
            self.arrived += 1;
        }
    }

    fn release(&mut self) {
        self.have.clear();
        self.repairs.clear();
        self.repair_ids.clear();
        self.delivered.clear();
    }
}

struct RetiredGen {
    k: usize,
    all: bool,
    delivered: Vec<u64>,
}

impl RetiredGen {
    fn from_gen(gs: Option<&GenState>) -> Self {
        let Some(gs) = gs else {
            return Self {
                k: 0,
                all: false,
                delivered: Vec::new(),
            };
        };
        if gs.solved {
            return Self {
                k: gs.k,
                all: true,
                delivered: Vec::new(),
            };
        }
        let mut rg = Self {
            k: if gs.known { gs.k } else { 0 },
            all: false,
            delivered: Vec::new(),
        };
        for &idx in &gs.delivered {
            rg.take(idx);
        }
        rg
    }

    fn take(&mut self, idx: usize) -> bool {
        if self.all || (self.k > 0 && idx >= self.k) {
            return false;
        }
        let w = idx / 64;
        if self.delivered.len() <= w {
            self.delivered.resize(w + 1, 0);
        }
        let bit = 1u64 << (idx % 64);
        if (self.delivered[w] & bit) != 0 {
            return false;
        }
        self.delivered[w] |= bit;
        true
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Shortfall {
    pub gen_id: u32,
    pub have: usize,
    pub k: usize,
    pub idle: Duration,
    pub unseen: bool,
}

const LATE_GRACE: Duration = Duration::from_millis(200);

/// Generation-based Link/PQ RLNC decoder with HARQ shortfall tracking and loss stats.
pub struct FecDecoder {
    gens: HashMap<u32, GenState>,
    order: Vec<u32>,
    max_gens: usize,
    max_age: Duration,
    retired: HashMap<u32, RetiredGen>,
    retired_list: Vec<u32>,
    newest: u32,
    seen: bool,
    loss_exp: usize,
    loss_rcv: usize,
    avg_k: f64,
    avg_k2: f64,
}

impl FecDecoder {
    pub fn new(max_gens: usize) -> Self {
        Self {
            gens: HashMap::new(),
            order: Vec::new(),
            max_gens: if max_gens == 0 { 64 } else { max_gens },
            max_age: Duration::ZERO,
            retired: HashMap::new(),
            retired_list: Vec::new(),
            newest: 0,
            seen: false,
            loss_exp: 0,
            loss_rcv: 0,
            avg_k: 0.0,
            avg_k2: 0.0,
        }
    }

    pub fn set_retention(&mut self, max_gens: usize, max_age: Duration) {
        self.max_gens = if max_gens == 0 { 64 } else { max_gens };
        self.max_age = max_age;
        self.retire_old(Instant::now());
    }

    pub fn expire(&mut self) {
        let now = Instant::now();
        self.sweep(now);
        self.retire_old(now);
    }

    pub fn newest(&self) -> Option<u32> {
        self.seen.then_some(self.newest)
    }

    pub fn loss_sample(&self) -> (f64, usize) {
        if self.loss_exp == 0 {
            return (0.0, 0);
        }
        let l = (1.0 - (self.loss_rcv as f64) / (self.loss_exp as f64)).max(0.0);
        (l, self.loss_exp)
    }

    pub fn source_k(&self) -> f64 {
        if self.avg_k == 0.0 {
            0.0
        } else {
            self.avg_k2 / self.avg_k
        }
    }

    pub fn shortfalls(&self, max: usize) -> Vec<Shortfall> {
        if max == 0 || self.order.is_empty() {
            return Vec::new();
        }
        let now = Instant::now();
        let mut low = self.newest;
        for &g in &self.order {
            if g < low {
                low = g;
            }
        }
        let span = (4 * self.max_gens) as u32;
        if self.newest.wrapping_sub(low) > span {
            low = self.newest.wrapping_sub(span);
        }
        let mut out = Vec::new();
        let mut g = low;
        while out.len() < max {
            if let Some(gs) = self.gens.get(&g) {
                if !gs.solved {
                    out.push(Shortfall {
                        gen_id: g,
                        have: gs.have.len() + gs.repairs.len(),
                        k: gs.k,
                        idle: now.saturating_duration_since(gs.last),
                        unseen: false,
                    });
                }
            } else if !self.retired.contains_key(&g) {
                out.push(Shortfall {
                    gen_id: g,
                    have: 0,
                    k: 0,
                    idle: Duration::ZERO,
                    unseen: true,
                });
            }
            if g == self.newest {
                break;
            }
            g = g.wrapping_add(1);
        }
        out
    }

    pub fn add_source(&mut self, gen_id: u32, idx: usize, payload: &[u8]) -> Vec<Recovered> {
        if idx >= MAX_GEN_K {
            return Vec::new();
        }
        let now = Instant::now();
        self.sweep(now);
        if !self.ensure_gen(gen_id, now) {
            if let Some(rg) = self.retired.get_mut(&gen_id)
                && rg.take(idx)
            {
                return vec![Recovered {
                    gen_id,
                    idx,
                    payload: payload.to_vec(),
                    reconstructed: false,
                }];
            }
            return Vec::new();
        }
        let mut out = Vec::new();
        {
            let gs = self.gens.get_mut(&gen_id).unwrap();
            if gs.known && idx >= gs.k {
                return Vec::new();
            }
            if gs.solved {
                gs.arrive(idx);
                return Vec::new();
            }
            gs.last = now;
            if gs.delivered.insert(idx) {
                gs.arrive(idx);
                gs.have.insert(idx, payload.to_vec());
                out.push(Recovered {
                    gen_id,
                    idx,
                    payload: payload.to_vec(),
                    reconstructed: false,
                });
            }
        }
        out.extend(self.try_solve(gen_id, now));
        out
    }

    pub fn add_repair(&mut self, meta: RepairMeta, coded: &[u8]) -> Vec<Recovered> {
        let k = meta.k as usize;
        let e = meta.e as usize;
        if k == 0 || k > MAX_GEN_K || e == 0 || e > MAX_SYM_E || coded.len() != e {
            return Vec::new();
        }
        let now = Instant::now();
        self.sweep(now);
        if !self.ensure_gen(meta.gen_id, now) {
            return Vec::new();
        }
        let newly_known;
        {
            let gs = self.gens.get_mut(&meta.gen_id).unwrap();
            if gs.solved {
                return Vec::new();
            }
            if gs.known && (k != gs.k || e != gs.e) {
                return Vec::new();
            }
            if gs.repair_ids.contains(&meta.seed) || gs.repairs.len() >= k + 8 {
                return Vec::new();
            }
            newly_known = !gs.known;
            gs.known = true;
            gs.k = k;
            gs.e = e;
            gs.have.retain(|&i, _| i < k);
            gs.repair_ids.insert(meta.seed);
            gs.repairs.push(RepairRow {
                seed: meta.seed,
                coded: coded.to_vec(),
                mixed: meta.mixed,
            });
            gs.last = now;
        }
        if newly_known {
            self.observe_k(k);
        }
        self.try_solve(meta.gen_id, now)
    }

    fn ensure_gen(&mut self, gen_id: u32, now: Instant) -> bool {
        if self.gens.contains_key(&gen_id) {
            return true;
        }
        if self.retired.contains_key(&gen_id) {
            return false;
        }
        self.gens.insert(gen_id, GenState::new(now));
        self.order.push(gen_id);
        if !self.seen || gen_id > self.newest {
            self.newest = gen_id;
            self.seen = true;
        }
        self.retire_old(now);
        self.gens.contains_key(&gen_id)
    }

    fn try_solve(&mut self, gen_id: u32, now: Instant) -> Vec<Recovered> {
        let (known, solved, k, e, have_len, rep_len) = {
            let Some(gs) = self.gens.get(&gen_id) else {
                return Vec::new();
            };
            (
                gs.known,
                gs.solved,
                gs.k,
                gs.e,
                gs.have.len(),
                gs.repairs.len(),
            )
        };
        if !known || solved {
            return Vec::new();
        }
        if have_len >= k {
            if let Some(gs) = self.gens.get_mut(&gen_id) {
                gs.solved = true;
                let arrived = gs.arrived;
                gs.counted = true;
                gs.release();
                self.fold_loss(k, arrived.min(k));
            }
            return Vec::new();
        }
        if have_len + rep_len < k {
            return Vec::new();
        }

        let sol = {
            let gs = self.gens.get(&gen_id).unwrap();
            let mut have: Vec<Option<&[u8]>> = vec![None; k];
            for (&idx, payload) in &gs.have {
                if idx < k {
                    have[idx] = Some(payload.as_slice());
                }
            }
            rebuild_internal(&have, &gs.repairs, e)
        };
        let Some(sol) = sol else {
            return Vec::new();
        };

        let gs = self.gens.get_mut(&gen_id).unwrap();
        gs.solved = true;
        gs.solved_at = Some(now);
        let mut out = Vec::new();
        for idx in 0..k {
            if let Some(p) = sol.get(&idx)
                && gs.delivered.insert(idx)
            {
                out.push(Recovered {
                    gen_id,
                    idx,
                    payload: p.clone(),
                    reconstructed: true,
                });
            }
        }
        gs.release();
        out
    }

    fn sweep(&mut self, now: Instant) {
        let to_count: Vec<u32> = self
            .gens
            .iter()
            .filter_map(|(&g, gs)| {
                if !gs.counted
                    && let Some(st) = gs.solved_at
                    && now.saturating_duration_since(st) >= LATE_GRACE
                {
                    return Some(g);
                }
                None
            })
            .collect();
        for g in to_count {
            if let Some(gs) = self.gens.get_mut(&g)
                && !gs.counted
            {
                gs.counted = true;
                let (known, k, arrived) = (gs.known, gs.k, gs.arrived);
                if known {
                    self.fold_loss(k, arrived.min(k));
                }
            }
        }
    }

    fn retire_old(&mut self, now: Instant) {
        while !self.order.is_empty() {
            let old = self.order[0];
            let stale = !self.max_age.is_zero()
                && self
                    .gens
                    .get(&old)
                    .is_some_and(|gs| now.saturating_duration_since(gs.opened) > self.max_age);
            if self.order.len() <= self.max_gens && !stale {
                return;
            }
            self.order.remove(0);
            let gs = self.gens.remove(&old);
            if let Some(ref g) = gs
                && !g.counted
            {
                if g.known {
                    self.fold_loss(g.k, g.arrived.min(g.k));
                } else {
                    let est_k = (self.avg_k + 0.5) as usize;
                    if est_k > 0 {
                        self.fold_loss(est_k.max(g.arrived), g.arrived);
                    }
                }
            }
            self.retired.insert(old, RetiredGen::from_gen(gs.as_ref()));
            self.retired_list.push(old);
            if self.retired_list.len() > 4 * self.max_gens {
                let drop_g = self.retired_list.remove(0);
                self.retired.remove(&drop_g);
            }
        }
    }

    fn observe_k(&mut self, k: usize) {
        let kf = k as f64;
        if self.avg_k == 0.0 {
            self.avg_k = kf;
            self.avg_k2 = kf * kf;
        } else {
            self.avg_k += (kf - self.avg_k) / 64.0;
            self.avg_k2 += (kf * kf - self.avg_k2) / 64.0;
        }
    }

    fn fold_loss(&mut self, exp: usize, rcv: usize) {
        self.loss_exp += exp;
        self.loss_rcv += rcv;
        if self.loss_exp > 4096 {
            self.loss_exp /= 2;
            self.loss_rcv /= 2;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fec_encoder_decoder_recovers_missing_sources_scheme_a() {
        let mut enc = FecEncoder::new();
        let sources: Vec<Vec<u8>> = (0..8)
            .map(|i| vec![(i * 17 + 3) as u8; 40 + i * 7])
            .collect();
        for s in &sources {
            enc.add_source(s);
        }
        let (metas, coded) = enc.seal(4);
        assert_eq!(metas.len(), 4);

        let mut dec = FecDecoder::new(8);
        // Deliver only 5 of 8 sources (drop 1, 3, 6).
        for (i, s) in sources.iter().enumerate() {
            if i == 1 || i == 3 || i == 6 {
                continue;
            }
            let r = dec.add_source(0, i, s);
            assert_eq!(r.len(), 1);
            assert!(!r[0].reconstructed);
        }

        let mut rebuilt = HashMap::new();
        for (m, c) in metas.iter().zip(coded.iter()) {
            for r in dec.add_repair(*m, c) {
                if r.reconstructed {
                    rebuilt.insert(r.idx, r.payload);
                }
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
