//! Two-halves SplitMix64 stripe FEC for Tsubasa's reliable stream layer.

use std::collections::VecDeque;
use std::time::Duration;

use crate::protocol::tsubasa::gf256::{FecBlock, Repair, rebuild_mixed_each};

pub const STRIPE_MIN: usize = 64;
pub const STRIPE_MAX: usize = 256;
pub const MAX_STRIPE_SPAN: u64 = 4 * STRIPE_MAX as u64;
pub const STRIPE_QUIET: Duration = Duration::from_millis(2);
pub const SURE: f64 = 0.97;
pub const BULK: f64 = 0.50;
pub const SMALL_BYTES: usize = 512;
pub const CERTAIN: f64 = 0.999;
pub const MAX_LOSS: f64 = 0.80;
pub const REPORT_REPEAT: usize = 3;
pub const MARK_DELAY: Duration = Duration::from_secs(1);
pub const MAX_RECV_SPAN: u64 = 1 << 18;
pub const MAX_RECV_SETS: usize = 1 << 12;

const LOSS_SPAN: usize = 512;
const LOSS_RECENT: usize = 64;

/// Sliding packet-loss estimator used to size stream stripe repairs.
#[derive(Default, Clone, Copy)]
pub struct LossShare {
    pub share: f64,
    pub seen: usize,
    recent: u64,
    filled: usize,
    settle: usize,
}

impl LossShare {
    pub fn fates(&mut self, n: usize, lost: usize) {
        for i in 0..n {
            let is_lost = lost > 0 && ((i + 1) * lost / n) > (i * lost / n);
            self.fate(is_lost);
        }
    }

    pub fn fate(&mut self, lost: bool) {
        let x = if lost { 1.0 } else { 0.0 };
        if self.seen < LOSS_SPAN {
            self.seen += 1;
        }
        self.share += (x - self.share) / (self.seen as f64);
        self.recent <<= 1;
        if lost {
            self.recent |= 1;
        }
        if self.filled < LOSS_RECENT {
            self.filled += 1;
        }
        if self.filled < LOSS_RECENT {
            return;
        }
        let late = (self.recent.count_ones() as f64) / (LOSS_RECENT as f64);
        if self.settle > 0 {
            self.settle -= 1;
            if self.settle == 0 {
                self.share = late;
                self.seen = LOSS_RECENT;
            }
            return;
        }
        if self.seen > LOSS_RECENT {
            let p = self
                .share
                .clamp(1.0 / LOSS_RECENT as f64, 1.0 - 1.0 / LOSS_RECENT as f64);
            let d = late - self.share;
            if d * d > 9.0 * p * (1.0 - p) / LOSS_RECENT as f64 {
                self.share = late;
                self.seen = LOSS_RECENT;
                self.settle = LOSS_RECENT;
            }
        }
    }

    pub fn sized(&self, margin: bool) -> f64 {
        let mut p = self.share;
        if margin && self.seen > 0 && p > 0.0 && p < 1.0 {
            p += (p * (1.0 - p) / (self.seen as f64)).sqrt();
        }
        p.min(MAX_LOSS)
    }
}

/// Sender's state for a single stripe of stream packets.
pub struct SenderStripe {
    pub first: u64,
    pub span: u64,
    pub k: usize,
    pub uncut: bool,
    pub brief: bool,
    pub member_pns: Vec<u64>,
    pub member_bytes: Vec<Vec<u8>>,
    pub size: usize,
    pub rep_pns: Vec<u64>,
    pub heard: usize,
    pub closed: bool,
    pub done: bool,
    pub block: Option<FecBlock>,
    pub next_r: usize,
    pub ready: VecDeque<Repair>,
    pub fly: usize,
    pub must: usize,
    pub rep_fly: usize,
    pub got: usize,
    pub rep_got: usize,
    pub aim: f64,
    pub ahead: bool,
    pub poke: usize,
    pub tail: bool,
    pub burst_rate: f64,
}

impl SenderStripe {
    pub fn new(first: u64) -> Self {
        Self {
            first,
            span: 0,
            k: 0,
            uncut: false,
            brief: false,
            member_pns: Vec::new(),
            member_bytes: Vec::new(),
            size: 0,
            rep_pns: Vec::new(),
            heard: 0,
            closed: false,
            done: false,
            block: None,
            next_r: 0,
            ready: VecDeque::new(),
            fly: 0,
            must: 0,
            rep_fly: 0,
            got: 0,
            rep_got: 0,
            aim: 0.0,
            ahead: false,
            poke: 0,
            tail: false,
            burst_rate: 0.0,
        }
    }

    pub fn missing(&self) -> usize {
        self.k.saturating_sub(self.fly + self.got)
    }

    #[inline]
    pub fn cut(&self) -> usize {
        if self.uncut { 1 } else { 2 }
    }

    pub fn need(&self) -> isize {
        (self.cut() * self.missing()) as isize - (self.rep_got as isize)
    }

    pub fn sure_conf(&self) -> f64 {
        if self.size <= SMALL_BYTES {
            CERTAIN
        } else {
            SURE
        }
    }

    pub fn is_settled(&self) -> bool {
        if !self.closed || self.fly > 0 {
            return false;
        }
        if self.missing() == 0 {
            return true;
        }
        self.must == 0 && self.rep_fly == 0 && self.aim == 0.0 && self.poke == 0
    }

    /// Lazily splits all member `ownPart` packets into two halves and generates the next repair,
    /// computing up to `batch` repairs in one pass over the sources (`v300.05` / `v301.01`).
    pub fn next_repair_batched(&mut self, batch: usize) -> (usize, u32, Vec<u8>) {
        if self.block.is_none() {
            let src = if self.uncut {
                std::mem::take(&mut self.member_bytes)
            } else {
                let mut halves = Vec::with_capacity(2 * self.member_bytes.len());
                for p in &self.member_bytes {
                    let h = p.len().div_ceil(2);
                    halves.push(p[..h].to_vec());
                    halves.push(p[h..].to_vec());
                }
                self.member_bytes.clear();
                halves
            };
            self.block = Some(FecBlock::new(src));
        }
        if self.ready.is_empty() {
            let blk = self.block.as_ref().unwrap();
            let reps = blk.repairs(self.next_r, batch.max(1));
            self.ready.extend(reps);
        }
        let nth = self.next_r;
        let rep = self.ready.pop_front().unwrap();
        self.next_r += 1;
        (nth, rep.seed, rep.coded)
    }

    pub fn release(&mut self) {
        self.done = true;
        self.aim = 0.0;
        self.poke = 0;
        self.member_bytes.clear();
        self.block = None;
        self.ready.clear();
    }
}

/// Probability that `reps` repairs in flight + `srcs` source packets in flight cover `need`
/// missing halves under independent packet loss `p`.
pub fn covered(p: f64, need: isize, srcs: usize, reps: usize) -> f64 {
    if need <= 0 && srcs == 0 {
        return 1.0;
    }
    if p <= 0.0 {
        return if (reps as isize) >= need { 1.0 } else { 0.0 };
    }
    if (reps as isize) < need {
        return 0.0;
    }
    let mut at_least = binom_row(reps, 1.0 - p);
    let mut sum = 0.0;
    for m in (0..=reps).rev() {
        sum += at_least[m];
        at_least[m] = sum;
    }
    let at = |m: isize| -> f64 {
        if m <= 0 {
            1.0
        } else if (m as usize) > reps {
            0.0
        } else {
            at_least[m as usize]
        }
    };
    if srcs == 0 {
        return at(need);
    }
    let mut chance = 0.0;
    for (y, py) in binom_row(srcs, p).into_iter().enumerate() {
        if py > 0.0 {
            chance += py * at(need + 2 * (y as isize));
        }
    }
    chance
}

fn binom_row(n: usize, q: f64) -> Vec<f64> {
    let mut row = vec![0.0; n + 1];
    if n == 0 {
        row[0] = 1.0;
        return row;
    }
    if q <= 0.0 {
        row[0] = 1.0;
        return row;
    }
    if q >= 1.0 {
        row[n] = 1.0;
        return row;
    }
    let mode = (((n + 1) as f64) * q).floor() as usize;
    let mode = mode.min(n);
    let lg = |x: usize| lgamma_int(x + 1);
    row[mode] = (lg(n) - lg(mode) - lg(n - mode)
        + (mode as f64) * q.ln()
        + ((n - mode) as f64) * (-q).ln_1p())
    .exp();
    let odds = q / (1.0 - q);
    for i in mode..n {
        row[i + 1] = row[i] * ((n - i) as f64) / ((i + 1) as f64) * odds;
    }
    for i in (1..=mode).rev() {
        row[i - 1] = row[i] * (i as f64) / ((n - i + 1) as f64) / odds;
    }
    row
}

/// Exact `ln((n-1)!)` for small/medium integer arguments via Stirling / direct sum.
fn lgamma_int(n: usize) -> f64 {
    if n <= 2 {
        return 0.0;
    }
    if n <= 64 {
        let mut s = 0.0;
        for k in 2..n {
            s += (k as f64).ln();
        }
        return s;
    }
    let x = (n - 1) as f64;
    x * x.ln() - x + 0.5 * (2.0 * std::f64::consts::PI * x).ln() + 1.0 / (12.0 * x)
}

// ---- Receiver side ----

#[derive(Default, Clone)]
pub struct RecvSlot {
    pub got: bool,
    pub b: Option<Vec<u8>>,
    pub first: u64,
    pub index: usize,
}

/// Sliding store of packets received at and above the peer's watermark.
pub struct RecvStore {
    pub base: u64,
    pub slots: Vec<RecvSlot>,
    pub held: usize,
}

impl Default for RecvStore {
    fn default() -> Self {
        Self::new()
    }
}

impl RecvStore {
    pub fn new() -> Self {
        Self {
            base: 1,
            slots: Vec::new(),
            held: 0,
        }
    }

    pub fn advance(&mut self, w: u64) {
        if w <= self.base {
            return;
        }
        let n = ((w - self.base) as usize).min(self.slots.len());
        for sl in &mut self.slots[..n] {
            if let Some(b) = sl.b.take() {
                self.held = self.held.saturating_sub(b.len());
            }
        }
        self.slots.drain(..n);
        self.base = w;
    }

    pub fn got(&self, pn: u64) -> bool {
        if pn < self.base {
            return true;
        }
        let i = (pn - self.base) as usize;
        i < self.slots.len() && self.slots[i].got
    }

    pub fn put(&mut self, pn: u64, b: Option<Vec<u8>>, first: u64, index: usize) -> bool {
        if pn < self.base {
            return true;
        }
        let i = pn - self.base;
        if i >= MAX_RECV_SPAN {
            return false;
        }
        let i = i as usize;
        if self.slots.len() <= i {
            self.slots.resize_with(i + 1, RecvSlot::default);
        }
        if !self.slots[i].got {
            if let Some(ref bytes) = b {
                self.held += bytes.len();
            }
            self.slots[i] = RecvSlot {
                got: true,
                b,
                first,
                index,
            };
        }
        true
    }

    pub fn slot(&self, pn: u64) -> Option<&RecvSlot> {
        if pn < self.base {
            return None;
        }
        self.slots.get((pn - self.base) as usize)
    }

    pub fn slot_mut(&mut self, pn: u64) -> Option<&mut RecvSlot> {
        if pn < self.base {
            return None;
        }
        self.slots.get_mut((pn - self.base) as usize)
    }
}

pub struct RecvSet {
    pub first: u64,
    pub span: u64,
    pub k: usize,
    pub e: usize,
    pub got: usize,
    pub brief: bool,
    pub uncut: bool,
    pub whole: bool,
    pub repairs: Vec<Repair>,
}

impl RecvSet {
    pub fn new(first: u64, brief: bool) -> Self {
        Self {
            first,
            span: 0,
            k: 0,
            e: 0,
            got: 0,
            brief,
            uncut: false,
            whole: false,
            repairs: Vec::new(),
        }
    }

    /// Attempts to rebuild missing packets of this stripe from `store`, supporting both
    /// whole-packet (`uncut == true`) and two-halves (`uncut == false`) stripes.
    pub fn try_rebuild(&mut self, store: &mut RecvStore) -> Option<Vec<Vec<u8>>> {
        if self.k == 0 || self.whole {
            return None;
        }
        let cut = if self.uncut { 1 } else { 2 };
        // Even if all received members are distinct we still need this many repairs.
        if self.repairs.len() < cut * self.k.saturating_sub(self.got) {
            return None;
        }
        let mut have: Vec<Option<&[u8]>> = vec![None; self.k];
        let mut missing = self.k;
        for pn in self.first..=self.first + self.span {
            if let Some(sl) = store.slot(pn)
                && sl.got
                && sl.first == self.first
                && sl.index < self.k
                && have[sl.index].is_none()
            {
                have[sl.index] = Some(sl.b.as_deref()?);
                missing -= 1;
            }
        }
        if missing == 0 {
            self.mark_whole(store);
            return Some(Vec::new());
        }
        if self.repairs.len() < cut * missing {
            return None;
        }
        let mut rebuilt: Vec<Vec<u8>> = Vec::with_capacity(missing);
        let ok = if self.uncut {
            rebuild_mixed_each(&have, &self.repairs, self.e, |_idx, sym| {
                rebuilt.push(sym.to_vec());
            })
        } else {
            let mut halves_refs: Vec<Option<&[u8]>> = vec![None; 2 * self.k];
            for (i, opt_b) in have.iter().enumerate() {
                if let Some(b) = opt_b {
                    let h = b.len().div_ceil(2);
                    halves_refs[2 * i] = Some(&b[..h]);
                    halves_refs[2 * i + 1] = Some(&b[h..]);
                }
            }
            rebuild_mixed_each(&halves_refs, &self.repairs, self.e, |idx, piece| {
                if idx % 2 == 0 {
                    let mut pkt = Vec::with_capacity(2 * piece.len());
                    pkt.extend_from_slice(piece);
                    rebuilt.push(pkt);
                } else if let Some(pkt) = rebuilt.last_mut() {
                    pkt.extend_from_slice(piece);
                }
            })
        };
        if !ok {
            return None;
        }
        self.mark_whole(store);
        Some(rebuilt)
    }

    fn mark_whole(&mut self, store: &mut RecvStore) {
        for pn in self.first..=self.first + self.span {
            if let Some(sl) = store.slot_mut(pn)
                && sl.first == self.first
                && let Some(b) = sl.b.take()
            {
                store.held = store.held.saturating_sub(b.len());
            }
        }
        self.whole = true;
        self.repairs.clear();
    }
}
