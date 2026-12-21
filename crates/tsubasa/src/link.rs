//! Tsubasa Link layer binding [`Session`], sizing, inner framing, FEC+HARQ, PQ,
//! multipath path tracking, and ACK delivery reports.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use parking_lot::{Mutex, RwLock};

use crate::crypto::{CAP_PQ, CRYPTO_OVERHEAD, MAX_PATHS, Session, parse_counter};
use crate::frame::{
    self, AckFrame, FEC_CFG_HARQ, FEC_CFG_KEEP, FEC_CFG_REST, FEC_CFG_WIDE, FEC_DATA_HDR,
    FEC_REPAIR_HDR, Frame, KeepaliveBody, NACK_ENTRY_LEN, NACK_HDR, NackEntry, ProbeSpec,
    STREAM_HDR,
};
use crate::gf256::{FecDecoder, FecEncoder, MAX_GEN_K, RepairMeta, SYM_LEN_HDR};
use crate::pq::PqState;
use crate::sizing::{SizingParams, SizingPolicy, Window};
use crate::{Error, Result};

const FEC_MTU_RESERVE: usize = (FEC_REPAIR_HDR - FEC_DATA_HDR) + SYM_LEN_HDR;
const HARQ_KEEP_GENS: usize = 4096;
const HARQ_BURST: f64 = 256.0;
const HARQ_DEADLINE: Duration = Duration::from_millis(400);
const HARQ_SETTLE: Duration = Duration::from_millis(50);
const HARQ_TRIES: usize = 3;
const HARQ_KEEP_BYTES: usize = 8 << 20;
const HARQ_SHARE: f64 = 0.5;
const HARQ_COPY_GAP: Duration = Duration::from_millis(20);
const HARQ_MIN_WAIT: Duration = Duration::from_millis(60);
const NACK_SCAN_MAX: usize = 256;
const NACK_PER_FRAME: usize = 32;

/// Decoded event returned by [`Link::decode_on`].
#[derive(Debug, Clone)]
pub enum LinkEvent {
    Data {
        seq: u32,
        data: Vec<u8>,
    },
    ProbeReq {
        gen_id: u32,
        specs: Vec<ProbeSpec>,
    },
    Probe {
        gen_id: u32,
        size: usize,
    },
    ShapeCfg {
        win: Window,
        max_wire: usize,
    },
    FecCfg {
        redundancy: usize,
        loss_ppm: u32,
    },
    Nack(Vec<NackEntry>),
    Keepalive {
        in_place_of: Option<Vec<u8>>,
        moved_sid: Option<u32>,
    },
    Reply(Vec<Vec<u8>>),
    Stream {
        token: u32,
        data: Vec<u8>,
    },
    PortsAsk {
        carry: u8,
    },
    Ports(Vec<u16>),
}

struct PathRx {
    high: u64,
    high_at: Instant,
    pkts: u64,
    bytes: u64,
    owed: bool,
    min_rtt_us: u64,
    last_rtt_us: u64,
    sent_pkts: u64,
    last_ack_pkts: u64,
    last_sent_at_ack: u64,
    loss_ewma: f64,
    loss_samples: u32,
    owd_base_us: i64,
    owd_ewma_us: f64,
    has_owd: bool,
    last_ack_at: Option<Instant>,
    sent_times: HashMap<u64, Instant>,
}

impl PathRx {
    fn new(epoch: Instant) -> Self {
        Self {
            high: 0,
            high_at: epoch,
            pkts: 0,
            bytes: 0,
            owed: false,
            min_rtt_us: 0,
            last_rtt_us: 0,
            sent_pkts: 0,
            last_ack_pkts: 0,
            last_sent_at_ack: 0,
            loss_ewma: 0.0,
            loss_samples: 0,
            owd_base_us: 0,
            owd_ewma_us: 0.0,
            has_owd: false,
            last_ack_at: None,
            sent_times: HashMap::new(),
        }
    }
}

#[derive(Default)]
struct NackState {
    try_num: usize,
    sent: usize,
    last: Option<Instant>,
}

struct FecState {
    enc: Option<FecEncoder>,
    dec: Option<FecDecoder>,
    max_gen: usize,
    redundancy: usize,
    next_msg_id: u16,
    harq_on: bool,
    answered: HashMap<u32, usize>,
    harq_tokens: f64,
    nacks: HashMap<u32, NackState>,
    reassembler: frame::Reassembler,
}

/// Keyed, size-shaping, optionally FEC/PQ/multipath channel over a [`Session`].
pub struct Link {
    sess: Session,
    params: RwLock<LinkParams>,
    fec: Mutex<FecState>,
    pq: Option<PqState>,
    epoch: Instant,
    paths: Mutex<Vec<PathRx>>,
    active_paths: AtomicUsize,
    rr_cursor: AtomicUsize,
    acks_on: AtomicBool,
    peer_harq: AtomicBool,
    rest: AtomicBool,
    wide: AtomicBool,
    hs_rtt_us: AtomicU64,
    send_seq: AtomicU32,
}

#[derive(Clone, Copy)]
struct LinkParams {
    p: SizingParams,
    base_max_wire: usize,
    fec_on: bool,
    obfs_overhead: usize,
}

impl Link {
    pub fn new(sess: Session, win: Window, max_wire: usize, obfs_overhead: usize) -> Result<Self> {
        let p = SizingParams {
            overhead: CRYPTO_OVERHEAD + obfs_overhead,
            data_hdr: frame::DATA_HDR,
            frag_hdr: frame::FRAG_HDR,
            max_wire,
            win,
            policy: SizingPolicy::Auto,
        };
        p.validate()?;
        let pq = if sess.has(CAP_PQ) && !sess.upgraded() {
            Some(PqState::new())
        } else {
            None
        };
        let epoch = Instant::now();
        let paths = (0..MAX_PATHS).map(|_| PathRx::new(epoch)).collect();
        Ok(Self {
            sess,
            params: RwLock::new(LinkParams {
                p,
                base_max_wire: max_wire,
                fec_on: false,
                obfs_overhead,
            }),
            fec: Mutex::new(FecState {
                enc: None,
                dec: None,
                max_gen: 8,
                redundancy: 1,
                next_msg_id: 0,
                harq_on: false,
                answered: HashMap::new(),
                harq_tokens: HARQ_BURST,
                nacks: HashMap::new(),
                reassembler: frame::Reassembler::default(),
            }),
            pq,
            epoch,
            paths: Mutex::new(paths),
            active_paths: AtomicUsize::new(1),
            rr_cursor: AtomicUsize::new(0),
            acks_on: AtomicBool::new(false),
            peer_harq: AtomicBool::new(false),
            rest: AtomicBool::new(false),
            wide: AtomicBool::new(false),
            hs_rtt_us: AtomicU64::new(0),
            send_seq: AtomicU32::new(0),
        })
    }

    pub fn id(&self) -> u32 {
        self.sess.id()
    }

    pub fn has(&self, cap: u64) -> bool {
        self.sess.has(cap)
    }

    pub fn upgraded(&self) -> bool {
        self.sess.upgraded()
    }

    pub fn pq_pending(&self) -> bool {
        self.pq.as_ref().is_some_and(|p| !p.is_done())
    }

    pub fn pq_err(&self) -> Option<String> {
        self.pq.as_ref().and_then(PqState::failed_reason)
    }

    pub fn pq_initiate(&self) -> Result<Vec<Vec<u8>>> {
        let Some(pq) = &self.pq else {
            return Ok(Vec::new());
        };
        pq.initiate(&self.sess)
    }

    pub fn pq_tick(&self) -> Vec<Vec<u8>> {
        let Some(pq) = &self.pq else {
            return Vec::new();
        };
        pq.tick(&self.sess)
    }

    pub fn enable_fec(&self, max_gen: usize, redundancy: usize, harq: bool) {
        let max_gen = max_gen.clamp(1, MAX_GEN_K);
        let redundancy = redundancy.min(max_gen);
        {
            let mut lp = self.params.write();
            lp.fec_on = true;
            lp.p.overhead = CRYPTO_OVERHEAD + lp.obfs_overhead + FEC_DATA_HDR;
            lp.p.max_wire = lp.base_max_wire.saturating_sub(FEC_MTU_RESERVE);
        }
        let mut st = self.fec.lock();
        let mut enc = FecEncoder::new();
        let mut dec = FecDecoder::new(64);
        if harq {
            enc.set_retention(HARQ_KEEP_GENS, HARQ_KEEP_BYTES, HARQ_DEADLINE * 2);
            dec.set_retention(HARQ_KEEP_GENS, HARQ_DEADLINE);
        }
        st.enc = Some(enc);
        st.dec = Some(dec);
        st.max_gen = max_gen;
        st.redundancy = redundancy;
        st.harq_on = harq;
    }

    pub fn enable_acks(&self) {
        self.acks_on.store(true, Ordering::Relaxed);
    }

    pub fn set_active_paths(&self, count: usize) {
        let count = count.clamp(1, MAX_PATHS);
        self.active_paths.store(count, Ordering::Relaxed);
        if count > 1 {
            self.acks_on.store(true, Ordering::Relaxed);
        }
    }

    pub fn active_paths(&self) -> usize {
        self.active_paths.load(Ordering::Relaxed)
    }

    pub fn set_handshake_rtt(&self, d: Duration) {
        self.hs_rtt_us
            .store(d.as_micros() as u64, Ordering::Relaxed);
    }

    pub fn handshake_rtt(&self) -> Duration {
        Duration::from_micros(self.hs_rtt_us.load(Ordering::Relaxed))
    }

    pub fn min_rtt(&self) -> Duration {
        let paths = self.paths.lock();
        let active = self.active_paths().min(MAX_PATHS);
        let min_us = paths[..active]
            .iter()
            .filter(|p| p.min_rtt_us > 0)
            .map(|p| p.min_rtt_us)
            .min()
            .unwrap_or(0);
        if min_us > 0 {
            Duration::from_micros(min_us)
        } else {
            self.handshake_rtt()
        }
    }

    pub fn arrived(&self) -> (u64, u64) {
        self.sess.arrived()
    }

    pub fn set_window(&self, win: Window, max_wire: usize) -> Result<()> {
        let mut lp = self.params.write();
        let base = if max_wire > 0 {
            max_wire
        } else {
            lp.base_max_wire
        };
        let mut np = lp.p;
        np.win = win;
        np.max_wire = if lp.fec_on {
            base.saturating_sub(FEC_MTU_RESERVE)
        } else {
            base
        };
        np.validate()?;
        lp.base_max_wire = base;
        lp.p = np;
        Ok(())
    }

    pub fn set_redundancy(&self, n: usize) {
        let mut st = self.fec.lock();
        st.redundancy = n.min(st.max_gen);
    }

    pub fn max_stream_payload(&self) -> usize {
        let lp = *self.params.read();
        let mut top = lp.base_max_wire;
        if lp.p.win.active() && lp.p.win.hi >= top {
            top = lp.p.win.lo.saturating_sub(1);
        }
        top.saturating_sub(CRYPTO_OVERHEAD + lp.obfs_overhead + STREAM_HDR)
    }

    fn pick_path(&self) -> u8 {
        let n = self.active_paths.load(Ordering::Relaxed).min(MAX_PATHS);
        if n <= 1 {
            return 0;
        }
        let now = Instant::now();
        let paths = self.paths.lock();
        let mut live = [0usize; MAX_PATHS];
        let mut live_len = 0usize;
        for (i, p) in paths.iter().enumerate().take(n) {
            if p.last_ack_at
                .is_some_and(|t| now.saturating_duration_since(t) <= Duration::from_secs(10))
            {
                live[live_len] = i;
                live_len += 1;
            }
        }
        let (cand, cand_len) = if live_len > 0 {
            (&live[..live_len], live_len)
        } else {
            let rr = self.rr_cursor.fetch_add(1, Ordering::Relaxed) % n;
            return rr as u8;
        };
        let mut best_loss = f64::INFINITY;
        for &idx in &cand[..cand_len] {
            let loss = if paths[idx].loss_samples > 0 {
                paths[idx].loss_ewma
            } else {
                0.0
            };
            if loss < best_loss {
                best_loss = loss;
            }
        }
        let mut tied = [0usize; MAX_PATHS];
        let mut tied_len = 0usize;
        for &idx in &cand[..cand_len] {
            let loss = if paths[idx].loss_samples > 0 {
                paths[idx].loss_ewma
            } else {
                0.0
            };
            if loss <= best_loss + 0.02 {
                tied[tied_len] = idx;
                tied_len += 1;
            }
        }
        if tied_len == 0 {
            return cand[0] as u8;
        }
        let rr = self.rr_cursor.fetch_add(1, Ordering::Relaxed) % tied_len;
        tied[rr] as u8
    }

    fn seal_on(&self, path: u8, pl: &[u8]) -> Vec<u8> {
        let wire = self.sess.seal_path(path, pl);
        if self.acks_on.load(Ordering::Relaxed) && wire.len() >= 12 {
            let ctr = u64::from_be_bytes(wire[4..12].try_into().unwrap());
            let mut paths = self.paths.lock();
            let st = &mut paths[path as usize];
            st.sent_pkts = st.sent_pkts.saturating_add(1);
            if st.sent_times.len() > 2048 {
                let cutoff = Instant::now()
                    .checked_sub(Duration::from_secs(5))
                    .unwrap_or(self.epoch);
                st.sent_times.retain(|_, t| *t >= cutoff);
            }
            st.sent_times.insert(ctr, Instant::now());
        }
        wire
    }

    /// Encodes a stream-layer packet (`0x0F STREAM`), returning `(path, sealed_wire)`.
    pub fn encode_stream(&self, token: u32, pkt: &[u8]) -> Result<(u8, Vec<u8>)> {
        if self.pq_pending() {
            return Err(Error::NotReady);
        }
        let lp = *self.params.read();
        let sp = SizingParams {
            overhead: CRYPTO_OVERHEAD + lp.obfs_overhead,
            data_hdr: STREAM_HDR,
            frag_hdr: STREAM_HDR,
            max_wire: lp.base_max_wire,
            win: lp.p.win,
            policy: SizingPolicy::Auto,
        };
        let chunks = sp.plan(pkt.len())?;
        if chunks.len() != 1 || chunks[0].frag {
            return Err(Error::FrameBounds);
        }
        let inner = frame::build_stream(token, pkt, chunks[0].pad_to)?;
        let path = self.pick_path();
        Ok((path, self.seal_on(path, &inner)))
    }

    /// Encodes a raw datagram (`0x01 DATA` / `0x02 FRAG`, optionally wrapped in Link FEC).
    pub fn encode_data(&self, app: &[u8]) -> Result<Vec<(u8, Vec<u8>)>> {
        if self.pq_pending() {
            return Err(Error::NotReady);
        }
        let lp = *self.params.read();
        let chunks = lp.p.plan(app.len())?;
        let seq = self.send_seq.fetch_add(1, Ordering::Relaxed);
        let inners = if chunks.len() == 1 && !chunks[0].frag {
            vec![frame::build_data(app, seq, chunks[0].pad_to)?]
        } else {
            let msg_id = {
                let mut st = self.fec.lock();
                let id = st.next_msg_id;
                st.next_msg_id = st.next_msg_id.wrapping_add(1);
                id
            };
            let total = app.len() as u16;
            let mut v = Vec::with_capacity(chunks.len());
            for c in chunks {
                v.push(frame::build_frag(
                    msg_id,
                    seq,
                    c.off as u16,
                    total,
                    &app[c.off..c.off + c.len],
                    c.pad_to,
                )?);
            }
            v
        };

        if !lp.fec_on {
            return Ok(inners
                .into_iter()
                .map(|f| {
                    let path = self.pick_path();
                    (path, self.seal_on(path, &f))
                })
                .collect());
        }

        let mut out = Vec::with_capacity(inners.len() + 2);
        let mut st = self.fec.lock();
        let max_gen = st.max_gen;
        let redundancy = st.redundancy;
        let harq_on = st.harq_on;
        for f in inners {
            let Some(enc) = st.enc.as_mut() else {
                let path = self.pick_path();
                out.push((path, self.seal_on(path, &f)));
                continue;
            };
            let (gen_id, idx) = enc.add_source(&f);
            let path = self.pick_path();
            out.push((
                path,
                self.seal_on(path, &frame::build_fec_data(gen_id, idx as u16, &f)),
            ));
            if enc.pending() >= max_gen {
                let k = enc.pending();
                let (metas, coded) = enc.seal(redundancy);
                if harq_on {
                    st.harq_tokens = (st.harq_tokens + HARQ_SHARE * k as f64).min(HARQ_BURST);
                }
                for (m, c) in metas.into_iter().zip(coded) {
                    let rep_path = self.pick_path();
                    out.push((
                        rep_path,
                        self.seal_repair_inner(
                            rep_path,
                            m,
                            &c,
                            lp.p.win,
                            lp.base_max_wire,
                            lp.obfs_overhead,
                        ),
                    ));
                }
            }
        }
        Ok(out)
    }

    /// Flushes any partially filled Link FEC generation.
    pub fn flush_fec(&self) -> Vec<(u8, Vec<u8>)> {
        let lp = *self.params.read();
        if !lp.fec_on {
            return Vec::new();
        }
        let mut st = self.fec.lock();
        let redundancy = st.redundancy;
        let harq_on = st.harq_on;
        let Some(enc) = st.enc.as_mut() else {
            return Vec::new();
        };
        if harq_on {
            enc.expire();
        }
        if enc.pending() == 0 {
            return Vec::new();
        }
        let k = enc.pending();
        let (metas, coded) = enc.seal(redundancy);
        if harq_on {
            st.harq_tokens = (st.harq_tokens + HARQ_SHARE * k as f64).min(HARQ_BURST);
        }
        metas
            .into_iter()
            .zip(coded)
            .map(|(m, c)| {
                let path = self.pick_path();
                (
                    path,
                    self.seal_repair_inner(
                        path,
                        m,
                        &c,
                        lp.p.win,
                        lp.base_max_wire,
                        lp.obfs_overhead,
                    ),
                )
            })
            .collect()
    }

    fn seal_repair_inner(
        &self,
        path: u8,
        m: RepairMeta,
        coded: &[u8],
        win: Window,
        base_max_wire: usize,
        obfs_overhead: usize,
    ) -> Vec<u8> {
        let rp = SizingParams {
            overhead: CRYPTO_OVERHEAD + obfs_overhead,
            data_hdr: FEC_REPAIR_HDR,
            frag_hdr: FEC_REPAIR_HDR,
            max_wire: base_max_wire,
            win,
            policy: SizingPolicy::PadUp,
        };
        let pad_to = rp
            .plan(m.e as usize)
            .ok()
            .and_then(|v| (v.len() == 1).then(|| v[0].pad_to))
            .unwrap_or(FEC_REPAIR_HDR + m.e as usize);
        let f = frame::build_fec_repair(m.gen_id, m.k, m.e, m.seed, coded, pad_to);
        self.seal_on(path, &f)
    }

    /// Generates fresh HARQ repairs answering a peer's `NACK`.
    pub fn answer_nack(&self, entries: &[NackEntry]) -> Vec<(u8, Vec<u8>)> {
        let lp = *self.params.read();
        let mut st = self.fec.lock();
        if !st.harq_on {
            return Vec::new();
        }
        let mut out = Vec::new();
        for e in entries {
            let prev = st.answered.get(&e.gen_id).copied().unwrap_or(0);
            if (e.try_num as usize) < prev {
                continue;
            }
            let Some(k) = st.enc.as_ref().and_then(|enc| enc.kept_k(e.gen_id)) else {
                continue;
            };
            let mut n = k.saturating_sub(e.have as usize);
            if e.try_num > 0 {
                n += 1;
            }
            n = n.max(1).min(st.harq_tokens as usize);
            if n == 0 {
                break;
            }
            let (metas, coded) = st.enc.as_mut().unwrap().more_repairs(e.gen_id, n);
            if metas.is_empty() {
                continue;
            }
            st.answered.insert(e.gen_id, e.try_num as usize + 1);
            st.harq_tokens -= metas.len() as f64;
            for (m, c) in metas.into_iter().zip(coded) {
                let path = self.pick_path();
                out.push((
                    path,
                    self.seal_repair_inner(
                        path,
                        m,
                        &c,
                        lp.p.win,
                        lp.base_max_wire,
                        lp.obfs_overhead,
                    ),
                ));
            }
        }
        out
    }

    /// Scans open Link FEC shortfalls and produces sealed `NACK` datagrams when HARQ is active.
    pub fn nack_scan(&self) -> Vec<(u8, Vec<u8>)> {
        if !self.peer_harq.load(Ordering::Relaxed) {
            return Vec::new();
        }
        let wait = (self.min_rtt() * 2).max(HARQ_MIN_WAIT);
        let now = Instant::now();
        let mut entries = Vec::new();
        {
            let mut st = self.fec.lock();
            if !st.harq_on {
                return Vec::new();
            }
            let Some(dec) = st.dec.as_mut() else {
                return Vec::new();
            };
            dec.expire();
            let short = dec.shortfalls(NACK_SCAN_MAX);
            let newest = dec.newest().unwrap_or(0);
            let mut live = std::collections::HashSet::with_capacity(short.len());
            for s in short {
                live.insert(s.gen_id);
                if newest.wrapping_sub(s.gen_id) < 2 && (s.unseen || s.idle < HARQ_SETTLE) {
                    continue;
                }
                let ns = st.nacks.entry(s.gen_id).or_default();
                let elapsed = ns
                    .last
                    .map(|t| now.saturating_duration_since(t))
                    .unwrap_or(Duration::MAX);
                if ns.sent == 1 && elapsed < HARQ_COPY_GAP {
                    continue;
                }
                if ns.sent >= 2 && elapsed < wait {
                    continue;
                }
                if ns.sent >= 2 {
                    ns.try_num += 1;
                    ns.sent = 0;
                }
                if ns.try_num >= HARQ_TRIES {
                    continue;
                }
                entries.push(NackEntry {
                    gen_id: s.gen_id,
                    have: s.have.min(u16::MAX as usize) as u16,
                    try_num: ns.try_num as u8,
                });
                ns.sent += 1;
                ns.last = Some(now);
            }
            st.nacks.retain(|g, _| live.contains(g));
        }

        if entries.is_empty() {
            return Vec::new();
        }
        let lp = *self.params.read();
        let mut out = Vec::new();
        for chunk in entries.chunks(NACK_PER_FRAME) {
            let payload = NACK_ENTRY_LEN * chunk.len();
            let rp = SizingParams {
                overhead: CRYPTO_OVERHEAD + lp.obfs_overhead,
                data_hdr: NACK_HDR,
                frag_hdr: NACK_HDR,
                max_wire: lp.base_max_wire,
                win: lp.p.win,
                policy: SizingPolicy::PadUp,
            };
            let pad_to = rp
                .plan(payload)
                .ok()
                .and_then(|v| (v.len() == 1).then(|| v[0].pad_to))
                .unwrap_or(NACK_HDR + payload);
            if let Ok(pl) = frame::build_nack(chunk, pad_to) {
                let path = self.pick_path();
                out.push((path, self.seal_on(path, &pl)));
            }
        }
        out
    }

    pub fn encode_probe(&self, gen_id: u32, target_wire: usize) -> Result<Vec<u8>> {
        let lp = *self.params.read();
        let target = target_wire.min(u16::MAX as usize);
        let ovh = CRYPTO_OVERHEAD + lp.obfs_overhead;
        if target < ovh {
            return Err(Error::FrameBounds);
        }
        let plain = target - ovh;
        let f = frame::build_probe(gen_id, target as u16, plain);
        Ok(self.seal_on(0, &f))
    }

    pub fn encode_probe_req(&self, gen_id: u32, specs: &[ProbeSpec]) -> Result<Vec<u8>> {
        let pl = frame::build_probe_req(gen_id, specs, 0)?;
        Ok(self.seal_on(0, &pl))
    }

    pub fn encode_shape_cfg(&self, win: Window, max_wire: usize) -> Vec<u8> {
        let pl = frame::build_shape_cfg(
            win.lo.min(u16::MAX as usize) as u16,
            win.hi.min(u16::MAX as usize) as u16,
            max_wire.min(u16::MAX as usize) as u16,
            0,
        );
        self.seal_on(0, &pl)
    }

    pub fn encode_fec_cfg(&self, redundancy: usize, loss_ppm: u32) -> Vec<u8> {
        let flags = if self.fec.lock().harq_on {
            FEC_CFG_HARQ
        } else {
            0
        };
        let q16 = ((loss_ppm.min(1_000_000) as u64 * 0xFFFF + 500_000) / 1_000_000) as u16;
        self.seal_on(0, &frame::build_fec_cfg(redundancy as u16, q16, flags, 0))
    }

    pub fn encode_ports_ask(&self, carry: u8) -> Vec<u8> {
        self.seal_on(0, &frame::build_ports_ask(carry))
    }

    pub fn encode_ports_on(&self, path: u8, ports: &[u16]) -> Vec<u8> {
        self.seal_on(path, &frame::build_ports(ports))
    }

    pub fn keepalive(&self) -> Vec<u8> {
        self.seal_on(0, &frame::build_keepalive(1))
    }

    pub fn keepalive_on(&self, path: u8) -> Vec<u8> {
        self.seal_on(path, &frame::build_keepalive(1))
    }

    /// Seals a `KeepInPlace` keepalive proving this link replaces `old`.
    pub fn keepalive_in_place_of(&self, old: &Link) -> Vec<u8> {
        let moved = old.seal_on(0, &frame::build_keep_moved(self.id()));
        self.seal_on(0, &frame::build_keep_in_place(&moved))
    }

    /// Verifies a `KeepInPlace` payload against an older session.
    pub fn moved_to(&self, datagram: &[u8], expected_sid: u32) -> bool {
        if expected_sid == 0 {
            return false;
        }
        let Ok((evs, _, _)) = self.decode_on(datagram) else {
            return false;
        };
        evs.into_iter().any(|ev| {
            matches!(
                ev,
                LinkEvent::Keepalive {
                    in_place_of: None,
                    moved_sid: Some(sid),
                } if sid == expected_sid
            )
        })
    }

    /// Generates per-path `ACK` delivery reports for paths that received traffic.
    pub fn encode_acks(&self) -> Vec<(u8, Vec<u8>)> {
        if !self.acks_on.load(Ordering::Relaxed) {
            return Vec::new();
        }
        let mut acks = Vec::new();
        {
            let mut paths = self.paths.lock();
            let now = Instant::now();
            for (i, p) in paths.iter_mut().enumerate() {
                if !p.owed {
                    continue;
                }
                p.owed = false;
                let recv_at = p.high_at.saturating_duration_since(self.epoch).as_micros() as u64;
                let hold = now
                    .saturating_duration_since(p.high_at)
                    .as_micros()
                    .min(u32::MAX as u128) as u32;
                acks.push(AckFrame {
                    path: i as u8,
                    ctr: p.high,
                    packets: p.pkts,
                    bytes: p.bytes,
                    recv_at,
                    hold,
                });
            }
        }
        acks.into_iter()
            .map(|a| {
                let p = a.path;
                (p, self.seal_on(p, &frame::build_ack(a, 0)))
            })
            .collect()
    }

    /// Opens, validates, and routes one wire datagram.
    /// Returns `(events, path, is_newest_on_path)`.
    pub fn decode_on(&self, wire: &[u8]) -> Result<(Vec<LinkEvent>, u8, bool)> {
        let (pt, hdr) = self.sess.open_packet(wire)?;
        let parsed = frame::parse(&pt);

        if let Some(pq) = &self.pq {
            let is_kem = matches!(parsed, Ok(Frame::Kem { .. }));
            if is_kem != !hdr.upgraded {
                return Err(Error::WrongKeyPhase);
            }
            if let Ok(Frame::Kem {
                kind,
                n,
                idx,
                seed,
                data,
            }) = parsed
            {
                let reply = pq.handle(&self.sess, kind, n, idx, seed, data);
                if !reply.is_empty() {
                    return Ok((vec![LinkEvent::Reply(reply)], hdr.path, false));
                }
                return Ok((Vec::new(), hdr.path, false));
            }
            pq.confirm();
        }

        let now = Instant::now();
        let is_ack = matches!(parsed, Ok(Frame::Ack(_)));
        let mut newest = false;
        {
            let mut paths = self.paths.lock();
            let p = &mut paths[hdr.path as usize];
            if p.pkts == 0 || hdr.raw_counter > p.high {
                p.high = hdr.raw_counter;
                p.high_at = now;
                newest = true;
            }
            p.pkts += 1;
            p.bytes += wire.len() as u64;
            if !is_ack {
                p.owed = true;
            }
        }

        let f = parsed?;
        let evs = self.route(f, now);
        Ok((evs, hdr.path, newest))
    }

    fn route(&self, f: Frame<'_>, now: Instant) -> Vec<LinkEvent> {
        match f {
            Frame::Data { seq, data } => vec![LinkEvent::Data {
                seq,
                data: data.to_vec(),
            }],
            Frame::Frag {
                msg_id,
                seq,
                off,
                total,
                data,
            } => {
                let mut st = self.fec.lock();
                if let Some(msg) = st.reassembler.push(msg_id, off, total, data) {
                    vec![LinkEvent::Data { seq, data: msg }]
                } else {
                    Vec::new()
                }
            }
            Frame::ProbeReq { gen_id, specs } => vec![LinkEvent::ProbeReq { gen_id, specs }],
            Frame::Probe { gen_id, size } => vec![LinkEvent::Probe {
                gen_id,
                size: size as usize,
            }],
            Frame::ShapeCfg {
                win_lo,
                win_hi,
                max_wire,
            } => vec![LinkEvent::ShapeCfg {
                win: Window {
                    lo: win_lo as usize,
                    hi: win_hi as usize,
                },
                max_wire: max_wire as usize,
            }],
            Frame::FecCfg {
                redundancy,
                loss_q16,
                flags,
            } => {
                self.peer_harq
                    .store((flags & FEC_CFG_HARQ) != 0, Ordering::Relaxed);
                self.rest
                    .store((flags & FEC_CFG_REST) != 0, Ordering::Relaxed);
                self.wide.store(
                    (flags & (FEC_CFG_REST | FEC_CFG_WIDE)) != 0,
                    Ordering::Relaxed,
                );
                if (flags & FEC_CFG_KEEP) != 0 {
                    let mut st = self.fec.lock();
                    if st.redundancy < redundancy as usize {
                        st.redundancy = (redundancy as usize).min(st.max_gen);
                    }
                    return Vec::new();
                }
                let loss_ppm = ((loss_q16 as u64 * 1_000_000 + 0x7FFF) / 0xFFFF) as u32;
                vec![LinkEvent::FecCfg {
                    redundancy: redundancy as usize,
                    loss_ppm,
                }]
            }
            Frame::Nack(entries) => vec![LinkEvent::Nack(entries)],
            Frame::Ack(ack) => {
                if (ack.path as usize) < MAX_PATHS {
                    self.acks_on.store(true, Ordering::Relaxed);
                    let mut paths = self.paths.lock();
                    let p = &mut paths[ack.path as usize];
                    p.last_ack_at = Some(now);
                    if let Some(sent_at) = p.sent_times.remove(&ack.ctr) {
                        let sample = now.saturating_duration_since(sent_at);
                        let hold = Duration::from_micros(ack.hold as u64);
                        let rtt = sample.saturating_sub(hold).max(Duration::from_micros(1));
                        let rtt_us = rtt.as_micros() as u64;
                        p.last_rtt_us = rtt_us;
                        if p.min_rtt_us == 0 || rtt_us < p.min_rtt_us {
                            p.min_rtt_us = rtt_us;
                        }
                        let sent_us =
                            sent_at.saturating_duration_since(self.epoch).as_micros() as i64;
                        let owd_raw = (ack.recv_at as i64).saturating_sub(sent_us);
                        if !p.has_owd || owd_raw < p.owd_base_us {
                            p.owd_base_us = owd_raw;
                        }
                        let rel = (owd_raw - p.owd_base_us).max(0) as f64;
                        p.owd_ewma_us = if p.has_owd {
                            p.owd_ewma_us * 0.75 + rel * 0.25
                        } else {
                            p.has_owd = true;
                            rel
                        };
                    }
                    if ack.packets >= p.last_ack_pkts {
                        let d_sent = p.sent_pkts.saturating_sub(p.last_sent_at_ack);
                        let d_got = ack.packets - p.last_ack_pkts;
                        if d_sent >= 4 {
                            let sample_loss =
                                (d_sent.saturating_sub(d_got) as f64) / (d_sent as f64);
                            p.loss_ewma = if p.loss_samples == 0 {
                                sample_loss
                            } else {
                                p.loss_ewma * 0.75 + sample_loss * 0.25
                            };
                            p.loss_samples = p.loss_samples.saturating_add(1);
                            p.last_ack_pkts = ack.packets;
                            p.last_sent_at_ack = p.sent_pkts;
                        }
                    }
                    let _ = parse_counter(ack.ctr);
                }
                Vec::new()
            }
            Frame::Keepalive(body) => match body {
                KeepaliveBody::Plain => vec![LinkEvent::Keepalive {
                    in_place_of: None,
                    moved_sid: None,
                }],
                KeepaliveBody::Moved { new_sid } => vec![LinkEvent::Keepalive {
                    in_place_of: None,
                    moved_sid: Some(new_sid),
                }],
                KeepaliveBody::InPlace { sealed_old } => vec![LinkEvent::Keepalive {
                    in_place_of: Some(sealed_old.to_vec()),
                    moved_sid: None,
                }],
            },
            Frame::PortsAsk { carry } => vec![LinkEvent::PortsAsk { carry }],
            Frame::Ports(ports) => vec![LinkEvent::Ports(ports)],
            Frame::Stream { token, data } => vec![LinkEvent::Stream {
                token,
                data: data.to_vec(),
            }],
            Frame::FecData { gen_id, idx, inner } => {
                let mut st = self.fec.lock();
                if let Some(dec) = st.dec.as_mut() {
                    let recs = dec.add_source(gen_id, idx as usize, inner);
                    let mut out = Vec::new();
                    for r in recs {
                        out.extend(route_inner_locked(&mut st.reassembler, &r.payload));
                    }
                    out
                } else {
                    route_inner_locked(&mut st.reassembler, inner)
                }
            }
            Frame::FecRepair {
                gen_id,
                k,
                e,
                seed,
                coded,
            } => {
                let mut st = self.fec.lock();
                if let Some(dec) = st.dec.as_mut() {
                    let recs = dec.add_repair(
                        RepairMeta {
                            gen_id,
                            k,
                            e,
                            seed,
                            mixed: false,
                        },
                        coded,
                    );
                    let mut out = Vec::new();
                    for r in recs {
                        out.extend(route_inner_locked(&mut st.reassembler, &r.payload));
                    }
                    out
                } else {
                    Vec::new()
                }
            }
            Frame::FecDataR {
                gen_id,
                idx,
                inner,
                r_gen,
                r_k,
                r_e,
                r_seed,
                repair,
            } => {
                let mut st = self.fec.lock();
                if let Some(dec) = st.dec.as_mut() {
                    let mut recs = dec.add_source(gen_id, idx as usize, inner);
                    recs.extend(dec.add_repair(
                        RepairMeta {
                            gen_id: r_gen,
                            k: r_k,
                            e: r_e,
                            seed: r_seed,
                            mixed: false,
                        },
                        repair,
                    ));
                    let mut out = Vec::new();
                    for r in recs {
                        out.extend(route_inner_locked(&mut st.reassembler, &r.payload));
                    }
                    out
                } else {
                    route_inner_locked(&mut st.reassembler, inner)
                }
            }
            Frame::Status { .. } | Frame::Kem { .. } => Vec::new(),
        }
    }
}

fn route_inner_locked(reassembler: &mut frame::Reassembler, inner: &[u8]) -> Vec<LinkEvent> {
    match frame::parse(inner) {
        Ok(Frame::Data { seq, data }) => vec![LinkEvent::Data {
            seq,
            data: data.to_vec(),
        }],
        Ok(Frame::Frag {
            msg_id,
            seq,
            off,
            total,
            data,
        }) => {
            if let Some(msg) = reassembler.push(msg_id, off, total, data) {
                vec![LinkEvent::Data { seq, data: msg }]
            } else {
                Vec::new()
            }
        }
        _ => Vec::new(),
    }
}
