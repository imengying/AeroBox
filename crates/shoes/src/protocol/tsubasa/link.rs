//! Tsubasa wire protocol v2 Link layer binding [`Session`], sizing, inner framing,
//! trailing control fields (`PROTOCOL.md` §5.2–5.9), PQ upgrade, and multipath tracking.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use parking_lot::{Mutex, RwLock};
use tokio::sync::Notify;

use super::crypto::{CAP_312, CAP_BRIEF, CAP_CREDIT, CAP_LINE, MAX_PATHS, NUMBER_MASK, Session};
use super::frame::{
    self, ACK_LEN, AckReport, BRIEF_LEN, FIELD_BRIEF, FIELD_CARRY, FIELD_CREDIT, FIELD_DECL_HI,
    FIELD_DECL_LO, FIELD_EVERY, FIELD_KNOCK, FIELD_KNOCKED, FIELD_LINE, FIELD_PLACE, FIELD_PORTS,
    FIELD_REPORT, FIELD_SEEN, FIELD_SHAPE, FLAG_WANT, Frame, KeepaliveBody, Knock, LineHint,
    MAX_PORTS, NUM_DECLS, ProbeSpec, STREAM_HDR, STREAM_SHORT_HDR, TYPE_NONE,
};
use super::sizing::{SizingParams, Window};
use super::{Error, Result};

const DUE_SEEN: u32 = 1 << 0;
const DUE_DECL: u32 = 1 << 1;

/// Decoded event returned by [`Link::decode_on`].
#[derive(Debug, Clone)]
pub enum LinkEvent {
    ProbeReq {
        gen_id: u32,
        specs: Vec<ProbeSpec>,
    },
    ShapeCfg {
        win: Window,
        max_wire: usize,
    },
    Keepalive {
        moved_sid: Option<u32>,
    },
    Stream {
        token: u32,
        data: Vec<u8>,
    },
    /// Peer declared `FIELD_CARRY` (most active paths; client -> server).
    Carry,
    /// Peer declared `FIELD_PORTS` (server listening ports; server -> client).
    Ports(Vec<u16>),
    /// Peer declared `FIELD_PLACE` (sealed `KeepMoved` datagram from an older session).
    Place(Vec<u8>),
    /// Peer declared `FIELD_LINE` (saved/measured bandwidth & RTT resume hint).
    Line(LineHint),
    /// Peer declared `FIELD_KNOCK` (client asks server to send UDP knocks before new flows).
    Knock(Vec<Knock>),
    /// Immediate control reply requested on `path` (`FLAG_WANT`, fresh declaration, or standalone repeat).
    Answer(u8),
}

struct PathRx {
    high: u64,
    high_at: Instant,
    pkts: u64,
    bytes: u64,
    told_at: Option<Instant>,
    min_rtt_us: u64,
    sent_pkts: u64,
    flow_out_base: u64,
    credit: u16,
    missing: u64,
    reached: u64,
    last_ack_pkts: u64,
    last_sent_at_ack: u64,
    loss_ewma: f64,
    loss_samples: u32,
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
            told_at: None,
            min_rtt_us: 0,
            sent_pkts: 0,
            flow_out_base: 0,
            credit: 0,
            missing: 0,
            reached: 0,
            last_ack_pkts: 0,
            last_sent_at_ack: 0,
            loss_ewma: 0.0,
            loss_samples: 0,
            last_ack_at: None,
            sent_times: HashMap::new(),
        }
    }
}

#[derive(Default)]
struct BriefClock {
    said: u64,
    at: Option<Instant>,
}

/// How many datagrams one end may spend on a flow whose two-way credit is `credit` (`link/flow.go`).
pub fn spends(credit: u16) -> u16 {
    if credit == 0 {
        return 0;
    }
    let kept = (credit / 5).max(4);
    (credit.saturating_sub(kept) / 2).max(1)
}

#[derive(Default)]
struct Declaration {
    val: Vec<u8>,
    ver: u16,
    said: bool,
    seen: bool,
    first: Option<Instant>,
    again: Option<Instant>,
    tries: u32,
}

#[derive(Default, Clone, Copy)]
struct PeerDecl {
    ver: u16,
    have: bool,
}

struct ControlState {
    mine: [Declaration; NUM_DECLS],
    theirs: [PeerDecl; NUM_DECLS],
    seen: Vec<u8>,
    want_us: u32,
    knock_next: u16,
    knock_want: Vec<Knock>,
    knock_got: Vec<Knock>,
    knock_refused: HashSet<u16>,
    peer_line: Option<LineHint>,
}

impl Default for ControlState {
    fn default() -> Self {
        Self {
            mine: std::array::from_fn(|_| Declaration::default()),
            theirs: [PeerDecl::default(); NUM_DECLS],
            seen: Vec::new(),
            want_us: 0,
            knock_next: 0,
            knock_want: Vec::new(),
            knock_got: Vec::new(),
            knock_refused: HashSet::new(),
            peer_line: None,
        }
    }
}

#[derive(Default)]
struct TokenRing {
    items: Vec<u32>,
}

impl TokenRing {
    fn has(&self, token: u32) -> bool {
        self.items.contains(&token)
    }

    fn add(&mut self, token: u32) {
        if token == 0 {
            return;
        }
        if let Some(pos) = self.items.iter().position(|&t| t == token) {
            if pos != 0 {
                self.items.remove(pos);
                self.items.insert(0, token);
            }
            return;
        }
        self.items.insert(0, token);
        if self.items.len() > 8 {
            self.items.truncate(8);
        }
    }

    fn ending(&self, low: u8) -> Option<u32> {
        self.items.iter().copied().find(|&t| (t as u8) == low)
    }
}

#[derive(Clone, Copy)]
struct LinkParams {
    p: SizingParams,
    obfs_overhead: usize,
}

/// Keyed, size-shaping, PQ/multipath channel over a v2 [`Session`].
pub struct Link {
    sess: Session,
    params: RwLock<LinkParams>,
    epoch: Instant,
    paths: Mutex<Vec<PathRx>>,
    brief_clock: Mutex<BriefClock>,
    ctl: Mutex<ControlState>,
    knock_notify: Arc<Notify>,
    said_tokens: Mutex<TokenRing>,
    heard_tokens: Mutex<TokenRing>,
    owed: AtomicU32,
    due: AtomicU32,
    every_us: AtomicU64,
    round_ns: AtomicU64,
    timed: AtomicBool,
    // Path numbers are fixed at handshake time. Extra paths can finish out of order.
    active_mask: AtomicU32,
    rr_cursor: AtomicUsize,
    hs_rtt_us: AtomicU64,
    heard_ns: AtomicU64,
}

impl Link {
    pub fn new(sess: Session, win: Window, max_wire: usize, obfs_overhead: usize) -> Result<Self> {
        let p = SizingParams {
            overhead: sess.overhead() + obfs_overhead,
            header: STREAM_HDR,
            max_wire,
            win,
        };
        p.validate()?;
        let epoch = Instant::now();
        let paths = (0..MAX_PATHS).map(|_| PathRx::new(epoch)).collect();
        Ok(Self {
            sess,
            params: RwLock::new(LinkParams { p, obfs_overhead }),
            epoch,
            paths: Mutex::new(paths),
            brief_clock: Mutex::new(BriefClock::default()),
            ctl: Mutex::new(ControlState::default()),
            knock_notify: Arc::new(Notify::new()),
            said_tokens: Mutex::new(TokenRing::default()),
            heard_tokens: Mutex::new(TokenRing::default()),
            owed: AtomicU32::new(0),
            due: AtomicU32::new(0),
            every_us: AtomicU64::new(0),
            round_ns: AtomicU64::new(0),
            timed: AtomicBool::new(false),
            active_mask: AtomicU32::new(1),
            rr_cursor: AtomicUsize::new(0),
            hs_rtt_us: AtomicU64::new(0),
            heard_ns: AtomicU64::new(0),
        })
    }

    pub fn id(&self) -> u32 {
        self.sess.id()
    }

    pub fn has(&self, cap: u64) -> bool {
        self.sess.has(cap)
    }

    pub fn peer_announced(&self, cap: u64) -> bool {
        self.sess.peer_announced(cap)
    }

    pub fn short(&self) -> bool {
        self.sess.short()
    }

    pub fn want_reports(&self, interval: Duration) {
        let us = interval.as_micros().clamp(1, u32::MAX as u128) as u32;
        let mut ctl = self.ctl.lock();
        if ctl.want_us == 0 || us < ctl.want_us {
            ctl.want_us = us;
            self.declare_locked(&mut ctl, FIELD_EVERY, &us.to_be_bytes());
        }
        drop(ctl);
        self.timed.store(true, Ordering::Relaxed);
    }

    pub fn activate_path(&self, path: u8) {
        self.active_mask.fetch_or(1 << path, Ordering::Relaxed);
    }

    pub fn reset_paths(&self) {
        self.active_mask.store(1, Ordering::Relaxed);
    }

    pub fn active_paths(&self) -> impl Iterator<Item = u8> + use<> {
        let mask = self.active_mask.load(Ordering::Relaxed);
        (0..MAX_PATHS as u8).filter(move |i| mask & (1 << i) != 0)
    }

    pub fn set_handshake_rtt(&self, d: Duration) {
        self.hs_rtt_us
            .store(d.as_micros() as u64, Ordering::Relaxed);
    }

    pub fn handshake_rtt(&self) -> Duration {
        Duration::from_micros(self.hs_rtt_us.load(Ordering::Relaxed))
    }

    pub fn due(&self) -> bool {
        self.owed.load(Ordering::Relaxed) != 0 || self.due.load(Ordering::Relaxed) != 0
    }

    pub fn set_window(&self, win: Window, max_wire: usize) -> Result<()> {
        let mut lp = self.params.write();
        let mut np = lp.p;
        np.win = win;
        if max_wire > 0 {
            np.max_wire = max_wire;
        }
        np.validate()?;
        lp.p = np;
        Ok(())
    }

    pub fn max_stream_payload(&self) -> usize {
        let lp = *self.params.read();
        let mut top = lp.p.max_wire;
        if lp.p.win.active() && lp.p.win.hi >= top {
            top = lp.p.win.lo.saturating_sub(1);
        }
        let hdr = if self.sess.has(CAP_312) {
            STREAM_SHORT_HDR
        } else {
            STREAM_HDR
        };
        top.saturating_sub(self.sess.overhead() + lp.obfs_overhead + hdr)
    }

    fn declare(&self, tag: u8, val: &[u8]) -> bool {
        let mut ctl = self.ctl.lock();
        self.declare_locked(&mut ctl, tag, val)
    }

    fn declare_locked(&self, ctl: &mut ControlState, tag: u8, val: &[u8]) -> bool {
        if !(FIELD_DECL_LO..=FIELD_DECL_HI).contains(&tag) || val.len() > 253 {
            return false;
        }
        let d = &mut ctl.mine[(tag - FIELD_DECL_LO) as usize];
        if d.said && d.val == val {
            return false;
        }
        d.val.clear();
        d.val.extend_from_slice(val);
        d.ver = d.ver.wrapping_add(1);
        d.said = true;
        d.seen = false;
        d.tries = 0;
        d.again = None;
        self.due.fetch_or(DUE_DECL, Ordering::Relaxed);
        true
    }

    fn retell(&self, tries: u32) -> Duration {
        let mut base_ns = self.round_ns.load(Ordering::Relaxed);
        if base_ns == 0 {
            base_ns = self.hs_rtt_us.load(Ordering::Relaxed).saturating_mul(1000);
        }
        let base = Duration::from_nanos(base_ns.saturating_mul(2)).max(Duration::from_millis(20));
        let shift = tries.saturating_sub(1).min(6);
        base.saturating_mul(1u32 << shift)
    }

    fn room_behind(&self, body_len: usize) -> usize {
        let lp = *self.params.read();
        let ov = self.sess.overhead() + lp.obfs_overhead;
        let mut room = lp.p.max_wire.saturating_sub(ov + body_len + 2);
        if lp.p.win.active() && ov + body_len < lp.p.win.lo {
            room = room.min(lp.p.win.lo.saturating_sub(1 + ov + body_len + 2));
        }
        room
    }

    fn gather(&self, path: u8, now: Instant, room: usize, alone: bool) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut ctl = self.ctl.lock();
            if !ctl.seen.is_empty() && out.len() + 2 + ctl.seen.len() <= room {
                frame::append_field(&mut out, FIELD_SEEN, &ctl.seen);
                ctl.seen.clear();
                self.due.fetch_and(!DUE_SEEN, Ordering::Relaxed);
            }
            for (i, d) in ctl.mine.iter_mut().enumerate() {
                if !d.said || d.seen || out.len() + 4 + d.val.len() > room {
                    continue;
                }
                out.push(FIELD_DECL_LO + i as u8);
                out.push((2 + d.val.len()) as u8);
                out.extend_from_slice(&d.ver.to_be_bytes());
                out.extend_from_slice(&d.val);
                if d.tries == 0 || (alone && d.again.is_none_or(|a| now >= a)) {
                    d.tries = d.tries.saturating_add(1);
                    if d.tries == 1 {
                        d.first = Some(now);
                    }
                    d.again = Some(now + self.retell(d.tries));
                }
            }
        }
        let bit = 1u32 << path;
        let use_brief = self.sess.has(CAP_BRIEF);
        let report_val_len = if use_brief { BRIEF_LEN } else { ACK_LEN };
        if (self.owed.load(Ordering::Relaxed) & bit) != 0 && out.len() + 2 + report_val_len <= room
        {
            let mut paths = self.paths.lock();
            if (self.owed.fetch_and(!bit, Ordering::Relaxed) & bit) != 0 {
                let p = &mut paths[path as usize];
                if p.pkts > 0 {
                    let report_now = Instant::now();
                    p.told_at = Some(report_now);
                    let recv_at =
                        p.high_at.saturating_duration_since(self.epoch).as_micros() as u64;
                    let hold = report_now
                        .saturating_duration_since(p.high_at)
                        .as_micros()
                        .min(u32::MAX as u128) as u32;
                    let report = AckReport {
                        path,
                        ctr: p.high,
                        packets: p.pkts,
                        bytes: p.bytes,
                        recv_at,
                        hold,
                    };
                    if use_brief {
                        out.push(FIELD_BRIEF);
                        out.push(BRIEF_LEN as u8);
                        frame::append_brief(&mut out, report);
                    } else {
                        out.push(FIELD_REPORT);
                        out.push(ACK_LEN as u8);
                        frame::append_ack(&mut out, report);
                    }
                }
            }
        }
        out
    }

    fn pick_path(&self) -> u8 {
        let mask = self.active_mask.load(Ordering::Relaxed);
        if mask == 1 {
            return 0;
        }
        let now = Instant::now();
        let paths = self.paths.lock();
        let mut live = [0usize; MAX_PATHS];
        let mut live_len = 0usize;
        for (i, p) in paths.iter().enumerate() {
            if mask & (1 << i) != 0
                && p.last_ack_at
                    .is_some_and(|t| now.saturating_duration_since(t) <= Duration::from_secs(10))
            {
                live[live_len] = i;
                live_len += 1;
            }
        }
        if live_len == 0 {
            return 0;
        }
        let mut credited = [0usize; MAX_PATHS];
        let mut credited_len = 0usize;
        for &idx in &live[..live_len] {
            let p = &paths[idx];
            let spent = self
                .sess
                .sealed_count(idx as u8)
                .saturating_sub(p.flow_out_base);
            if p.credit == 0 || spent < spends(p.credit) as u64 {
                credited[credited_len] = idx;
                credited_len += 1;
            }
        }
        let cand = if credited_len > 0 {
            &credited[..credited_len]
        } else {
            &live[..live_len]
        };
        let mut best_loss = f64::INFINITY;
        for &idx in cand {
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
        for &idx in cand {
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

    fn seal_with(&self, path: u8, pl: &[u8], flags: u8, traffic: bool) -> Vec<u8> {
        let mut buf: Vec<u8>;
        let payload: &[u8] = if traffic
            && ((self.owed.load(Ordering::Relaxed) & (1u32 << path)) != 0
                || self.due.load(Ordering::Relaxed) != 0)
        {
            let room = self.room_behind(pl.len());
            if room > 0 {
                let fields = self.gather(path, Instant::now(), room, false);
                if !fields.is_empty() {
                    buf = frame::join(pl, &fields);
                    buf[0] |= flags;
                    &buf
                } else if flags != 0 {
                    buf = pl.to_vec();
                    buf[0] |= flags;
                    &buf
                } else {
                    pl
                }
            } else if flags != 0 {
                buf = pl.to_vec();
                buf[0] |= flags;
                &buf
            } else {
                pl
            }
        } else if flags != 0 {
            buf = pl.to_vec();
            buf[0] |= flags;
            &buf
        } else {
            pl
        };

        let (wire, ctr) = self.sess.seal_path_with_ctr(path, payload);
        if self.timed.load(Ordering::Relaxed) {
            let now = Instant::now();
            let mut paths = self.paths.lock();
            let st = &mut paths[path as usize];
            st.sent_pkts = st.sent_pkts.saturating_add(1);
            if st.sent_times.len() > 2048 {
                let cutoff = now
                    .checked_sub(Duration::from_secs(5))
                    .unwrap_or(self.epoch);
                st.sent_times.retain(|_, t| *t >= cutoff);
            }
            st.sent_times.insert(ctr, now);
        }
        wire
    }

    /// Emits a standalone `TypeNone` datagram carrying pending fields on `path`, if any.
    pub fn tell_on(&self, path: u8) -> Option<Vec<u8>> {
        let lp = *self.params.read();
        let ov = self.sess.overhead() + lp.obfs_overhead;
        let room = lp.p.max_wire.saturating_sub(ov + 1 + 2);
        let fields = self.gather(path, Instant::now(), room, true);
        if fields.is_empty() {
            return None;
        }
        let n = ov + 1 + fields.len() + 2;
        let pad_len = if lp.p.win.active() && n >= lp.p.win.lo && n <= lp.p.win.hi {
            1 + (lp.p.win.hi + 1 - n)
        } else {
            1
        };
        let body = frame::build_none(pad_len);
        Some(self.seal_with(path, &frame::join(&body, &fields), 0, false))
    }

    /// Emits standalone `TypeNone` datagrams for every owed path report or due declaration.
    pub fn tell(&self) -> Vec<(u8, Vec<u8>)> {
        let mut out = Vec::new();
        let mut owed = self.owed.load(Ordering::Relaxed);
        let mut path = 0u8;
        while owed != 0 && (path as usize) < MAX_PATHS {
            if (owed & 1) != 0
                && let Some(wire) = self.tell_on(path)
            {
                out.push((path, wire));
            }
            owed >>= 1;
            path += 1;
        }
        if !out.is_empty() {
            return out;
        }
        let due_bits = self.due.load(Ordering::Relaxed);
        let mut send_now = (due_bits & DUE_SEEN) != 0;
        if !send_now && (due_bits & DUE_DECL) != 0 {
            let now = Instant::now();
            let ctl = self.ctl.lock();
            for d in &ctl.mine {
                if d.said && !d.seen && d.again.is_none_or(|a| now >= a) {
                    send_now = true;
                    break;
                }
            }
        }
        if send_now {
            let p = self.pick_path();
            if let Some(wire) = self.tell_on(p) {
                out.push((p, wire));
            }
        }
        out
    }

    /// Encodes a stream-layer packet (`0x0F STREAM`, or `0x13` short form under `Cap312`),
    /// piggybacking due fields when room allows.
    pub fn encode_stream(&self, token: u32, pkt: &[u8]) -> Result<(u8, Vec<u8>)> {
        self.said_tokens.lock().add(token);
        let use_short = self.sess.has(CAP_312) && self.heard_tokens.lock().has(token);
        let lp = *self.params.read();
        let inner = if use_short {
            let mut sp = lp.p;
            sp.header = STREAM_SHORT_HDR;
            let pad_to = sp.pad_to(pkt.len())?;
            if pad_to == STREAM_SHORT_HDR + pkt.len() {
                frame::build_stream_short(token, pkt)
            } else {
                let full_pad = lp.p.pad_to(pkt.len())?;
                frame::build_stream(token, pkt, full_pad)?
            }
        } else {
            let pad_to = lp.p.pad_to(pkt.len())?;
            frame::build_stream(token, pkt, pad_to)?
        };
        let path = self.pick_path();
        Ok((path, self.seal_with(path, &inner, 0, true)))
    }

    pub fn encode_probe(&self, gen_id: u32, target_wire: usize) -> Result<Vec<u8>> {
        let lp = *self.params.read();
        let target = target_wire.min(u16::MAX as usize);
        let ovh = self.sess.overhead() + lp.obfs_overhead;
        if target < ovh {
            return Err(Error::FrameBounds);
        }
        let f = frame::build_probe(gen_id, target as u16, target - ovh);
        Ok(self.seal_with(0, &f, 0, false))
    }

    /// Declares `FIELD_CARRY` (client -> server: most active paths; triggers server `FIELD_PORTS`).
    pub fn say_carry(&self, carry: u8) -> bool {
        self.declare(FIELD_CARRY, &[carry])
    }

    /// Declares `FIELD_PORTS` (server -> client: listening ports).
    pub fn say_ports(&self, ports: &[u16]) -> bool {
        let n = ports.len().min(MAX_PORTS);
        let mut buf = Vec::with_capacity(2 * n);
        for &p in &ports[..n] {
            buf.extend_from_slice(&p.to_be_bytes());
        }
        self.declare(FIELD_PORTS, &buf)
    }

    /// Sets per-path two-way flow datagram credit (`0` = unlimited) and declares `FIELD_CREDIT`.
    pub fn say_credit(&self, path: u8, credit: u16) -> bool {
        if (path as usize) >= MAX_PATHS {
            return false;
        }
        let entries: Vec<(u8, u16)> = {
            let mut paths = self.paths.lock();
            if paths[path as usize].credit == credit {
                return false;
            }
            paths[path as usize].credit = credit;
            paths
                .iter()
                .enumerate()
                .filter_map(|(i, p)| (p.credit > 0).then_some((i as u8, p.credit)))
                .collect()
        };
        if !self.sess.has(CAP_CREDIT) {
            return false;
        }
        let mut buf = Vec::with_capacity(entries.len() * 3);
        frame::append_credit(&mut buf, &entries);
        self.declare(FIELD_CREDIT, &buf)
    }

    /// Marks the start of a fresh underlying UDP flow on `path` (resets credit spend & loss stats).
    pub fn note_flow_started(&self, path: u8) {
        if (path as usize) >= MAX_PATHS {
            return;
        }
        let sealed = self.sess.sealed_count(path);
        let mut paths = self.paths.lock();
        let p = &mut paths[path as usize];
        p.flow_out_base = sealed;
        p.loss_ewma = 0.0;
        p.loss_samples = 0;
        p.last_sent_at_ack = p.sent_pkts;
        p.last_ack_pkts = p.pkts;
    }

    /// Returns `(loss_ewma, loss_samples)` for `path`.
    pub fn path_loss(&self, path: u8) -> (f64, u32) {
        if (path as usize) >= MAX_PATHS {
            return (0.0, 0);
        }
        let paths = self.paths.lock();
        let p = &paths[path as usize];
        (p.loss_ewma, p.loss_samples)
    }

    /// Returns how many datagrams this end has sent on the current flow of `path`.
    pub fn path_flow_sent(&self, path: u8) -> u64 {
        if (path as usize) >= MAX_PATHS {
            return 0;
        }
        let paths = self.paths.lock();
        let p = &paths[path as usize];
        self.sess.sealed_count(path).saturating_sub(p.flow_out_base)
    }

    /// Returns the configured flow credit for `path` (`0` = unlimited).
    pub fn path_credit(&self, path: u8) -> u16 {
        if (path as usize) >= MAX_PATHS {
            return 0;
        }
        self.paths.lock()[path as usize].credit
    }

    /// Declares `FIELD_LINE` (`CapLine` bandwidth/RTT resume hint).
    pub fn say_line(&self, hint: LineHint) -> bool {
        if !self.sess.has(CAP_LINE) || hint.bandwidth_bps <= 0.0 || hint.min_rtt_ms == 0 {
            return false;
        }
        let mut buf = Vec::with_capacity(14);
        frame::append_line(&mut buf, hint);
        self.declare(FIELD_LINE, &buf)
    }

    /// Returns the latest `FIELD_LINE` hint received from the peer, if any.
    pub fn peer_line(&self) -> Option<LineHint> {
        self.ctl.lock().peer_line
    }

    /// Asks the server to UDP-knock `(client_port, server_port)` via `FIELD_KNOCK`.
    pub fn want_knock(&self, port: u16, server: u16) -> Knock {
        let mut ctl = self.ctl.lock();
        ctl.knock_next = ctl.knock_next.wrapping_add(1).max(1);
        let k = Knock {
            port,
            server,
            nonce: ctl.knock_next,
        };
        ctl.knock_want.push(k);
        let mut buf = Vec::with_capacity(ctl.knock_want.len() * 6);
        frame::append_knocks(&mut buf, &ctl.knock_want);
        self.declare_locked(&mut ctl, FIELD_KNOCK, &buf);
        k
    }

    /// Waits up to `timeout` for the server to confirm or refuse knock `k` via `FIELD_KNOCKED`.
    pub async fn await_knock(&self, k: Knock, timeout: Duration) -> bool {
        let refusal = Knock {
            port: k.port,
            server: 0,
            nonce: k.nonce,
        };
        let deadline = tokio::time::Instant::now() + timeout;
        let result = loop {
            let notified = self.knock_notify.notified();
            {
                let mut ctl = self.ctl.lock();
                if ctl.knock_got.contains(&k) {
                    break true;
                }
                if ctl.knock_got.contains(&refusal) {
                    ctl.knock_refused.insert(k.server);
                    break false;
                }
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                break false;
            }
        };
        let mut ctl = self.ctl.lock();
        ctl.knock_want.retain(|w| *w != k);
        let mut buf = Vec::with_capacity(ctl.knock_want.len() * 6);
        frame::append_knocks(&mut buf, &ctl.knock_want);
        self.declare_locked(&mut ctl, FIELD_KNOCK, &buf);
        result
    }

    /// Declares `FIELD_KNOCKED` (server -> client: confirmed or refused knocks).
    pub fn say_knocked(&self, ks: &[Knock]) -> bool {
        let mut buf = Vec::with_capacity(ks.len() * 6);
        frame::append_knocks(&mut buf, ks);
        self.declare(FIELD_KNOCKED, &buf)
    }

    /// Returns whether the server refused knocks from `server_port` on this link.
    pub fn knock_refused(&self, server_port: u16) -> bool {
        self.ctl.lock().knock_refused.contains(&server_port)
    }

    /// Declares `FIELD_PLACE` proving this session replaces `old` (`PROTOCOL.md` §5.8).
    pub fn say_in_place_of(&self, old: &Link) -> bool {
        let moved = old.seal_with(
            old.pick_path(),
            &frame::build_keep_moved(self.id()),
            0,
            false,
        );
        self.declare(FIELD_PLACE, &moved)
    }

    /// Sends a v2 keepalive with `FLAG_WANT` (`0x40`), requesting an immediate `FIELD_REPORT`.
    pub fn keepalive_on(&self, path: u8) -> Vec<u8> {
        self.seal_with(path, &frame::build_keepalive(1), FLAG_WANT, true)
    }

    /// Declares `FIELD_PLACE` and returns a `KEEPALIVE | FLAG_WANT` carrying it.
    pub fn keepalive_in_place_of(&self, old: &Link) -> Vec<u8> {
        self.say_in_place_of(old);
        self.keepalive_on(0)
    }

    /// Verifies a `FIELD_PLACE` proof datagram against this older session.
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
                    moved_sid: Some(sid),
                } if sid == expected_sid
            )
        })
    }

    /// Opens, validates, and routes one v2 wire datagram.
    /// Returns `(events, path, is_newest_on_path)`.
    pub fn decode_on(&self, wire: &[u8]) -> Result<(Vec<LinkEvent>, u8, bool)> {
        let (pt, hdr) = self.sess.open_packet(wire)?;
        let sp = frame::split(&pt)?;
        let parsed = frame::parse(sp.body);

        let now = Instant::now();
        self.heard_ns.store(
            now.saturating_duration_since(self.epoch).as_nanos() as u64,
            Ordering::Relaxed,
        );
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
            let every_us = self.every_us.load(Ordering::Relaxed);
            let periodic_due = every_us > 0
                && sp.frame_type != TYPE_NONE
                && p.told_at.is_none_or(|t| {
                    now.saturating_duration_since(t) >= Duration::from_micros(every_us)
                });
            if sp.want || periodic_due {
                self.owed.fetch_or(1u32 << hdr.path, Ordering::Relaxed);
            }
        }

        let f = parsed?;
        let mut evs = self.route(f);
        if !sp.fields.is_empty() || sp.want {
            let (more, fresh, repeat) = self.told(sp.fields, now);
            evs.extend(more);
            if sp.want || fresh || (repeat && sp.frame_type == TYPE_NONE) {
                evs.push(LinkEvent::Answer(hdr.path));
            }
        }
        Ok((evs, hdr.path, newest))
    }

    fn told(&self, mut fields: &[u8], now: Instant) -> (Vec<LinkEvent>, bool, bool) {
        let mut evs = Vec::new();
        let mut fresh = false;
        let mut repeat = false;

        while let Some((tag, v, rest)) = frame::next_field(fields) {
            fields = rest;
            match tag {
                FIELD_REPORT => {
                    if let Some(ack) = frame::parse_ack(v) {
                        self.reported(ack, now);
                    }
                }
                FIELD_BRIEF => {
                    if let Some(short) = frame::parse_brief(v)
                        && let Some(ack) = self.whole_ack(short, now)
                    {
                        self.reported(ack, now);
                    }
                }
                FIELD_SEEN => {
                    let mut ctl = self.ctl.lock();
                    let mut rem = v;
                    while rem.len() >= 3 {
                        let dtag = rem[0];
                        let ver = u16::from_be_bytes([rem[1], rem[2]]);
                        rem = &rem[3..];
                        if !(FIELD_DECL_LO..=FIELD_DECL_HI).contains(&dtag) {
                            continue;
                        }
                        let d = &mut ctl.mine[(dtag - FIELD_DECL_LO) as usize];
                        if d.said && !d.seen && d.ver == ver {
                            d.seen = true;
                            if d.tries == 1
                                && let Some(first) = d.first
                            {
                                self.round_ns.store(
                                    now.saturating_duration_since(first)
                                        .as_nanos()
                                        .min(u64::MAX as u128)
                                        as u64,
                                    Ordering::Relaxed,
                                );
                            }
                        }
                    }
                    let unseen = ctl.mine.iter().any(|d| d.said && !d.seen);
                    if !unseen {
                        self.due.fetch_and(!DUE_DECL, Ordering::Relaxed);
                    }
                }
                t if (FIELD_DECL_LO..=FIELD_DECL_HI).contains(&t) && v.len() >= 2 => {
                    let ver = u16::from_be_bytes([v[0], v[1]]);
                    let is_new = {
                        let mut ctl = self.ctl.lock();
                        let peer = &mut ctl.theirs[(t - FIELD_DECL_LO) as usize];
                        let is_new = !peer.have || (ver.wrapping_sub(peer.ver) as i16) > 0;
                        if is_new {
                            peer.ver = ver;
                            peer.have = true;
                        }
                        let ack_ver = peer.ver;
                        let mut named = false;
                        let mut i = 0;
                        while i + 3 <= ctl.seen.len() {
                            if ctl.seen[i] == t {
                                ctl.seen[i + 1] = (ack_ver >> 8) as u8;
                                ctl.seen[i + 2] = ack_ver as u8;
                                named = true;
                                break;
                            }
                            i += 3;
                        }
                        if !named {
                            ctl.seen.push(t);
                            ctl.seen.push((ack_ver >> 8) as u8);
                            ctl.seen.push(ack_ver as u8);
                        }
                        self.due.fetch_or(DUE_SEEN, Ordering::Relaxed);
                        is_new
                    };
                    if is_new {
                        fresh = true;
                        if let Some(ev) = self.declared(t, &v[2..]) {
                            evs.push(ev);
                        }
                    } else {
                        repeat = true;
                    }
                }
                _ => {} // unknown field skipped per PROTOCOL.md §5.2
            }
        }

        (evs, fresh, repeat)
    }

    fn declared(&self, tag: u8, v: &[u8]) -> Option<LinkEvent> {
        match tag {
            FIELD_SHAPE if v.len() >= 6 => Some(LinkEvent::ShapeCfg {
                win: Window {
                    lo: u16::from_be_bytes([v[0], v[1]]) as usize,
                    hi: u16::from_be_bytes([v[2], v[3]]) as usize,
                },
                max_wire: u16::from_be_bytes([v[4], v[5]]) as usize,
            }),
            FIELD_CARRY if !v.is_empty() => Some(LinkEvent::Carry),
            FIELD_PORTS => {
                let mut ports = Vec::with_capacity((v.len() / 2).min(MAX_PORTS));
                let mut rem = v;
                while rem.len() >= 2 && ports.len() < MAX_PORTS {
                    ports.push(u16::from_be_bytes([rem[0], rem[1]]));
                    rem = &rem[2..];
                }
                Some(LinkEvent::Ports(ports))
            }
            FIELD_PLACE => Some(LinkEvent::Place(v.to_vec())),
            FIELD_EVERY if v.len() >= 4 => {
                let us = u32::from_be_bytes([v[0], v[1], v[2], v[3]]) as u64;
                self.every_us.store(us, Ordering::Relaxed);
                None
            }
            FIELD_CREDIT => {
                let mut credits = [0u16; MAX_PATHS];
                for (path, pkts) in frame::parse_credit(v) {
                    if (path as usize) < MAX_PATHS {
                        credits[path as usize] = pkts;
                    }
                }
                let mut paths = self.paths.lock();
                for (p, &c) in paths.iter_mut().zip(credits.iter()) {
                    p.credit = c;
                }
                None
            }
            FIELD_LINE => {
                if let Some(hint) = frame::parse_line(v) {
                    self.ctl.lock().peer_line = Some(hint);
                    Some(LinkEvent::Line(hint))
                } else {
                    None
                }
            }
            FIELD_KNOCK => Some(LinkEvent::Knock(frame::parse_knocks(v))),
            FIELD_KNOCKED => {
                self.ctl.lock().knock_got = frame::parse_knocks(v);
                self.knock_notify.notify_waiters();
                None
            }
            _ => None,
        }
    }

    fn whole_ack(&self, mut a: AckReport, now: Instant) -> Option<AckReport> {
        if (a.path as usize) >= MAX_PATHS {
            return None;
        }
        a.ctr = self.sess.sent_counter(a.path, a.ctr as u32)?;
        let num = a.ctr & NUMBER_MASK;
        let mut clock = self.brief_clock.lock();
        let mut paths = self.paths.lock();
        let p = &mut paths[a.path as usize];
        if clock.at.is_none() {
            clock.said = 1u64 << 32;
            clock.at = Some(now);
        }
        let base_at = clock.at.unwrap();
        a.packets = frame::near(num.saturating_sub(p.missing), a.packets, 24);
        a.bytes = frame::near(p.reached, a.bytes, 32);
        p.missing = num.saturating_sub(a.packets);
        p.reached = p.reached.max(a.bytes);
        let then = clock
            .said
            .wrapping_add(now.saturating_duration_since(base_at).as_micros() as u64);
        if a.hold == u32::MAX {
            a.recv_at = frame::near(then, a.recv_at, 24);
            return Some(a);
        }
        a.recv_at = frame::near(then.wrapping_sub(a.hold as u64), a.recv_at, 24);
        clock.said = a.recv_at.wrapping_add(a.hold as u64);
        clock.at = Some(now);
        Some(a)
    }

    fn reported(&self, ack: AckReport, now: Instant) {
        if (ack.path as usize) >= MAX_PATHS {
            return;
        }
        let mut paths = self.paths.lock();
        let p = &mut paths[ack.path as usize];
        p.last_ack_at = Some(now);
        if let Some(sent_at) = p.sent_times.remove(&ack.ctr) {
            let sample = now.saturating_duration_since(sent_at);
            let hold = Duration::from_micros(ack.hold as u64);
            let rtt = sample.saturating_sub(hold).max(Duration::from_micros(1));
            let rtt_us = rtt.as_micros() as u64;
            if p.min_rtt_us == 0 || rtt_us < p.min_rtt_us {
                p.min_rtt_us = rtt_us;
            }
        }
        if ack.packets >= p.last_ack_pkts {
            let d_sent = p.sent_pkts.saturating_sub(p.last_sent_at_ack);
            let d_got = ack.packets - p.last_ack_pkts;
            if d_sent >= 4 {
                let sample_loss = (d_sent.saturating_sub(d_got) as f64) / (d_sent as f64);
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
    }

    fn route(&self, f: Frame<'_>) -> Vec<LinkEvent> {
        match f {
            Frame::ProbeReq { gen_id, specs } => vec![LinkEvent::ProbeReq { gen_id, specs }],
            Frame::Keepalive(body) => match body {
                KeepaliveBody::Plain => vec![LinkEvent::Keepalive { moved_sid: None }],
                KeepaliveBody::Moved { new_sid } => vec![LinkEvent::Keepalive {
                    moved_sid: Some(new_sid),
                }],
            },
            Frame::Stream { token, data, short } => {
                let full_token = if short {
                    let low = token as u8;
                    let resolved = self
                        .said_tokens
                        .lock()
                        .ending(low)
                        .or_else(|| self.heard_tokens.lock().ending(low));
                    match resolved {
                        Some(t) => t,
                        None => return Vec::new(),
                    }
                } else {
                    token
                };
                self.heard_tokens.lock().add(full_token);
                vec![LinkEvent::Stream {
                    token: full_token,
                    data: data.to_vec(),
                }]
            }
            Frame::None | Frame::Ignored => Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::tsubasa::crypto::{CAP_STREAM, Initiator, Responder};
    use crate::protocol::tsubasa::sizing::DEFAULT_MAX_WIRE;

    fn pair() -> (Link, Link) {
        let psk = [0x99u8; 32];
        let mut init = Initiator::new(psk, CAP_STREAM).unwrap();
        let resp = Responder::new(vec![psk], CAP_STREAM);
        let hello = init.hello().unwrap();
        let (resp_wire, srv_sess, _) = resp.accept_key(&hello, None).unwrap();
        let cli_sess = init.finish(&resp_wire).unwrap();
        (
            Link::new(cli_sess, Window::default(), DEFAULT_MAX_WIRE, 0).unwrap(),
            Link::new(srv_sess, Window::default(), DEFAULT_MAX_WIRE, 0).unwrap(),
        )
    }

    #[test]
    fn path_selection_skips_unfinished_paths_and_resets_on_resume() {
        let (cli, _) = pair();
        cli.activate_path(2);
        assert_eq!(cli.active_paths().collect::<Vec<_>>(), [0, 2]);
        assert_eq!(cli.pick_path(), 0);
        cli.paths.lock()[2].last_ack_at = Some(Instant::now());
        assert_eq!(cli.pick_path(), 2);
        cli.reset_paths();
        assert_eq!(cli.pick_path(), 0);
    }

    #[test]
    fn declarations_ride_behind_stream_and_stop_once_seen() {
        let (cli, srv) = pair();
        assert!(cli.say_carry(3));
        assert!(!cli.say_carry(3)); // unchanged

        // Declaration rides behind the next outgoing STREAM packet.
        let (path, wire) = cli.encode_stream(7, b"payload").unwrap();
        assert_eq!(path, 0);
        let (evs, rx_path, newest) = srv.decode_on(&wire).unwrap();
        assert_eq!(rx_path, 0);
        assert!(newest);
        assert!(
            evs.iter()
                .any(|e| matches!(e, LinkEvent::Stream { token: 7, data } if data == b"payload"))
        );
        assert!(evs.iter().any(|e| matches!(e, LinkEvent::Carry)));
        assert!(evs.iter().any(|e| matches!(e, LinkEvent::Answer(0))));

        // Server declares its ports and answers immediately via TypeNone.
        assert!(srv.say_ports(&[443, 8443]));
        let reply = srv
            .tell_on(0)
            .expect("answer carrying FieldSeen + FieldPorts");
        let (cli_evs, _, _) = cli.decode_on(&reply).unwrap();
        assert!(
            cli_evs
                .iter()
                .any(|e| matches!(e, LinkEvent::Ports(p) if p == &[443, 8443]))
        );
        assert!(cli_evs.iter().any(|e| matches!(e, LinkEvent::Answer(0))));

        // Client acknowledges FieldPorts, and its own Carry declaration is now seen.
        let ack = cli.tell_on(0).expect("FieldSeen for ports");
        let (srv_evs, _, _) = srv.decode_on(&ack).unwrap();
        assert!(srv_evs.is_empty());
        assert!(!cli.due());
        assert!(!srv.due());
    }

    #[test]
    fn keepalive_want_triggers_report_and_in_place_proves_migration() {
        let (old_cli, old_srv) = pair();
        let (new_cli, new_srv) = pair();

        let ka = new_cli.keepalive_in_place_of(&old_cli);
        let (evs, path, _) = new_srv.decode_on(&ka).unwrap();
        assert_eq!(path, 0);
        let proof = evs
            .iter()
            .find_map(|e| match e {
                LinkEvent::Place(b) => Some(b.clone()),
                _ => None,
            })
            .expect("FieldPlace decoded");
        assert!(old_srv.moved_to(&proof, new_srv.id()));
        assert!(!old_srv.moved_to(&proof, new_srv.id().wrapping_add(1)));
        assert!(evs.iter().any(|e| matches!(e, LinkEvent::Answer(0))));

        // Server answers with FieldReport + FieldSeen; client does NOT ping-pong back.
        let report = new_srv.tell_on(0).expect("report + seen reply");
        let (cli_evs, _, _) = new_cli.decode_on(&report).unwrap();
        assert!(cli_evs.is_empty());
        assert!(!new_cli.due());
    }

    #[test]
    fn brief_report_and_v314_declarations_roundtrip() {
        use crate::protocol::tsubasa::crypto::{CAP_BRIEF, CAP_CREDIT, CAP_KNOCK, CAP_LINE};
        let caps = CAP_STREAM | CAP_BRIEF | CAP_CREDIT | CAP_LINE | CAP_KNOCK;
        let psk = [0x44u8; 32];
        let mut init = Initiator::new(psk, caps).unwrap();
        let resp = Responder::new(vec![psk], caps);
        let hello = init.hello().unwrap();
        let (resp_wire, srv_sess, _) = resp.accept_key(&hello, None).unwrap();
        let cli_sess = init.finish(&resp_wire).unwrap();
        let cli = Link::new(cli_sess, Window::default(), DEFAULT_MAX_WIRE, 0).unwrap();
        let srv = Link::new(srv_sess, Window::default(), DEFAULT_MAX_WIRE, 0).unwrap();

        cli.want_reports(Duration::from_millis(20));
        let ka = cli.keepalive_on(0);
        let (evs, path, _) = srv.decode_on(&ka).unwrap();
        assert_eq!(path, 0);
        assert!(evs.iter().any(|e| matches!(e, LinkEvent::Answer(0))));

        let reply = srv.tell_on(0).expect("brief report");
        let (cli_evs, _, _) = cli.decode_on(&reply).unwrap();
        assert!(cli_evs.is_empty());
        assert!(cli.paths.lock()[0].last_ack_at.is_some());

        assert!(cli.say_credit(0, 100));
        let hint = LineHint {
            bandwidth_bps: 5_000_000.0,
            min_rtt_ms: 42,
            loss: 0.005,
            seen: 0.01,
            all_bps: 10_000_000.0,
        };
        assert!(cli.say_line(hint));
        let k = cli.want_knock(41234, 443);
        let decl_pkt = cli.tell_on(0).expect("declarations");
        let (srv_evs, _, _) = srv.decode_on(&decl_pkt).unwrap();
        assert_eq!(srv.path_credit(0), 100);
        assert_eq!(spends(100), 40);
        assert!(
            srv_evs
                .iter()
                .any(|e| matches!(e, LinkEvent::Line(h) if h.min_rtt_ms == 42))
        );
        assert!(
            srv_evs
                .iter()
                .any(|e| matches!(e, LinkEvent::Knock(ks) if ks == &[k]))
        );

        assert!(srv.say_knocked(&[k]));
        let knocked_pkt = srv.tell_on(0).expect("knocked");
        let _ = cli.decode_on(&knocked_pkt).unwrap();
        assert!(cli.ctl.lock().knock_got.contains(&k));
    }
}
