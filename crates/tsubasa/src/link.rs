//! Tsubasa Link layer binding [`Session`], sizing, inner framing, PQ upgrade,
//! multipath path tracking, and ACK delivery reports.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use parking_lot::{Mutex, RwLock};

use crate::crypto::{CAP_PQ, CRYPTO_OVERHEAD, MAX_PATHS, Session};
use crate::frame::{self, AckFrame, Frame, KeepaliveBody, ProbeSpec, STREAM_HDR};
use crate::pq::PqState;
use crate::sizing::{SizingParams, Window};
use crate::{Error, Result};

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
    sent_pkts: u64,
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
            owed: false,
            min_rtt_us: 0,
            sent_pkts: 0,
            last_ack_pkts: 0,
            last_sent_at_ack: 0,
            loss_ewma: 0.0,
            loss_samples: 0,
            last_ack_at: None,
            sent_times: HashMap::new(),
        }
    }
}

#[derive(Clone, Copy)]
struct LinkParams {
    p: SizingParams,
    obfs_overhead: usize,
}

/// Keyed, size-shaping, PQ/multipath channel over a [`Session`].
pub struct Link {
    sess: Session,
    params: RwLock<LinkParams>,
    pq: Option<PqState>,
    epoch: Instant,
    paths: Mutex<Vec<PathRx>>,
    active_paths: AtomicUsize,
    rr_cursor: AtomicUsize,
    acks_on: AtomicBool,
    hs_rtt_us: AtomicU64,
}

impl Link {
    pub fn new(sess: Session, win: Window, max_wire: usize, obfs_overhead: usize) -> Result<Self> {
        let p = SizingParams {
            overhead: CRYPTO_OVERHEAD + obfs_overhead,
            header: STREAM_HDR,
            max_wire,
            win,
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
            params: RwLock::new(LinkParams { p, obfs_overhead }),
            pq,
            epoch,
            paths: Mutex::new(paths),
            active_paths: AtomicUsize::new(1),
            rr_cursor: AtomicUsize::new(0),
            acks_on: AtomicBool::new(false),
            hs_rtt_us: AtomicU64::new(0),
        })
    }

    pub fn id(&self) -> u32 {
        self.sess.id()
    }

    pub fn has(&self, cap: u64) -> bool {
        self.sess.has(cap)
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

    pub fn enable_acks(&self) {
        self.acks_on.store(true, Ordering::Relaxed);
    }

    pub fn acks_enabled(&self) -> bool {
        self.acks_on.load(Ordering::Relaxed)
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
        if live_len == 0 {
            return (self.rr_cursor.fetch_add(1, Ordering::Relaxed) % n) as u8;
        }
        let cand = &live[..live_len];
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
        let pad_to = self.params.read().p.pad_to(pkt.len())?;
        let inner = frame::build_stream(token, pkt, pad_to)?;
        let path = self.pick_path();
        Ok((path, self.seal_on(path, &inner)))
    }

    pub fn encode_probe(&self, gen_id: u32, target_wire: usize) -> Result<Vec<u8>> {
        let lp = *self.params.read();
        let target = target_wire.min(u16::MAX as usize);
        let ovh = CRYPTO_OVERHEAD + lp.obfs_overhead;
        if target < ovh {
            return Err(Error::FrameBounds);
        }
        let f = frame::build_probe(gen_id, target as u16, target - ovh);
        Ok(self.seal_on(0, &f))
    }

    pub fn encode_ports_ask(&self, carry: u8) -> Vec<u8> {
        self.seal_on(0, &frame::build_ports_ask(carry))
    }

    pub fn encode_ports_on(&self, path: u8, ports: &[u16]) -> Vec<u8> {
        self.seal_on(path, &frame::build_ports(ports))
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
            Frame::ProbeReq { gen_id, specs } => vec![LinkEvent::ProbeReq { gen_id, specs }],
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
                        if p.min_rtt_us == 0 || rtt_us < p.min_rtt_us {
                            p.min_rtt_us = rtt_us;
                        }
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
            Frame::Kem { .. } | Frame::Ignored => Vec::new(),
        }
    }
}
