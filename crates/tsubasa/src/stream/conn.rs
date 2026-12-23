//! Async multiplexed stream connection (`StreamConn` + `StreamConnDriver` + `TsubasaStream`).
//!
//! No detached `tokio::spawn` is performed internally: callers drive `StreamConnDriver::run()`
//! inside their own task supervisor.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tokio::sync::{Notify, mpsc};

use crate::gf256::{FEC_TOGETHER, Repair};
use crate::stream::bbr::{Bbr, RateSample};
use crate::stream::stripe::{
    BULK, LossShare, MARK_DELAY, MAX_RECV_SETS, MAX_STRIPE_SPAN, REPORT_REPEAT, RecvSet, RecvStore,
    STRIPE_MAX, STRIPE_MIN, SURE, SenderStripe, covered,
};
use crate::stream::tally::{Arrivals, FarState, Tally};
use crate::stream::wire::{
    F_GONE, F_OPEN, F_RESET, F_STREAM, StreamFrame, append_report_part, own_part, parse_packet,
};
use crate::{Error, Result};

mod handle;
mod send;

pub use handle::TsubasaStream;
use handle::{ConnShared, SharedTables, StreamInner, StreamState};

pub const DEFAULT_STREAM_WINDOW: u64 = 8 << 20;
pub const DEFAULT_CONN_WINDOW: u64 = 32 << 20;
pub const DEFAULT_SEND_BUFFER: usize = 8 << 20;
pub const DEFAULT_MAX_ACK_DELAY: Duration = Duration::from_millis(5);
pub const DEFAULT_MAX_STREAMS: usize = 1024;
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
pub const DEFAULT_CLIENT_KEEPALIVE: Duration = Duration::from_secs(20);
pub const UDP_PREFIX: &str = "udp:";

pub const RESET_DIAL_FAILED: u8 = 1;
pub const RESET_FLOW_CONTROL: u8 = 2;
pub const RESET_TARGET: u8 = 3;
pub const RESET_STOPPED: u8 = 4;

const ACK_EVERY: usize = 8;
const IN_QUEUE: usize = 4096;
const MAX_PTO_PROBES: usize = 2;
const MAX_SHORT_BURST: usize = 256 << 10;
const PACING_QUANTUM: Duration = Duration::from_millis(1);
const MIN_PACKET_BYTES: usize = 256;
const NO_PACKET_POLL: Duration = Duration::from_millis(20);
const WINDOW_STEP: u64 = 8;
const MAX_DATAGRAMS_OUT: usize = 64;
const MAX_DATAGRAMS_IN: usize = 64;
const DATAGRAM_MAX_AGE: Duration = Duration::from_millis(50);
const DATAGRAM_OVERHEAD: usize = 64;

/// Underlying packet transport supplied by the tunnel session (`Client` or `Server`).
pub trait StreamTransport: Send + Sync + 'static {
    fn send_packet<'a>(
        &'a self,
        pkt: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>>;
    fn max_packet(&self) -> usize;
}

#[derive(Debug, Clone)]
pub struct StreamConfig {
    pub is_client: bool,
    pub stream_window: u64,
    pub conn_window: u64,
    pub send_buffer: usize,
    pub max_ack_delay: Duration,
    pub max_streams: usize,
    pub initial_rtt: Duration,
    pub tail_repair: bool,
    pub idle_timeout: Option<Duration>,
    pub keepalive: Option<Duration>,
    /// Optional transmit rate ceiling in bytes/sec (0 = unlimited, `v1.0.0-rc.3` `-max-rate`).
    pub max_rate: u64,
}

impl StreamConfig {
    pub fn client(initial_rtt: Duration, tail_repair: bool) -> Self {
        Self {
            is_client: true,
            stream_window: DEFAULT_STREAM_WINDOW,
            conn_window: DEFAULT_CONN_WINDOW,
            send_buffer: DEFAULT_SEND_BUFFER,
            max_ack_delay: DEFAULT_MAX_ACK_DELAY,
            max_streams: DEFAULT_MAX_STREAMS,
            initial_rtt: if initial_rtt.is_zero() {
                Duration::from_millis(300)
            } else {
                initial_rtt
            },
            tail_repair,
            idle_timeout: Some(DEFAULT_IDLE_TIMEOUT),
            keepalive: Some(DEFAULT_CLIENT_KEEPALIVE),
            max_rate: 0,
        }
    }

    pub fn server(initial_rtt: Duration, tail_repair: bool) -> Self {
        Self {
            is_client: false,
            stream_window: DEFAULT_STREAM_WINDOW,
            conn_window: DEFAULT_CONN_WINDOW,
            send_buffer: DEFAULT_SEND_BUFFER,
            max_ack_delay: DEFAULT_MAX_ACK_DELAY,
            max_streams: DEFAULT_MAX_STREAMS,
            initial_rtt: if initial_rtt.is_zero() {
                Duration::from_millis(300)
            } else {
                initial_rtt
            },
            tail_repair,
            idle_timeout: Some(DEFAULT_IDLE_TIMEOUT),
            keepalive: None,
            max_rate: 0,
        }
    }
}

/// Handle for opening streams, receiving tunnel packets, and pinging/closing the connection.
#[derive(Clone)]
pub struct StreamConn {
    shared: Arc<ConnShared>,
}

impl StreamConn {
    pub fn new(
        cfg: StreamConfig,
        transport: Arc<dyn StreamTransport>,
    ) -> (Self, StreamConnDriver, mpsc::Receiver<TsubasaStream>) {
        let (in_tx, in_rx) = mpsc::channel(IN_QUEUE);
        let (accept_tx, accept_rx) = mpsc::channel(128);
        let next_id = if cfg.is_client { 1 } else { 2 };
        let mss = transport.max_packet().max(1200);
        let windows_due =
            cfg.stream_window != DEFAULT_STREAM_WINDOW || cfg.conn_window != DEFAULT_CONN_WINDOW;
        let conn_recv_max = cfg.conn_window;
        let ack_delay = cfg.max_ack_delay;

        let shared = Arc::new(ConnShared {
            cfg,
            transport,
            wake: Notify::new(),
            closed: AtomicBool::new(false),
            ping_req: AtomicBool::new(false),
            mu: Mutex::new(SharedTables {
                streams: HashMap::new(),
                next_id,
                peer_window: DEFAULT_STREAM_WINDOW,
                dg_out: VecDeque::new(),
                forgotten: HashMap::new(),
            }),
            in_tx,
        });

        let now = Instant::now();
        let driver = StreamConnDriver {
            shared: Arc::clone(&shared),
            in_rx,
            accept_tx,
            pn: 0,
            unacked: VecDeque::new(),
            listed: 0,
            settled: 0,
            settled_delivered: 0,
            inflight: 0,
            srtt: None,
            rttvar: Duration::ZERO,
            latest_rtt: None,
            min_rtt: None,
            pto_count: 0,
            last_eliciting: None,
            probes_due: 0,
            delivered: 0,
            delivered_at: now,
            first_sent_at: now,
            app_limited_until: 0,
            cc: Bbr::new(mss),
            next_send: now,
            elicited_no_ack: 0,
            ack_thresh: ACK_EVERY,
            ack_delay,
            peer_af_seq: 0,
            af_seq: 0,
            af_thresh: 0,
            af_delay: Duration::ZERO,
            ack_due: None,
            ack_now: false,
            conn_peer_max: DEFAULT_CONN_WINDOW,
            conn_told: false,
            windows_due,
            conn_sent: 0,
            conn_recv_max,
            conn_recvd: 0,
            conn_consumed_base: 0,
            ctrl: VecDeque::new(),
            last_recv: now,
            last_send_at: now,
            ping_due: false,
            loss: LossShare::default(),
            backlog: 0,
            burst_left: 0,
            burst_rate: 0.0,
            stripes: Vec::new(),
            live_stripes: 0,
            open_stripe: None,
            quiet_due: None,
            quiet_held: false,
            quiet_done: false,
            last_member: 0,
            peer_mark: 0,
            mark_due: None,
            store: RecvStore::new(),
            sets: Vec::new(),
            arr: Arrivals::new(),
            far: FarState::default(),
            tell_whole: 0,
            out_batch: Vec::new(),
            fed_streams: Vec::new(),
        };

        (Self { shared }, driver, accept_rx)
    }

    pub fn is_closed(&self) -> bool {
        self.shared.closed.load(Ordering::Acquire)
    }

    pub fn receive(&self, pkt: Vec<u8>) {
        let _ = self.shared.in_tx.try_send(pkt);
    }

    pub fn ping(&self) {
        self.shared.ping_req.store(true, Ordering::Release);
        self.shared.wake.notify_one();
    }

    pub fn close(&self) {
        self.shared.close_all();
    }

    pub fn open(&self, addr: &str) -> Result<TsubasaStream> {
        if addr.len() > 255 {
            return Err(Error::InvalidConfig(
                "stream target address > 255 bytes".into(),
            ));
        }
        if self.shared.closed.load(Ordering::Acquire) {
            return Err(Error::Closed);
        }
        let inner = {
            let mut tbl = self.shared.mu.lock();
            if self.shared.closed.load(Ordering::Acquire) {
                return Err(Error::Closed);
            }
            let id = tbl.next_id;
            tbl.next_id += 2;
            let inner = Arc::new(StreamInner {
                id,
                local: true,
                shared: Arc::clone(&self.shared),
                state: Mutex::new(StreamState::new(
                    addr.to_string(),
                    tbl.peer_window,
                    self.shared.cfg.stream_window,
                )),
                dg_notify: Notify::new(),
            });
            tbl.streams.insert(id, Arc::clone(&inner));
            inner
        };
        self.shared.wake.notify_one();
        Ok(TsubasaStream { inner })
    }
}

#[derive(Clone)]
enum CtrlFrame {
    MaxData { id: u64, max: u64 },
    Reset { id: u64, code: u8 },
    AckFreq { seq: u64, every: u64, delay_us: u64 },
}

#[derive(Clone)]
struct SentFrameInfo {
    typ: u8,
    id: u64,
    len: u64,
    fin: bool,
}

struct SentPacket {
    pn: u64,
    at: Instant,
    size: usize,
    frames: Vec<SentFrameInfo>,
    delivered: u64,
    delivered_at: Instant,
    first_sent_at: Instant,
    app_limited: bool,
    phase: u8,
    mark: u64,
    stripe_first: Option<u64>,
    acked_in: bool,
}

/// Async event loop driving a single [`StreamConn`].
pub struct StreamConnDriver {
    shared: Arc<ConnShared>,
    in_rx: mpsc::Receiver<Vec<u8>>,
    accept_tx: mpsc::Sender<TsubasaStream>,

    pn: u64,
    unacked: VecDeque<SentPacket>,
    listed: usize,
    settled: u64,
    settled_delivered: u64,
    inflight: usize,

    srtt: Option<Duration>,
    rttvar: Duration,
    latest_rtt: Option<Duration>,
    min_rtt: Option<Duration>,
    pto_count: u32,
    last_eliciting: Option<Instant>,
    probes_due: usize,
    delivered: u64,
    delivered_at: Instant,
    first_sent_at: Instant,
    app_limited_until: u64,
    cc: Bbr,
    next_send: Instant,

    elicited_no_ack: usize,
    ack_thresh: usize,
    ack_delay: Duration,
    peer_af_seq: u64,
    af_seq: u64,
    af_thresh: usize,
    af_delay: Duration,
    ack_due: Option<Instant>,
    ack_now: bool,

    conn_peer_max: u64,
    conn_told: bool,
    windows_due: bool,
    conn_sent: u64,
    conn_recv_max: u64,
    conn_recvd: u64,
    conn_consumed_base: u64,
    ctrl: VecDeque<CtrlFrame>,

    last_recv: Instant,
    last_send_at: Instant,
    ping_due: bool,

    loss: LossShare,
    backlog: u64,
    burst_left: usize,
    burst_rate: f64,

    stripes: Vec<SenderStripe>,
    live_stripes: usize,
    open_stripe: Option<u64>, // `first` of currently open stripe
    quiet_due: Option<Instant>,
    quiet_held: bool,
    quiet_done: bool,
    last_member: u64,
    peer_mark: u64,
    mark_due: Option<Instant>,

    store: RecvStore,
    sets: Vec<RecvSet>,
    arr: Arrivals,
    far: FarState,
    tell_whole: usize,

    out_batch: Vec<Vec<u8>>,
    fed_streams: Vec<Arc<StreamInner>>,
}

impl StreamConnDriver {
    /// Drives the stream connection until closed or idle timeout.
    pub async fn run(mut self) {
        while !self.shared.closed.load(Ordering::Acquire) {
            let sleep_dur = self.next_deadline(Instant::now());
            let notified = self.shared.wake.notified();
            tokio::select! {
                biased;
                maybe_pkt = self.in_rx.recv() => {
                    let Some(pkt) = maybe_pkt else { break };
                    let now = Instant::now();
                    self.on_packet(&pkt, now);
                    for _ in 0..64 {
                        match self.in_rx.try_recv() {
                            Ok(more) => self.on_packet(&more, now),
                            Err(_) => break,
                        }
                    }
                }
                _ = notified => {}
                _ = tokio::time::sleep(sleep_dur) => {}
            }

            if self.shared.closed.load(Ordering::Acquire) {
                break;
            }
            if self.shared.ping_req.swap(false, Ordering::AcqRel) {
                self.ping_due = true;
            }

            let now = Instant::now();
            self.on_timers(now);
            if self.shared.closed.load(Ordering::Acquire) {
                break;
            }
            self.send_all(now);
            self.reap(now);

            // Transmit all built packets outside any lock.
            if !self.out_batch.is_empty() {
                let batch = std::mem::take(&mut self.out_batch);
                for pkt in batch {
                    let _ = self.shared.transport.send_packet(pkt).await;
                }
            }
            self.wake_writers();
        }
        self.shared.close_all();
    }

    // ---- Receiving ----

    fn on_packet(&mut self, p: &[u8], now: Instant) {
        let Ok(parsed) = parse_packet(p) else {
            return;
        };
        if parsed.below > parsed.pn {
            return;
        }
        self.last_recv = now;
        self.on_frames(&parsed.reports, now);
        if parsed.pn == 0 {
            return;
        }

        let pn = parsed.pn;
        self.recv_advance(pn - parsed.below);

        let mut eliciting = false;
        let mut repair_first: Option<u64> = None;
        let mut member_of: Option<(u64, usize)> = None;
        for f in &parsed.frames {
            match f {
                StreamFrame::Tally(_) => {}
                StreamFrame::Member { index, off } => {
                    if *off < pn && (*index as usize) < STRIPE_MAX {
                        member_of = Some((pn - *off, *index as usize));
                    }
                }
                StreamFrame::Repair { first, .. } => {
                    eliciting = true;
                    repair_first = Some(*first);
                }
                _ => {
                    eliciting = true;
                }
            }
        }

        let dup = self.store.got(pn);
        if !dup {
            let recv_cap = (2 * self.shared.cfg.conn_window) as usize + (4 << 20);
            if let Some((of, _)) = member_of
                && (self.store.held > recv_cap || !self.set_fits(of))
            {
                return;
            }
            if let Some(rf) = repair_first
                && !self.set_fits(rf)
            {
                return;
            }
            let (keep, first, index) = if let Some((of, idx)) = member_of {
                (Some(own_part(p).to_vec()), of, idx)
            } else {
                (None, 0, 0)
            };
            if !self.store.put(pn, keep, first, index) {
                return;
            }
            if let Some((of, _)) = member_of {
                self.set_of(of).got += 1;
            }
        }

        let prev_top = self.arr.top;
        let prev_settled = self.arr.settled;
        self.arr.add(pn, now, !dup);
        if pn > prev_top {
            if self.arr.settle(now) {
                self.ack_now = true;
            }
        } else if eliciting && pn < prev_settled {
            self.ack_now = true;
        }
        if eliciting {
            self.elicited_no_ack += 1;
            if self.elicited_no_ack >= self.ack_thresh {
                self.ack_now = true;
            } else if self.ack_due.is_none() {
                self.ack_due = Some(now + self.ack_delay);
            }
        }
        if dup {
            return;
        }
        self.on_frames(&parsed.frames, now);
        if let Some((of, _)) = member_of
            && !self.sets.is_empty()
        {
            self.try_rebuild_set(of, now);
        }
    }

    fn on_rebuilt(&mut self, b: &[u8], now: Instant) {
        let Ok(parsed) = parse_packet(b) else {
            return;
        };
        if parsed.pn == 0 || self.store.got(parsed.pn) || !self.store.put(parsed.pn, None, 0, 0) {
            return;
        }
        self.on_frames(&parsed.frames, now);
    }

    fn on_frames(&mut self, frames: &[StreamFrame<'_>], now: Instant) {
        for f in frames {
            match f {
                StreamFrame::Tally(t) => self.on_tally(t, now),
                StreamFrame::Gone => {
                    log::debug!("tsubasa stream: peer sent GONE, closing stream connection");
                    self.shared.close_all();
                }
                StreamFrame::Repair {
                    first,
                    span,
                    k,
                    seed,
                    coded,
                } => {
                    self.on_repair(*first, *span, *k as usize, *seed, coded, now);
                }
                StreamFrame::Datagram { id, data } => {
                    if let Some(s) = self.peer_stream(*id) {
                        s.push_datagram(data.to_vec());
                    }
                }
                StreamFrame::AckFreq {
                    seq,
                    every,
                    delay_us,
                } => {
                    if *seq > self.peer_af_seq {
                        self.peer_af_seq = *seq;
                        self.ack_thresh = (*every as usize).clamp(1, ACK_EVERY);
                        self.ack_delay =
                            Duration::from_micros(*delay_us).min(self.shared.cfg.max_ack_delay);
                    }
                }
                StreamFrame::Stream { fin, id, off, data } => {
                    if let Some(s) = self.peer_stream(*id) {
                        self.on_stream_data(&s, *off, data, *fin);
                    } else {
                        self.late_data(*id, *off + data.len() as u64);
                    }
                }
                StreamFrame::Open { id, addr } => {
                    if let Some(s) = self.peer_stream(*id) {
                        let announce = {
                            let mut st = s.state.lock();
                            let a = st.addr.is_empty() && !st.accepted;
                            st.addr = addr.clone();
                            st.accepted |= a;
                            a
                        };
                        if announce
                            && self
                                .accept_tx
                                .try_send(TsubasaStream {
                                    inner: Arc::clone(&s),
                                })
                                .is_err()
                        {
                            self.reset_stream(&s, RESET_DIAL_FAILED);
                        }
                    }
                }
                StreamFrame::Windows {
                    stream_win,
                    conn_win,
                } => {
                    if !self.conn_told {
                        self.conn_peer_max = *conn_win;
                    }
                    let mut tbl = self.shared.mu.lock();
                    tbl.peer_window = *stream_win;
                    for s in tbl.streams.values() {
                        let mut st = s.state.lock();
                        if !st.peer_told {
                            st.peer_max = *stream_win;
                        }
                    }
                }
                StreamFrame::MaxData { id, max } => {
                    if *id == 0 {
                        self.conn_told = true;
                        if *max > self.conn_peer_max {
                            self.conn_peer_max = *max;
                        }
                    } else if let Some(s) = self.get_stream(*id) {
                        let mut st = s.state.lock();
                        if *max > st.peer_max || !st.peer_told {
                            st.peer_max = *max;
                        }
                        st.peer_told = true;
                    }
                }
                StreamFrame::Reset { id, .. } => {
                    if let Some(s) = self.get_stream(*id) {
                        {
                            let mut st = s.state.lock();
                            st.reset_recv = true;
                            st.write_off();
                        }
                        s.fail(io::ErrorKind::ConnectionReset);
                    }
                }
                StreamFrame::Ping | StreamFrame::Member { .. } => {}
            }
        }
    }

    fn get_stream(&self, id: u64) -> Option<Arc<StreamInner>> {
        self.shared.mu.lock().streams.get(&id).cloned()
    }

    fn peer_stream(&self, id: u64) -> Option<Arc<StreamInner>> {
        let mut tbl = self.shared.mu.lock();
        if let Some(s) = tbl.streams.get(&id) {
            return Some(Arc::clone(s));
        }
        let peer_odd = !self.shared.cfg.is_client;
        if id == 0 || (id % 2 == 1) != peer_odd || self.shared.closed.load(Ordering::Acquire) {
            return None;
        }
        if tbl.forgotten.contains_key(&id) {
            return None;
        }
        let peer_count = tbl
            .streams
            .keys()
            .filter(|&&sid| (sid % 2 == 1) == peer_odd)
            .count();
        if peer_count >= self.shared.cfg.max_streams {
            return None;
        }
        let s = Arc::new(StreamInner {
            id,
            local: false,
            shared: Arc::clone(&self.shared),
            state: Mutex::new(StreamState::new(
                String::new(),
                tbl.peer_window,
                self.shared.cfg.stream_window,
            )),
            dg_notify: Notify::new(),
        });
        tbl.streams.insert(id, Arc::clone(&s));
        Some(s)
    }

    fn on_stream_data(&mut self, s: &Arc<StreamInner>, off: u64, data: &[u8], fin: bool) {
        let end = off + data.len() as u64;
        let mut do_reset: Option<u8> = None;
        {
            let mut st = s.state.lock();
            if st.reset_recv || st.reset_sent {
                if end > st.recv_high {
                    self.conn_recvd += end - st.recv_high;
                    st.recv_high = end;
                }
                st.write_off();
                return;
            }
            let slack = DEFAULT_STREAM_WINDOW.max(self.shared.cfg.stream_window)
                - self.shared.cfg.stream_window;
            if end > st.recv_max.saturating_add(slack) {
                do_reset = Some(RESET_FLOW_CONTROL);
            } else {
                if end > st.recv_high {
                    self.conn_recvd += end - st.recv_high;
                    st.recv_high = end;
                }
                if st.read_closed && end > st.recv_next && !data.is_empty() {
                    do_reset = Some(RESET_STOPPED);
                } else {
                    if fin {
                        st.fin_recv = true;
                        st.recv_fin_off = end;
                    }
                    if end > st.recv_next && !data.is_empty() {
                        if off > st.recv_next {
                            match st.segs.get(&off) {
                                Some(existing) if existing.len() >= data.len() => {}
                                _ => {
                                    st.segs.insert(off, data.to_vec());
                                }
                            }
                        } else {
                            let skip = (st.recv_next - off) as usize;
                            st.deliver(&data[skip..]);
                            while let Some((&seg_off, _)) = st.segs.first_key_value() {
                                if seg_off > st.recv_next {
                                    break;
                                }
                                let (_, seg_b) = st.segs.pop_first().unwrap();
                                let seg_end = seg_off + seg_b.len() as u64;
                                if seg_end > st.recv_next {
                                    let sskip = (st.recv_next - seg_off) as usize;
                                    st.deliver(&seg_b[sskip..]);
                                }
                            }
                        }
                    }
                    st.wake_all();
                }
            }
        }
        if fin {
            s.dg_notify.notify_waiters();
        }
        if let Some(code) = do_reset {
            self.reset_stream(s, code);
        }
    }

    fn late_data(&mut self, id: u64, end: u64) {
        let mut tbl = self.shared.mu.lock();
        if let Some((_, high)) = tbl.forgotten.get_mut(&id)
            && end > *high
        {
            let diff = end - *high;
            self.conn_consumed_base += diff;
            self.conn_recvd += diff;
            *high = end;
        }
    }

    // ---- Receive Stripes ----

    fn recv_advance(&mut self, w: u64) {
        if w <= self.store.base {
            return;
        }
        self.store.advance(w);
        self.sets.retain(|s| s.first >= w);
    }

    fn recv_next(&mut self) -> u64 {
        if self.arr.next < self.store.base {
            self.arr.next = self.store.base;
        }
        if self.arr.next == 0 {
            self.arr.next = 1;
        }
        while self.arr.next <= self.arr.top && self.store.got(self.arr.next) {
            self.arr.next += 1;
        }
        self.arr.next
    }

    fn sets_below(&mut self, next: u64) {
        while self.sets.len() > 1 && self.sets[1].first <= next {
            self.sets.remove(0);
        }
    }

    fn find_set(&self, first: u64) -> std::result::Result<usize, usize> {
        self.sets.binary_search_by_key(&first, |s| s.first)
    }

    fn set_fits(&self, first: u64) -> bool {
        self.find_set(first).is_ok() || self.sets.len() < MAX_RECV_SETS
    }

    fn set_of(&mut self, first: u64) -> &mut RecvSet {
        match self.find_set(first) {
            Ok(i) => &mut self.sets[i],
            Err(i) => {
                self.sets.insert(i, RecvSet::new(first));
                &mut self.sets[i]
            }
        }
    }

    fn on_repair(
        &mut self,
        first: u64,
        span: u64,
        k: usize,
        seed: u32,
        coded: &[u8],
        now: Instant,
    ) {
        if k == 0
            || k > STRIPE_MAX
            || span >= MAX_STRIPE_SPAN
            || (k as u64) > span + 1
            || coded.is_empty()
            || first == 0
            || first < self.store.base
        {
            return;
        }
        let next = self.recv_next();
        match self.find_set(first) {
            Err(_) if first < next => {
                self.report_whole();
                return;
            }
            Ok(i) if self.sets[i].whole => {
                self.report_whole();
                return;
            }
            _ => {}
        }
        let set = self.set_of(first);
        if set.k == 0 {
            set.span = span;
            set.k = k;
            set.e = coded.len();
        }
        if set.span != span || set.k != k || coded.len() != set.e || set.repairs.len() >= 2 * k + 8
        {
            return;
        }
        set.repairs.push(Repair {
            seed,
            coded: coded.to_vec(),
        });
        self.try_rebuild_set(first, now);
    }

    fn try_rebuild_set(&mut self, first: u64, now: Instant) {
        let Ok(i) = self.find_set(first) else {
            return;
        };
        let rebuilt = self.sets[i].try_rebuild(&mut self.store);
        if let Some(pkts) = rebuilt {
            self.report_whole();
            for pkt in pkts {
                self.on_rebuilt(&pkt, now);
            }
        }
    }

    fn report_whole(&mut self) {
        self.tell_whole = REPORT_REPEAT;
        self.ack_now = true;
    }

    fn reports_sent(&mut self, now: Instant) {
        if self.tell_whole == 0 {
            return;
        }
        self.tell_whole -= 1;
        if self.tell_whole > 0 && self.ack_due.is_none() {
            let srtt = self.srtt.unwrap_or(self.shared.cfg.initial_rtt);
            let gap = (srtt / 16).clamp(Duration::from_millis(2), Duration::from_millis(20));
            self.ack_due = Some(now + gap);
        }
    }

    // ---- Tally & Sender Stripes ----

    fn sent_packet(&self, pn: u64) -> Option<&SentPacket> {
        let first = self.unacked.front()?.pn;
        if pn < first {
            return None;
        }
        self.unacked.get((pn - first) as usize)
    }

    fn on_tally(&mut self, t: &Tally, now: Instant) {
        if t.largest > self.pn {
            // Peer has state from a different connection: send GONE and close.
            let mut pkt = Vec::new();
            append_report_part(&mut pkt, &[F_GONE]);
            self.out_batch.push(pkt);
            self.shared.close_all();
            return;
        }
        let was = self.far;
        if t.settled < was.settled || t.next < was.next || t.largest < was.largest {
            return;
        }
        self.far = FarState {
            largest: t.largest,
            settled: t.settled,
            next: t.next,
        };

        let mut rtt_pkt = None;
        if t.largest > was.largest
            && let Some(p) = self.sent_packet(t.largest)
        {
            let p_mark = p.mark;
            rtt_pkt = Some((
                p.at,
                p.first_sent_at,
                p.delivered_at,
                p.delivered,
                p.app_limited,
            ));
            self.peer_mark = self.peer_mark.max(p_mark);
        }

        // Update stripe state and mark newly delivered member packets before
        // draining settled packets from `unacked`.
        self.stripes_apply(t);
        self.settle_unacked(t);
        self.review_stripes(now);
        if t.more
            && let Some(first_named) = t.stripes.first()
            && first_named.first < self.watermark(self.pn + 1)
        {
            self.ping_due = true;
        }

        let ahead_acked: usize = self
            .unacked
            .iter()
            .filter(|p| p.pn < t.next || p.acked_in || p.pn == t.largest)
            .map(|p| p.size)
            .sum::<usize>()
            .min(self.listed);
        let prev_delivered = self.delivered;
        let new_delivered = self.settled_delivered.saturating_add(ahead_acked as u64);
        if new_delivered > self.delivered {
            self.delivered = new_delivered;
            self.delivered_at = now;
            self.pto_count = 0;
        }

        let mut rs = RateSample::default();
        if let Some((p_at, p_first_sent, p_deliv_at, p_deliv, p_app_lim)) = rtt_pkt {
            let sample = now
                .saturating_duration_since(p_at)
                .max(Duration::from_micros(1));
            self.update_rtt(sample, Duration::ZERO);
            rs.rtt = self.latest_rtt;
            self.first_sent_at = p_at;
            let send_iv = p_at.saturating_duration_since(p_first_sent);
            let ack_iv = now.saturating_duration_since(p_deliv_at);
            let interval = send_iv.max(ack_iv);
            let floor = self.min_rtt.unwrap_or(Duration::from_millis(1));
            if interval >= floor / 2 && !interval.is_zero() && self.delivered > p_deliv {
                rs.rate = (self.delivered - p_deliv) as f64 / interval.as_secs_f64();
            }
            rs.prior_delivered = p_deliv;
            rs.app_limited = p_app_lim;
        }

        if self.app_limited_until > 0 && self.delivered > self.app_limited_until {
            self.app_limited_until = 0;
        }
        self.inflight = self.listed.saturating_sub(ahead_acked);
        if self.delivered > prev_delivered || t.settled > was.settled || t.largest > was.largest {
            self.cc.on_ack(now, self.delivered, rs, self.inflight);
        }
    }

    fn update_rtt(&mut self, sample: Duration, mut ack_delay: Duration) {
        self.latest_rtt = Some(sample);
        if self.min_rtt.is_none_or(|m| sample < m) {
            self.min_rtt = Some(sample);
        }
        if ack_delay > self.shared.cfg.max_ack_delay {
            ack_delay = self.shared.cfg.max_ack_delay;
        }
        let min_rtt = self.min_rtt.unwrap();
        let adj = if sample >= min_rtt + ack_delay {
            sample - ack_delay
        } else {
            sample
        };
        match self.srtt {
            None => {
                self.srtt = Some(adj);
                self.rttvar = adj / 2;
            }
            Some(srtt) => {
                let d = srtt.abs_diff(adj);
                self.rttvar = (self.rttvar * 3 + d) / 4;
                self.srtt = Some((srtt * 7 + adj) / 8);
            }
        }
    }

    fn settle_unacked(&mut self, t: &Tally) {
        let mut n = 0usize;
        let mut sent = 0usize;
        let mut est_lost = 0.0f64;
        while self.unacked.front().is_some_and(|p| p.pn < t.settled) {
            let p = self.unacked.pop_front().unwrap();
            let share = if p.pn < t.next || p.acked_in || p.pn == t.largest {
                1.0
            } else if let Some(first) = p.stripe_first {
                match self.stripes.iter().find(|s| s.first == first) {
                    None => 1.0,
                    Some(s) if s.done || s.got >= s.k => 1.0,
                    Some(s) => {
                        let settled_tot =
                            s.k.saturating_sub(s.fly)
                                .saturating_add(s.rep_pns.len().saturating_sub(s.rep_fly));
                        let got_tot = s.got.saturating_add(s.rep_got);
                        ((got_tot as f64) / (settled_tot.max(1) as f64)).clamp(0.0, 1.0)
                    }
                }
            } else {
                0.0
            };
            let got = (p.size as f64) * share;
            let lost = (p.size as f64) - got;
            self.cc.fate_of(p.phase, got, lost);
            self.settled_delivered = self.settled_delivered.saturating_add(got.round() as u64);
            est_lost += 1.0 - share;
            sent += p.size;
            n += 1;
        }
        if n == 0 {
            return;
        }
        let lost_pkts = (est_lost.round() as usize).min(n);
        self.loss.fates(n, lost_pkts);
        self.listed = self.listed.saturating_sub(sent);
        self.settled += sent as u64;
    }

    fn stripes_apply(&mut self, t: &Tally) {
        let mut named = t.stripes.as_slice();
        let last = named.last().map_or(0, |s| s.first);
        let max_mark = t.settled.max(t.next);

        let mut ack_pns: Vec<u64> = Vec::new();
        for s in &mut self.stripes {
            if s.first >= max_mark && s.first > last {
                break;
            }
            if s.done {
                continue;
            }
            while !named.is_empty() && named[0].first < s.first {
                named = &named[1..];
            }
            while s.heard < s.member_pns.len() && s.member_pns[s.heard] < t.next {
                ack_pns.push(s.member_pns[s.heard]);
                s.heard += 1;
            }
            if s.closed && s.first + s.span < t.next {
                ack_pns.extend(s.member_pns.iter().copied());
                s.got = s.k;
                s.fly = 0;
            } else if let Some(h) = named.first().filter(|h| h.first == s.first) {
                if h.whole {
                    if s.closed {
                        ack_pns.extend(s.member_pns.iter().copied());
                        s.got = s.k;
                        s.fly = 0;
                    }
                } else {
                    s.got = h.packets.min(s.k);
                    s.rep_got = h.repairs;
                    if s.got == s.k {
                        ack_pns.extend(s.member_pns.iter().copied());
                    }
                    let m_idx = s.member_pns.partition_point(|&pn| pn < t.settled);
                    s.fly = s.member_pns.len().saturating_sub(m_idx);
                    let r_idx = s.rep_pns.partition_point(|&pn| pn < t.settled);
                    s.rep_fly = s.rep_pns.len().saturating_sub(r_idx);
                }
            } else if s.first < t.settled && (!t.more || s.first < last) {
                let below = s.member_pns.partition_point(|&pn| pn < t.next);
                s.got = below.min(s.k);
                s.rep_got = 0;
                if s.got == s.k {
                    ack_pns.extend(s.member_pns.iter().copied());
                }
                let m_idx = s.member_pns.partition_point(|&pn| pn < t.settled);
                s.fly = s.member_pns.len().saturating_sub(m_idx);
                let r_idx = s.rep_pns.partition_point(|&pn| pn < t.settled);
                s.rep_fly = s.rep_pns.len().saturating_sub(r_idx);
            }
        }
        for pn in ack_pns {
            self.mark_packet_in(pn);
        }
    }

    fn mark_packet_in(&mut self, pn: u64) {
        let Some(first) = self.unacked.front().map(|p| p.pn) else {
            return;
        };
        if pn < first {
            return;
        }
        let idx = (pn - first) as usize;
        let frames = {
            let Some(p) = self.unacked.get_mut(idx) else {
                return;
            };
            if p.acked_in {
                return;
            }
            p.acked_in = true;
            p.frames.clone()
        };
        for f in frames {
            if let Some(s) = self.get_stream(f.id) {
                let mut st = s.state.lock();
                match f.typ {
                    F_STREAM => {
                        st.unacked = st.unacked.saturating_sub(f.len);
                        if f.fin {
                            st.fin_acked = true;
                        }
                    }
                    F_OPEN => st.open_acked = true,
                    F_RESET => st.reset_acked = true,
                    _ => {}
                }
            }
        }
    }

    fn watermark(&mut self, pn: u64) -> u64 {
        let mut drop_n = 0;
        while drop_n < self.stripes.len() && self.stripes[drop_n].done {
            drop_n += 1;
        }
        if drop_n > 0 {
            self.stripes.drain(..drop_n);
        }
        self.stripes.first().map_or(pn, |s| s.first)
    }

    fn sizing_loss(&self) -> LossShare {
        self.loss
    }

    fn stripe_size(&self) -> usize {
        (self.cc.bdp() / self.cc.mss.max(1)).clamp(STRIPE_MIN, STRIPE_MAX)
    }

    fn ahead_conf(&self) -> f64 {
        if self.app_limited_until > 0 {
            SURE
        } else {
            BULK
        }
    }

    fn close_stripe_idx(&mut self, idx: usize, conf: f64) {
        let s = &mut self.stripes[idx];
        if s.closed {
            return;
        }
        s.closed = true;
        if self.open_stripe == Some(s.first) {
            self.open_stripe = None;
        }
        if conf > 0.0 && self.shared.cfg.tail_repair && !s.done && s.got < s.k {
            if conf > s.aim {
                s.aim = conf;
            }
            s.ahead = true;
        }
    }

    fn stripe_full(&mut self) {
        let Some(open_first) = self.open_stripe else {
            return;
        };
        let target_size = self.stripe_size();
        let conf = self.ahead_conf();
        if let Some(idx) = self.stripes.iter().position(|s| s.first == open_first) {
            let s = &self.stripes[idx];
            if s.member_pns.len() >= target_size || (self.pn + 1 - s.first) >= MAX_STRIPE_SPAN {
                self.close_stripe_idx(idx, conf);
            }
        }
    }

    fn review_stripes(&mut self, now: Instant) {
        let loss_est = self.sizing_loss();
        let mut any_settled = false;
        for i in 0..self.stripes.len() {
            if self.stripes[i].done {
                continue;
            }
            if self.stripes[i].is_settled() {
                self.stripes[i].release();
                self.live_stripes = self.live_stripes.saturating_sub(1);
                any_settled = true;
                continue;
            }
            if self.stripes[i].must == 0 || self.stripes[i].missing() == 0 {
                continue;
            }
            if !self.stripes[i].closed {
                self.close_stripe_idx(i, 0.0);
            }
            let s = &mut self.stripes[i];
            let need = s.need();
            if need <= 0 {
                if s.rep_fly == 0 && s.fly == 0 && s.aim == 0.0 && s.poke == 0 {
                    s.poke = 1;
                }
                continue;
            }
            let conf = s.sure_conf();
            if s.aim < conf && covered(loss_est.sized(false), need, 0, s.rep_fly) < 1.0 - conf {
                s.aim = conf;
            }
        }
        if any_settled && self.live_stripes == 0 && self.peer_mark <= self.last_member {
            self.mark_due = Some(now + MARK_DELAY);
        }
    }

    fn stripe_wants(&self, s: &SenderStripe) -> bool {
        if s.done {
            return false;
        }
        self.stripe_grants(s, s.poke, s.rep_fly)
    }

    fn stripe_grants(&self, s: &SenderStripe, poke: usize, fly: usize) -> bool {
        if poke > 0 {
            return true;
        }
        if s.aim > 0.0 && fly < 4 * s.member_pns.len() + 8 {
            let srcs = if s.ahead { s.fly } else { 0 };
            let mut p = self.sizing_loss().sized(s.tail || s.size <= 512);
            if s.aim < SURE && self.cc.fate_runs > 0 {
                p = p.min(self.cc.loss_down);
            }
            return covered(p, s.need(), srcs, fly) < s.aim;
        }
        false
    }

    fn stripe_due(&self, s: &SenderStripe) -> usize {
        let mut n = 1usize;
        while n < FEC_TOGETHER && self.stripe_grants(s, s.poke.saturating_sub(n), s.rep_fly + n) {
            n += 1;
        }
        n
    }

    fn next_owing_stripe_idx(&mut self) -> Option<usize> {
        for i in 0..self.stripes.len() {
            if self.stripes[i].done {
                continue;
            }
            if self.stripe_wants(&self.stripes[i]) {
                return Some(i);
            }
            if self.stripes[i].aim > 0.0 {
                self.stripes[i].aim = 0.0;
                self.stripes[i].ahead = false;
            }
        }
        None
    }

    fn next_probe_stripe_idx(&mut self) -> Option<usize> {
        let loss_est = self.sizing_loss();
        for i in 0..self.stripes.len() {
            if self.stripes[i].done
                || self.stripes[i].must == 0
                || self.stripes[i].got == self.stripes[i].k
            {
                continue;
            }
            if !self.stripes[i].closed {
                self.close_stripe_idx(i, 0.0);
            }
            let s = &mut self.stripes[i];
            if s.poke == 0 {
                s.poke = 4;
                let p = loss_est.sized(true);
                let conf = s.sure_conf();
                while s.poke < 16 && covered(p, 2, 0, s.poke) < conf {
                    s.poke += 1;
                }
            }
            return Some(i);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DummyTransport;

    impl StreamTransport for DummyTransport {
        fn send_packet<'a>(
            &'a self,
            _pkt: Vec<u8>,
        ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }

        fn max_packet(&self) -> usize {
            1200
        }
    }

    /// Mirrors upstream PR #26 (`TestTrailingDataAfterCloseCreditsConnectionWindow`):
    /// trailing data arriving after a stream is closed locally triggers a reset
    /// and must still credit `recv_high`, `conn_recvd`, and `consumed` so the
    /// peer's connection window is not leaked.
    #[test]
    fn trailing_data_after_close_credits_connection_window() {
        let now = Instant::now();
        let (_conn, mut drv, _accept_rx) = StreamConn::new(
            StreamConfig::server(Duration::from_millis(50), false),
            Arc::new(DummyTransport),
        );
        let s = drv.peer_stream(1).expect("peer_stream(1)");
        {
            let mut st = s.state.lock();
            st.read_closed = true;
            st.write_closed = true;
            st.write_off();
        }

        let seg = vec![0xABu8; 1200];
        drv.on_stream_data(&s, 0, &seg, true);
        drv.queue_window_updates(now);

        let check = |drv: &StreamConnDriver, s: &Arc<StreamInner>, stage: &str| {
            let st = s.state.lock();
            assert_eq!(st.recv_high, 1200, "{stage}: recv_high");
            assert_eq!(drv.conn_recvd, 1200, "{stage}: conn_recvd");
            assert_eq!(st.consumed, 1200, "{stage}: consumed");
            assert!(st.read_q.is_empty(), "{stage}: read_q empty");
            assert!(st.reset_sent, "{stage}: reset_sent");
            let resets = drv
                .ctrl
                .iter()
                .filter(|f| matches!(f, CtrlFrame::Reset { id: 1, code } if *code == RESET_STOPPED))
                .count();
            assert_eq!(resets, 1, "{stage}: queued RESET_STOPPED count");
        };
        check(&drv, &s, "after trailing segment");

        // Duplicate delivery must not double-count or emit another reset.
        drv.on_stream_data(&s, 0, &seg, true);
        drv.queue_window_updates(now);
        check(&drv, &s, "after duplicate trailing segment");
    }
}
