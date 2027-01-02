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

use crate::protocol::tsubasa::frame::LineHint;
use crate::protocol::tsubasa::stream::bbr::Bbr;
use crate::protocol::tsubasa::stream::stripe::{
    LossShare, RecvSet, RecvStore, STRIPE_MAX, SenderStripe,
};
use crate::protocol::tsubasa::stream::tally::{Arrivals, FarState};
use crate::protocol::tsubasa::stream::wire::{StreamFrame, own_part, parse_packet};
use crate::protocol::tsubasa::{Error, Result};

mod handle;
mod send;
mod tally;

pub use handle::TsubasaStream;
use handle::{ConnShared, SharedTables, StreamInner, StreamState};

pub const DEFAULT_STREAM_WINDOW: u64 = 8 << 20;
pub const DEFAULT_CONN_WINDOW: u64 = 32 << 20;
pub const DEFAULT_SEND_BUFFER: usize = 8 << 20;
pub const DEFAULT_MAX_ACK_DELAY: Duration = Duration::from_millis(5);
pub const DEFAULT_MAX_STREAMS: usize = 4096;
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
pub const DEFAULT_CLIENT_KEEPALIVE: Duration = Duration::from_secs(20);
pub const UDP_PREFIX: &str = "udp:";
/// Target address prefix for `CapLast` low-priority background streams.
pub const LAST_PREFIX: &str = "last/";

pub const RESET_DIAL_FAILED: u8 = 1;
pub const RESET_FLOW_CONTROL: u8 = 2;
pub const RESET_TARGET: u8 = 3;
pub const RESET_STOPPED: u8 = 4;

const ACK_EVERY: usize = 8;
// Bound standalone feedback on a fast path with a narrow return channel.
const ACK_SPREAD: u32 = 16;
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
    /// Optional transmit rate ceiling in bytes/sec (0 = unlimited).
    pub max_rate: u64,
    /// True when the peer announced `Cap312` (enables compact repair frames).
    pub reads_312: bool,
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
            reads_312: false,
        }
    }

    pub fn server(initial_rtt: Duration, tail_repair: bool) -> Self {
        Self {
            is_client: false,
            keepalive: None,
            ..Self::client(initial_rtt, tail_repair)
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
            pending_line: Mutex::new(None),
            measured_line: Mutex::new(None),
            mu: Mutex::new(SharedTables {
                streams: HashMap::new(),
                next_id,
                peer_window: DEFAULT_STREAM_WINDOW,
                dg_out: VecDeque::new(),
                forgotten: HashMap::new(),
                gone_order: VecDeque::new(),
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
            last_ack: None,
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
            ready_streams: Vec::new(),
            halved_at: now,
            writers: Vec::new(),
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

    /// Supplies a `CapLine` (`FIELD_LINE`) bandwidth/RTT hint to seed startup BBR.
    pub fn apply_line(&self, hint: LineHint) {
        *self.shared.pending_line.lock() = Some(hint);
        self.shared.wake.notify_one();
    }

    /// Returns the latest measured BBR `LineHint`, if enough data has flowed.
    pub fn measured_line(&self) -> Option<LineHint> {
        *self.shared.measured_line.lock()
    }

    pub fn close(&self) {
        self.shared.close_all();
    }

    pub fn open_stream_count(&self) -> usize {
        self.shared.mu.lock().streams.len()
    }

    pub fn open(&self, addr: &str) -> Result<TsubasaStream> {
        if addr.len() > 255 {
            return Err(Error::InvalidConfig(
                "stream target address > 255 bytes".into(),
            ));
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
    last_ack: Option<Instant>,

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
    ready_streams: Vec<ReadyStream>,
    halved_at: Instant,
    writers: Vec<std::task::Waker>,
}

struct ReadyStream {
    stream: Arc<StreamInner>,
    recent: u64,
    is_last: bool,
}

impl Drop for StreamConnDriver {
    fn drop(&mut self) {
        self.shared.close_all();
    }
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
            if let Some(hint) = self.shared.pending_line.lock().take() {
                self.cc.seed_line(hint, now);
            }
            self.on_timers(now);
            if self.shared.closed.load(Ordering::Acquire) {
                break;
            }
            self.send_all(now);
            if let Some(hint) = self.cc.line_hint() {
                *self.shared.measured_line.lock() = Some(hint);
            }
            self.reap(now);

            // Wake writers before the first await so cancellation cannot lose a waker.
            for writer in self.writers.drain(..) {
                writer.wake();
            }
            for pkt in self.out_batch.drain(..) {
                let _ = self.shared.transport.send_packet(pkt).await;
            }
        }
    }

    // ---- Receiving ----

    fn request_ack(&mut self, now: Instant) {
        if let Some(last) = self.last_ack {
            let due = last + self.ack_delay / ACK_SPREAD;
            if now < due {
                self.ack_due = Some(self.ack_due.map_or(due, |pending| pending.min(due)));
                return;
            }
        }
        self.ack_now = true;
    }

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
        let mut member_of: Option<(u64, usize, bool)> = None;
        for f in &parsed.frames {
            match f {
                StreamFrame::Tally(_)
                | StreamFrame::Copy
                | StreamFrame::Again
                | StreamFrame::Ways => {}
                StreamFrame::Member { index, off, brief } => {
                    if *off < pn && (*index as usize) < STRIPE_MAX {
                        member_of = Some((pn - *off, *index as usize, *brief));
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
            if let Some((of, _, _)) = member_of
                && (self.store.held > recv_cap || !self.set_fits(of))
            {
                return;
            }
            if let Some(rf) = repair_first
                && rf != 0
                && !self.set_fits(rf)
            {
                return;
            }
            let (keep, first, index) = if let Some((of, idx, _)) = member_of {
                (Some(own_part(p).to_vec()), of, idx)
            } else {
                (None, 0, 0)
            };
            if !self.store.put(pn, keep, first, index) {
                return;
            }
            if let Some((of, _, brief)) = member_of {
                self.set_of(of, brief).got += 1;
            }
        }

        let prev_top = self.arr.top;
        let prev_settled = self.arr.settled;
        self.arr.add(pn, now, !dup);
        let changed = if pn > prev_top {
            self.arr.settle(now)
        } else {
            eliciting && pn < prev_settled
        };
        if eliciting {
            self.elicited_no_ack += 1;
            self.ack_due.get_or_insert(now + self.ack_delay);
        }
        if changed || self.elicited_no_ack >= self.ack_thresh {
            self.request_ack(now);
        }
        if dup {
            return;
        }
        self.on_frames(&parsed.frames, now);
        if let Some((of, _, _)) = member_of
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
                    brief,
                    uncut,
                } => {
                    self.on_repair(
                        *first,
                        *span,
                        *k as usize,
                        *seed,
                        coded,
                        *brief,
                        *uncut,
                        now,
                    );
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
                StreamFrame::Ping
                | StreamFrame::Member { .. }
                | StreamFrame::Copy
                | StreamFrame::Again
                | StreamFrame::Ways => {}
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
            // A fresh request on an idle stream starts a new response.
            if !data.is_empty() && st.send_q.is_empty() && end > st.recv_high {
                st.recent_sent = 0;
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

    #[test]
    fn dropping_driver_releases_streams_and_queued_datagrams() {
        let (conn, driver, _) = StreamConn::new(
            StreamConfig::client(Duration::ZERO, false),
            Arc::new(DummyTransport),
        );
        let stream = conn.open("local.test:80").unwrap();
        stream.send_datagram(b"queued").unwrap();
        let weak = Arc::downgrade(&conn.shared);
        drop(driver);
        assert!(conn.is_closed());
        assert_eq!(conn.open_stream_count(), 0);
        assert!(conn.shared.mu.lock().dg_out.is_empty());
        assert!(matches!(stream.send_datagram(b"late"), Err(Error::Closed)));
        drop(stream);
        drop(conn);
        assert!(weak.upgrade().is_none());
    }

    #[tokio::test]
    async fn reset_releases_unsent_bytes_and_does_not_block_other_streams() {
        use tokio::io::AsyncWriteExt;
        let (conn, mut driver, _) = StreamConn::new(
            StreamConfig::client(Duration::ZERO, false),
            Arc::new(DummyTransport),
        );
        let mut local = conn.open("local.test:80").unwrap();
        let mut remote = conn.open("remote.test:80").unwrap();
        let mut active = conn.open("active.test:80").unwrap();
        for stream in [&mut local, &mut remote, &mut active] {
            stream.write_all(&[1; 4096]).await.unwrap();
        }
        local.reset(RESET_STOPPED);
        let now = Instant::now();
        driver.on_frames(
            &[StreamFrame::Reset {
                id: remote.id(),
                code: RESET_STOPPED,
            }],
            now,
        );
        assert_eq!(local.inner.state.lock().send_q.capacity(), 0);
        assert_eq!(remote.inner.state.lock().send_q.capacity(), 0);
        driver.queue_window_updates(now);
        assert_eq!(driver.ready_streams.len(), 1);
        assert_eq!(driver.ready_streams[0].stream.id, active.id());
        assert_eq!(driver.backlog, 4096);
        driver.send_all(now);
        assert!(active.inner.state.lock().send_next > 0);
    }

    #[test]
    fn ack_bursts_share_a_report_without_postponing_the_deadline() {
        use crate::protocol::tsubasa::stream::wire::F_PING;

        let (_, mut driver, _) = StreamConn::new(
            StreamConfig::server(Duration::ZERO, false),
            Arc::new(DummyTransport),
        );
        let now = Instant::now();
        driver.ack_thresh = 1;
        driver.on_packet(&[1, 0, F_PING], now);
        assert!(driver.ack_now);
        driver.send_all(now);
        assert_eq!(driver.last_ack, Some(now));
        driver.out_batch.clear();

        let gap = driver.ack_delay / ACK_SPREAD;
        for pn in 2..=16 {
            driver.on_packet(&[pn, 0, F_PING], now + gap / 2);
        }
        driver.send_all(now + gap / 2);
        assert!(driver.out_batch.is_empty());
        assert_eq!(driver.ack_due, Some(now + gap));
        driver.on_timers(now + gap);
        driver.send_all(now + gap);
        assert_eq!(driver.out_batch.len(), 1);
        assert!(driver.ack_due.is_none());

        driver.ack_delay = Duration::ZERO;
        driver.on_packet(&[17, 0, F_PING], now + gap);
        assert!(driver.ack_now);
    }

    #[tokio::test]
    async fn short_responses_get_a_turn_before_an_active_download() {
        use tokio::io::AsyncWriteExt;

        let (conn, mut driver, _) = StreamConn::new(
            StreamConfig::client(Duration::from_millis(40), false),
            Arc::new(DummyTransport),
        );
        let mut download = conn.open("large.test:80").unwrap();
        let mut page = conn.open("small.test:80").unwrap();
        download.write_all(&vec![1; 256 << 10]).await.unwrap();
        page.write_all(&[2; 512]).await.unwrap();
        let now = Instant::now();
        driver.send_all(now);
        let sent = download.inner.state.lock().send_next;
        assert!(sent > 512);
        assert_eq!(page.inner.state.lock().send_next, 512);

        driver.on_stream_data(&page.inner, 0, b"next", false);
        assert_eq!(page.inner.state.lock().recent_sent, 0);
        page.write_all(&[3; 512]).await.unwrap();
        driver.queue_window_updates(now);
        assert_eq!(driver.ready_streams.last().unwrap().stream.id, page.id());
        driver.queue_window_updates(now + Duration::from_secs(1));
        assert!(download.inner.state.lock().recent_sent < sent);
    }

    #[test]
    fn repeated_member_does_not_replace_missing_packet() {
        use crate::protocol::tsubasa::gf256::FecBlock;
        use crate::protocol::tsubasa::stream::wire::{append_member, append_open};
        let (_conn, mut driver, mut accept) = StreamConn::new(
            StreamConfig::server(Duration::ZERO, true),
            Arc::new(DummyTransport),
        );
        let mut first = vec![1, 0];
        append_member(&mut first, 0, false, 0);
        append_open(&mut first, 1, "first.test:80");
        let mut second = vec![2, 1];
        append_member(&mut second, 1, false, 1);
        append_open(&mut second, 3, "second.test:80");
        let block = FecBlock::new(vec![first, second.clone()]);
        let now = Instant::now();
        driver.on_packet(&second, now);
        driver.on_packet(&second, now);
        assert_eq!(accept.try_recv().unwrap().id(), 3);
        assert_eq!(driver.sets[0].got, 1);
        assert_eq!(driver.store.held, second.len());
        let repair = block.repair(0);
        driver.on_repair(1, 1, 2, repair.seed, &repair.coded, false, true, now);
        assert_eq!(accept.try_recv().unwrap().id(), 1);
        assert!(accept.try_recv().is_err());
        assert_eq!(driver.store.held, 0);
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
