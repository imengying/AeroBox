//! Per-stream state and public async handle (`TsubasaStream`).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, mpsc};

use crate::protocol::tsubasa::frame::LineHint;
use crate::protocol::tsubasa::stream::bbr::INIT_CWND_PACKETS;
use crate::protocol::tsubasa::{Error, Result};

use super::{
    DATAGRAM_OVERHEAD, LAST_PREFIX, MAX_DATAGRAMS_IN, MAX_DATAGRAMS_OUT, MIN_PACKET_BYTES,
    StreamConfig, StreamTransport, WINDOW_STEP,
};

pub(super) struct StreamState {
    pub(super) addr: String,
    pub(super) is_last: bool,
    pub(super) accepted: bool,
    pub(super) send_q: VecDeque<u8>,
    pub(super) send_next: u64,
    pub(super) recent_sent: u64,
    pub(super) unacked: u64,
    pub(super) write_closed: bool,
    pub(super) fin_sent: bool,
    pub(super) fin_acked: bool,
    pub(super) peer_max: u64,
    pub(super) peer_told: bool,
    pub(super) open_sent: bool,
    pub(super) open_acked: bool,

    pub(super) read_q: VecDeque<u8>,
    pub(super) read_closed: bool,
    pub(super) consumed: u64,
    pub(super) recv_next: u64,
    pub(super) recv_high: u64,
    pub(super) recv_max: u64,
    pub(super) pace: u64,
    pub(super) took: u64,
    pub(super) took_at: Option<Instant>,
    pub(super) segs: BTreeMap<u64, Vec<u8>>,
    pub(super) fin_recv: bool,
    pub(super) recv_fin_off: u64,

    pub(super) reset_sent: bool,
    pub(super) reset_recv: bool,
    pub(super) reset_acked: bool,
    pub(super) want_reset: bool,
    pub(super) reset_code: u8,
    pub(super) err: Option<io::ErrorKind>,

    pub(super) dg_in: VecDeque<Vec<u8>>,
    pub(super) read_waker: Option<Waker>,
    pub(super) write_waker: Option<Waker>,
    pub(super) dg_waker: Option<Waker>,
}

impl StreamState {
    pub(super) fn new(addr: String, peer_max: u64, recv_max: u64) -> Self {
        let is_last = addr.starts_with(LAST_PREFIX);
        Self {
            addr,
            is_last,
            accepted: false,
            send_q: VecDeque::new(),
            send_next: 0,
            recent_sent: 0,
            unacked: 0,
            write_closed: false,
            fin_sent: false,
            fin_acked: false,
            peer_max,
            peer_told: false,
            open_sent: false,
            open_acked: false,
            read_q: VecDeque::new(),
            read_closed: false,
            consumed: 0,
            recv_next: 0,
            recv_high: 0,
            recv_max,
            pace: recv_max,
            took: 0,
            took_at: None,
            segs: BTreeMap::new(),
            fin_recv: false,
            recv_fin_off: 0,
            reset_sent: false,
            reset_recv: false,
            reset_acked: false,
            want_reset: false,
            reset_code: 0,
            err: None,
            dg_in: VecDeque::new(),
            read_waker: None,
            write_waker: None,
            dg_waker: None,
        }
    }

    pub(super) fn fin_off(&self) -> u64 {
        self.send_next + self.send_q.len() as u64
    }

    pub(super) fn has_sendable(&self, local: bool, conn_credit: bool) -> bool {
        if self.want_reset || self.reset_sent || self.reset_recv {
            return false;
        }
        if local && !self.open_sent {
            return true;
        }
        if !self.send_q.is_empty() && self.send_next < self.peer_max && conn_credit {
            return true;
        }
        self.write_closed && !self.fin_sent && self.send_q.is_empty()
    }

    pub(super) fn window(&self, stream_win: u64, max_pkt: usize) -> u64 {
        if self.took_at.is_none() {
            return stream_win;
        }
        let mut w = self.pace.saturating_mul(4);
        w = w.saturating_add(w / (WINDOW_STEP - 1));
        let floor = (INIT_CWND_PACKETS * max_pkt.max(MIN_PACKET_BYTES)) as u64;
        w.max(floor).min(stream_win)
    }

    pub(super) fn recv_limit(&self, window: u64) -> u64 {
        self.consumed
            .saturating_add(window)
            .saturating_add(self.recv_high.saturating_sub(self.recv_next))
    }

    pub(super) fn reader_pace(&mut self, now: Instant, rtt: Duration, stream_win: u64) {
        if rtt.is_zero() {
            return;
        }
        let Some(took_at) = self.took_at else {
            self.pace = stream_win;
            self.took = self.consumed;
            self.took_at = Some(now);
            return;
        };
        let elapsed_ns = now.saturating_duration_since(took_at).as_nanos();
        let rtt_ns = rtt.as_nanos().max(1);
        let trips = (elapsed_ns / rtt_ns) as u64;
        if trips == 0 {
            return;
        }
        let delta = self.consumed.saturating_sub(self.took);
        let decayed = self.pace >> trips.min(63);
        self.pace = (delta / trips).max(decayed);
        self.took = self.consumed;
        self.took_at = Some(now);
    }

    pub(super) fn write_off(&mut self) {
        self.consumed = self.consumed.max(self.recv_high);
        self.segs.clear();
    }

    pub(super) fn deliver(&mut self, data: &[u8]) {
        if self.read_closed {
            self.consumed += data.len() as u64;
        } else {
            self.read_q.extend(data);
        }
        self.recv_next += data.len() as u64;
    }

    pub(super) fn finished(&self) -> bool {
        if self.reset_recv || (self.reset_sent && self.reset_acked) {
            return true;
        }
        let send_done =
            self.write_closed && self.fin_acked && self.send_q.is_empty() && self.unacked == 0;
        let recv_done = self.fin_recv
            && self.recv_next >= self.recv_fin_off
            && (self.read_closed || self.read_q.is_empty());
        send_done && recv_done
    }

    fn fail(&mut self, kind: io::ErrorKind) {
        self.send_q = VecDeque::new();
        self.err.get_or_insert(kind);
        self.wake_all();
    }

    pub(super) fn wake_all(&mut self) {
        if let Some(w) = self.read_waker.take() {
            w.wake();
        }
        if let Some(w) = self.write_waker.take() {
            w.wake();
        }
        if let Some(w) = self.dg_waker.take() {
            w.wake();
        }
    }
}

pub(super) struct StreamInner {
    pub(super) id: u64,
    pub(super) local: bool,
    pub(super) shared: Arc<ConnShared>,
    pub(super) state: Mutex<StreamState>,
    pub(super) dg_notify: Notify,
}

impl StreamInner {
    pub(super) fn fail(&self, kind: io::ErrorKind) {
        self.state.lock().fail(kind);
        self.dg_notify.notify_waiters();
    }

    pub(super) fn push_datagram(&self, data: Vec<u8>) {
        let mut st = self.state.lock();
        if !st.reset_recv && !st.reset_sent && !st.read_closed {
            if st.dg_in.len() >= MAX_DATAGRAMS_IN {
                st.dg_in.pop_front();
            }
            st.dg_in.push_back(data);
            let waker = st.dg_waker.take();
            drop(st);
            if let Some(w) = waker {
                w.wake();
            }
            self.dg_notify.notify_waiters();
        }
    }
}

pub(super) struct OutDatagram {
    pub(super) stream_id: u64,
    pub(super) data: Vec<u8>,
    pub(super) at: Instant,
}

pub(super) struct ConnShared {
    pub(super) cfg: StreamConfig,
    pub(super) transport: Arc<dyn StreamTransport>,
    pub(super) wake: Notify,
    pub(super) closed: AtomicBool,
    pub(super) ping_req: AtomicBool,
    pub(super) pending_line: Mutex<Option<LineHint>>,
    pub(super) measured_line: Mutex<Option<LineHint>>,
    pub(super) mu: Mutex<SharedTables>,
    pub(super) in_tx: mpsc::Sender<Vec<u8>>,
}

pub(super) struct SharedTables {
    pub(super) streams: HashMap<u64, Arc<StreamInner>>,
    pub(super) next_id: u64,
    pub(super) peer_window: u64,
    pub(super) dg_out: VecDeque<OutDatagram>,
    pub(super) forgotten: HashMap<u64, (Instant, u64)>,
    pub(super) gone_order: VecDeque<u64>,
}

impl ConnShared {
    pub(super) fn close_all(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        // Break the ConnShared -> StreamInner -> ConnShared cycle even on cancellation.
        // Wake users only after releasing the table lock.
        let streams = {
            let mut tbl = self.mu.lock();
            tbl.dg_out.clear();
            std::mem::take(&mut tbl.streams)
        };
        for s in streams.into_values() {
            s.fail(io::ErrorKind::ConnectionAborted);
        }
        self.wake.notify_one();
    }
}

/// Reliable ordered byte stream and datagram channel over a Tsubasa stream connection.
pub struct TsubasaStream {
    pub(super) inner: Arc<StreamInner>,
}

impl TsubasaStream {
    pub fn id(&self) -> u64 {
        self.inner.id
    }

    pub fn addr(&self) -> String {
        self.inner.state.lock().addr.clone()
    }

    pub fn reset(&self, code: u8) {
        {
            let mut st = self.inner.state.lock();
            if !st.reset_sent && !st.reset_recv {
                st.want_reset = true;
                st.reset_code = code;
            }
            st.fail(io::ErrorKind::ConnectionReset);
        }
        self.inner.dg_notify.notify_waiters();
        self.inner.shared.wake.notify_one();
    }

    pub fn close_write(&self) {
        {
            let mut st = self.inner.state.lock();
            st.write_closed = true;
            st.wake_all();
        }
        self.inner.shared.wake.notify_one();
    }

    pub fn max_datagram(&self) -> usize {
        self.inner
            .shared
            .transport
            .max_packet()
            .saturating_sub(DATAGRAM_OVERHEAD)
    }

    pub fn send_datagram(&self, p: &[u8]) -> Result<()> {
        if p.len() > self.max_datagram() {
            return Err(Error::DatagramTooLarge);
        }
        {
            let st = self.inner.state.lock();
            if st.err.is_some() || st.reset_sent || st.reset_recv || st.write_closed {
                return Err(Error::Closed);
            }
        }
        {
            let mut tbl = self.inner.shared.mu.lock();
            if self.inner.shared.closed.load(Ordering::Acquire) {
                return Err(Error::Closed);
            }
            if tbl.dg_out.len() >= MAX_DATAGRAMS_OUT {
                tbl.dg_out.pop_front();
            }
            tbl.dg_out.push_back(OutDatagram {
                stream_id: self.inner.id,
                data: p.to_vec(),
                at: Instant::now(),
            });
        }
        self.inner.shared.wake.notify_one();
        Ok(())
    }

    /// Polls for the next datagram on this stream, copying it into `buf`.
    /// Returns `Poll::Ready(Ok(true))` when a datagram was read (even if 0 bytes),
    /// or `Poll::Ready(Ok(false))` on EOF.
    pub fn poll_recv_datagram(
        &self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<bool>> {
        let mut st = self.inner.state.lock();
        if let Some(pkt) = st.dg_in.pop_front() {
            if pkt.len() > buf.remaining() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "tsubasa datagram exceeds receive buffer",
                )));
            }
            buf.put_slice(&pkt);
            return Poll::Ready(Ok(true));
        }
        if st.fin_recv || st.read_closed {
            return Poll::Ready(Ok(false));
        }
        if let Some(kind) = st.err {
            return Poll::Ready(Err(io::Error::new(kind, "tsubasa stream error")));
        }
        if self.inner.shared.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "tsubasa connection closed",
            )));
        }
        st.dg_waker = Some(cx.waker().clone());
        Poll::Pending
    }

    /// Reads the next datagram on this stream. Returns `Ok(None)` on EOF.
    pub async fn recv_datagram(&self) -> Result<Option<Vec<u8>>> {
        loop {
            let notified = self.inner.dg_notify.notified();
            {
                let mut st = self.inner.state.lock();
                if let Some(pkt) = st.dg_in.pop_front() {
                    return Ok(Some(pkt));
                }
                if st.fin_recv {
                    return Ok(None);
                }
                if st.err.is_some() || st.read_closed {
                    return Err(Error::Closed);
                }
            }
            if self.inner.shared.closed.load(Ordering::Acquire) {
                return Err(Error::Closed);
            }
            notified.await;
        }
    }
}

impl Drop for TsubasaStream {
    fn drop(&mut self) {
        {
            let mut st = self.inner.state.lock();
            st.write_closed = true;
            st.read_closed = true;
            if !st.reset_recv && !st.reset_sent {
                st.consumed += st.read_q.len() as u64;
            }
            st.read_q.clear();
            st.dg_in.clear();
            st.read_waker = None;
            st.write_waker = None;
            st.dg_waker = None;
        }
        self.inner.shared.wake.notify_one();
    }
}

impl AsyncRead for TsubasaStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut st = self.inner.state.lock();
        if !st.read_q.is_empty() {
            let want = buf.remaining().min(st.read_q.len());
            let (front, back) = st.read_q.as_slices();
            let first = want.min(front.len());
            buf.put_slice(&front[..first]);
            if first < want {
                buf.put_slice(&back[..want - first]);
            }
            st.read_q.drain(..want);
            if !st.reset_recv && !st.reset_sent {
                st.consumed += want as u64;
            }
            let stream_win = self.inner.shared.cfg.stream_window;
            let max_pkt = self.inner.shared.transport.max_packet();
            let window = st.window(stream_win, max_pkt);
            let should_wake =
                st.recv_limit(window) >= st.recv_max.saturating_add(window / WINDOW_STEP);
            drop(st);
            if should_wake {
                self.inner.shared.wake.notify_one();
            }
            return Poll::Ready(Ok(()));
        }
        if st.fin_recv && st.recv_next >= st.recv_fin_off {
            return Poll::Ready(Ok(()));
        }
        if let Some(kind) = st.err {
            return Poll::Ready(Err(io::Error::new(kind, "tsubasa stream error")));
        }
        if st.read_closed {
            return Poll::Ready(Ok(()));
        }
        st.read_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for TsubasaStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let send_buf = self.inner.shared.cfg.send_buffer;
        let mut st = self.inner.state.lock();
        if let Some(kind) = st.err {
            return Poll::Ready(Err(io::Error::new(kind, "tsubasa stream error")));
        }
        if st.write_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "tsubasa stream closed",
            )));
        }
        if st.send_q.len() >= send_buf {
            st.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let take = (send_buf - st.send_q.len()).min(buf.len());
        let was_empty = st.send_q.is_empty();
        st.send_q.extend(&buf[..take]);
        drop(st);
        if was_empty {
            self.inner.shared.wake.notify_one();
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.shared.wake.notify_one();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.close_write();
        Poll::Ready(Ok(()))
    }
}
