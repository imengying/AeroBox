//! Timers, flow-control updates, pacing, packet assembly, and stream reaping for [`StreamConnDriver`].

use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::protocol::tsubasa::stream::bbr::BbrMode;
use crate::protocol::tsubasa::stream::stripe::{
    MAX_STRIPE_SPAN, STRIPE_MAX, STRIPE_QUIET, SenderStripe,
};
use crate::protocol::tsubasa::stream::tally::{HeldStripe, append_tally};
use crate::protocol::tsubasa::stream::wire::{
    F_ACK_FREQ, F_DATAGRAM, F_MAX_DATA, F_OPEN, F_PING, F_REPAIR, F_RESET, F_STREAM, F_WINDOWS,
    MEMBER_ROOM, REPAIR_HEADER, STREAM_FRAME_OVERHEAD, append_ack_freq, append_datagram,
    append_last_repair, append_max_data, append_member, append_open, append_repair,
    append_report_part, append_reset, append_stream_header, append_windows, put_uv, uv_len,
};

use super::handle::{StreamInner, StreamState};
use super::{
    ACK_EVERY, CtrlFrame, DATAGRAM_MAX_AGE, MAX_PTO_PROBES, MAX_SHORT_BURST, MIN_PACKET_BYTES,
    NO_PACKET_POLL, PACING_QUANTUM, ReadyStream, SentFrameInfo, SentPacket, StreamConnDriver,
    WINDOW_STEP,
};

impl StreamConnDriver {
    // ---- Timers & Sending ----

    fn pto(&self) -> Duration {
        let (srtt, v) = match self.srtt {
            Some(s) => (s, self.rttvar),
            None => (self.shared.cfg.initial_rtt, self.shared.cfg.initial_rtt / 2),
        };
        let v4 = (v * 4).max(Duration::from_millis(1));
        let base = srtt + v4 + self.shared.cfg.max_ack_delay;
        base.saturating_mul(1u32 << self.pto_count.min(10))
    }

    fn keeps_alive(&self) -> bool {
        if self.shared.cfg.keepalive.is_none() || self.inflight != 0 {
            return false;
        }
        !self.shared.mu.lock().streams.is_empty()
    }

    pub(super) fn on_timers(&mut self, now: Instant) {
        if let Some(idle) = self.shared.cfg.idle_timeout
            && now.saturating_duration_since(self.last_recv) > idle
        {
            self.shared.close_all();
            return;
        }
        if let Some(ka) = self.shared.cfg.keepalive
            && self.keeps_alive()
            && !self.ping_due
            && now.saturating_duration_since(self.last_send_at) >= ka
        {
            self.ping_due = true;
        }
        if self.inflight > 0
            && let Some(last) = self.last_eliciting
            && now >= last + self.pto()
        {
            self.pto_count = (self.pto_count + 1).min(10);
            self.probes_due = MAX_PTO_PROBES;
            self.last_eliciting = Some(now);
        }
        if let Some(due) = self.ack_due
            && now >= due
        {
            self.ack_now = true;
        }
        if let Some(due) = self.arr.settle_due()
            && now >= due
            && self.arr.settle(now)
        {
            self.request_ack(now);
        }
        if let Some(due) = self.quiet_due
            && now >= due
        {
            self.quiet_due = None;
            self.quiet_done = true;
            let open_first = self.open_stripe;
            if let Some(f) = open_first
                && let Some(idx) = self.stripes.iter().position(|s| s.first == f)
            {
                self.close_stripe_idx(idx, 0.0);
                if self.quiet_held {
                    let conf = self.ahead_conf();
                    if self.shared.cfg.tail_repair
                        && !self.stripes[idx].done
                        && self.stripes[idx].got < self.stripes[idx].k
                    {
                        if conf > self.stripes[idx].aim {
                            self.stripes[idx].aim = conf;
                        }
                        self.stripes[idx].ahead = true;
                        self.stripes[idx].tail = true;
                    }
                    return;
                }
            }
            if !self.quiet_held {
                for s in &mut self.stripes {
                    if !s.done && s.closed && self.shared.cfg.tail_repair && s.got < s.k {
                        let conf = s.sure_conf();
                        if conf > s.aim {
                            s.aim = conf;
                        }
                        s.ahead = true;
                        s.tail = true;
                    }
                }
            }
        }
        if let Some(due) = self.mark_due
            && now >= due
        {
            self.mark_due = None;
            if self.live_stripes == 0 && self.peer_mark <= self.last_member {
                self.ping_due = true;
            }
        }
    }

    fn quiet(&mut self, now: Instant, held: bool) {
        if self.quiet_done || self.stripes.is_empty() {
            return;
        }
        if self.quiet_due.is_none() {
            self.quiet_due = Some(now + STRIPE_QUIET);
            self.quiet_held = held;
        } else if !held {
            self.quiet_held = false;
        }
    }

    fn window_open(&self, size: usize) -> bool {
        let mut w = self.cc.cwnd();
        let has_tail = self
            .stripes
            .iter()
            .any(|s| !s.done && s.tail && self.stripe_wants(s));
        if has_tail && self.cc.mode != BbrMode::ProbeRtt {
            w *= 2;
        }
        self.inflight + size <= w
    }

    fn has_unsent(&self) -> bool {
        if self.stripes.iter().any(|s| !s.done && self.stripe_wants(s)) {
            return true;
        }
        let tbl = self.shared.mu.lock();
        if !tbl.dg_out.is_empty() {
            return true;
        }
        for s in tbl.streams.values() {
            let st = s.state.lock();
            if !st.send_q.is_empty() {
                return true;
            }
        }
        false
    }

    fn want_send(&self) -> bool {
        if !self.ctrl.is_empty()
            || self.probes_due > 0
            || self.ping_due
            || self.stripes.iter().any(|s| !s.done && self.stripe_wants(s))
        {
            return true;
        }
        let tbl = self.shared.mu.lock();
        if !tbl.dg_out.is_empty() {
            return true;
        }
        let conn_credit = self.conn_peer_max > self.conn_sent;
        for s in tbl.streams.values() {
            let st = s.state.lock();
            if st.has_sendable(s.local, conn_credit) {
                return true;
            }
        }
        false
    }

    pub(super) fn next_deadline(&self, now: Instant) -> Duration {
        let mut next = now + Duration::from_secs(3600);
        let mut consider = |t: Option<Instant>| {
            if let Some(ts) = t
                && ts < next
            {
                next = ts;
            }
        };
        consider(self.ack_due);
        consider(self.arr.settle_due());
        if let Some(idle) = self.shared.cfg.idle_timeout {
            consider(Some(self.last_recv + idle + Duration::from_millis(1)));
        }
        if let Some(ka) = self.shared.cfg.keepalive
            && self.keeps_alive()
        {
            consider(Some(self.last_send_at + ka));
        }
        consider(self.quiet_due);
        consider(self.mark_due);
        if self.inflight > 0
            && let Some(last) = self.last_eliciting
        {
            consider(Some(last + self.pto()));
        }
        let mp = self.shared.transport.max_packet();
        if self.want_send() && self.window_open(mp) {
            consider(self.next_send.checked_sub(PACING_QUANTUM));
        }
        let mut d = next.saturating_duration_since(now);
        if mp < MIN_PACKET_BYTES && d < NO_PACKET_POLL {
            d = NO_PACKET_POLL;
        }
        d
    }

    pub(super) fn queue_window_updates(&mut self, now: Instant) {
        let rtt = self.srtt.unwrap_or(self.shared.cfg.initial_rtt);
        let stream_win = self.shared.cfg.stream_window;
        let max_pkt = self.shared.transport.max_packet();

        // Count recent bytes over at least one RTT. On slow links allow up to
        // a second for each busy stream to send 64 KiB before halving its score.
        let bdp = self.cc.bdp().max(1);
        let span = self.ready_streams.len() * (64 << 10);
        let mut period = rtt.max(Duration::from_millis(1));
        if span > bdp {
            period =
                Duration::from_secs_f64((period.as_secs_f64() * span as f64 / bdp as f64).min(1.0));
        }
        let shifts = (now.saturating_duration_since(self.halved_at).as_nanos() / period.as_nanos())
            .min(63) as u32;
        if shifts > 0 {
            self.halved_at = now;
        }

        // Snapshot once per send batch. Writes and new streams wake the next batch.
        let mut streams = std::mem::take(&mut self.ready_streams);
        streams.clear();
        {
            let tbl = self.shared.mu.lock();
            self.backlog = tbl.dg_out.iter().map(|d| d.data.len() as u64).sum();
            streams.extend(tbl.streams.values().cloned().map(|stream| ReadyStream {
                stream,
                recent: 0,
                is_last: false,
            }));
        }

        let mut consumed = 0u64;
        let conn_credit = self.conn_peer_max > self.conn_sent;
        streams.retain_mut(|ready| {
            let s = &ready.stream;
            let mut st = s.state.lock();
            if st.want_reset && !st.reset_sent && !st.reset_recv {
                let code = st.reset_code;
                drop(st);
                self.reset_stream(s, code);
                st = s.state.lock();
            }
            consumed += st.consumed;
            if st.reset_sent || st.reset_recv {
                return false;
            }
            st.recent_sent >>= shifts;
            ready.recent = st.recent_sent;
            ready.is_last = st.is_last;
            self.backlog += st.send_q.len() as u64;
            if !st.fin_recv {
                st.reader_pace(now, rtt, stream_win);
                let window = st.window(stream_win, max_pkt);
                let limit = st.recv_limit(window);
                if limit >= st.recv_max.saturating_add(window / WINDOW_STEP) {
                    st.recv_max = limit;
                    self.ctrl.push_back(CtrlFrame::MaxData {
                        id: s.id,
                        max: st.recv_max,
                    });
                }
            }
            st.has_sendable(s.local, conn_credit)
        });
        streams.sort_unstable_by_key(|ready| {
            (
                std::cmp::Reverse(ready.is_last),
                std::cmp::Reverse(ready.recent),
            )
        });
        self.ready_streams = streams;

        let conn_consumed = self.conn_consumed_base + consumed;
        let cw = self.shared.cfg.conn_window;
        if conn_consumed + cw >= self.conn_recv_max + cw / WINDOW_STEP {
            self.conn_recv_max = conn_consumed + cw;
            self.ctrl.push_back(CtrlFrame::MaxData {
                id: 0,
                max: self.conn_recv_max,
            });
        }
    }

    pub(super) fn queue_ack_frequency(&mut self) {
        let Some(srtt) = self.srtt else { return };
        let mp = self.shared.transport.max_packet().max(1);
        let every = (self.cc.cwnd() / (4 * mp)).clamp(1, ACK_EVERY);
        let delay = (srtt / 4).clamp(Duration::from_millis(1), self.shared.cfg.max_ack_delay);
        if every == self.af_thresh && delay > self.af_delay * 3 / 4 && delay < self.af_delay * 5 / 4
        {
            return;
        }
        self.af_seq += 1;
        self.af_thresh = every;
        self.af_delay = delay;
        self.ctrl.push_back(CtrlFrame::AckFreq {
            seq: self.af_seq,
            every: every as u64,
            delay_us: delay.as_micros() as u64,
        });
    }

    pub(super) fn reset_stream(&mut self, s: &Arc<StreamInner>, code: u8) {
        {
            let mut st = s.state.lock();
            if st.reset_sent {
                return;
            }
            st.reset_sent = true;
            st.write_off();
        }
        self.ctrl.push_back(CtrlFrame::Reset { id: s.id, code });
        s.fail(io::ErrorKind::ConnectionReset);
    }

    pub(super) fn send_all(&mut self, mut now: Instant) {
        self.queue_window_updates(now);
        self.queue_ack_frequency();
        self.review_stripes(now);

        if self.backlog == 0 && self.inflight > 0 {
            self.quiet(now, false);
        }
        if self.inflight == 0
            && self.backlog > 0
            && self.backlog <= MAX_SHORT_BURST as u64
            && self.burst_left == 0
        {
            let srtt = self.srtt.unwrap_or(self.shared.cfg.initial_rtt);
            self.burst_left = self.backlog as usize;
            self.burst_rate = (self.backlog as f64) / (srtt / 4).as_secs_f64().max(0.001);
        }

        let mp0 = self.shared.transport.max_packet();
        let owing_count = self
            .stripes
            .iter()
            .filter(|s| !s.done && self.stripe_wants(s))
            .count();
        let waiting = self.backlog + (owing_count * mp0) as u64;
        let bdp = self.cc.bdp() as u64;
        if (self.cc.bw() > 0.0 && (self.inflight as u64) + waiting < bdp)
            || (self.cc.bw() == 0.0 && waiting < mp0 as u64 && self.inflight < self.cc.cwnd())
        {
            self.app_limited_until = self
                .app_limited_until
                .max(self.delivered + self.inflight as u64 + waiting + 1);
        }

        // Revisit incoming data during long transfers instead of draining a
        // full send batch before looking at pending requests.
        for sent in 0..256 {
            if sent >= 128 && !self.in_rx.is_empty() {
                return;
            }
            let mp = self.shared.transport.max_packet();
            if mp < MIN_PACKET_BYTES {
                return;
            }
            let probe = self.probes_due > 0;
            let cwnd_ok = self.window_open(mp);
            let pace_ok = self.next_send <= now + PACING_QUANTUM * 2;
            if !probe && !(cwnd_ok && pace_ok) {
                if self.ack_now {
                    self.build_and_queue_packet(now, mp, false);
                }
                if !self.want_send() {
                    self.quiet(now, false);
                } else if !cwnd_ok {
                    self.quiet(now, true);
                }
                return;
            }
            let (sent, eliciting) = self.build_and_queue_packet(now, mp, true);
            if !sent {
                if cwnd_ok && !self.has_unsent() {
                    self.app_limited_until = self.delivered + self.inflight as u64 + 1;
                    self.quiet(now, false);
                }
                return;
            }
            if probe && eliciting {
                self.probes_due -= 1;
            }
            if !eliciting {
                return;
            }
            now = Instant::now();
        }
    }

    fn append_report(&mut self, b: &mut Vec<u8>, now: Instant, budget: usize) {
        self.arr.settle(now);
        let next = self.recv_next();
        self.sets_below(next);
        let stripes = self.sets.iter().map(|s| HeldStripe {
            first: s.first,
            whole: s.whole,
            packets: s.got,
            repairs: s.repairs.len(),
        });
        append_tally(
            b,
            self.arr.top,
            self.arr.settled,
            next.min(self.arr.top + 1),
            stripes,
            budget,
        );
    }

    fn build_and_queue_packet(
        &mut self,
        now: Instant,
        max_packet: usize,
        mut with_data: bool,
    ) -> (bool, bool) {
        self.stripe_full();
        self.pn += 1;
        let pn = self.pn;
        let mark = self.watermark(pn);
        let head_len = uv_len(pn) + uv_len(pn - mark);

        let mut rep_idx = None;
        let mut rep_nth = 0usize;
        let mut rep_seed = 0u32;
        let mut rep_sym = Vec::new();
        if with_data {
            rep_idx = self.next_owing_stripe_idx();
            if rep_idx.is_none() && self.probes_due > 0 {
                rep_idx = self.next_probe_stripe_idx();
            }
            if let Some(idx) = rep_idx {
                let due = self.stripe_due(&self.stripes[idx]);
                let (nth, seed, sym) = self.stripes[idx].next_repair_batched(due);
                rep_nth = nth;
                rep_seed = seed;
                rep_sym = sym;
            }
        }

        let need_dg = if with_data && rep_idx.is_none() {
            self.shared.mu.lock().dg_out.front().map_or(0, |d| {
                1 + uv_len(d.stream_id) + uv_len(d.data.len() as u64) + d.data.len()
            })
        } else {
            0
        };

        let before = |n: usize| 1 + uv_len(n as u64) + n + head_len;
        let mut reports = Vec::new();
        let mut has_ack = false;
        let ack_rides = !self.ack_now;
        if (self.ack_now || (self.ack_due.is_some() && with_data)) && self.arr.top_at.is_some() {
            let mut ack = Vec::new();
            // Reserve the report prefix, packet header and one possible ping.
            let budget = max_packet.saturating_sub(2 + uv_len(max_packet as u64) + head_len);
            self.append_report(&mut ack, now, budget);
            let n = before(ack.len());
            let too_big = (rep_idx.is_some() && n + REPAIR_HEADER + rep_sym.len() > max_packet)
                || (need_dg > 0 && n + need_dg > max_packet.saturating_sub(MEMBER_ROOM));
            if too_big {
                if self.ack_now {
                    rep_idx = None;
                    with_data = false;
                    reports = ack;
                    has_ack = true;
                }
            } else {
                reports = ack;
                has_ack = true;
            }
        }

        let mut b = Vec::with_capacity(max_packet);
        append_report_part(&mut b, &reports);
        let own_start = b.len();
        put_uv(&mut b, pn);
        put_uv(&mut b, pn - mark);

        let mut frames: Vec<SentFrameInfo> = Vec::new();
        let mut is_member = false;
        let mut must = false;
        let mut member_stripe_first: Option<u64> = None;

        if let Some(idx) = rep_idx {
            let s = &self.stripes[idx];
            let back = pn.saturating_sub(s.first);
            if self.shared.cfg.reads_312 && back < (1 << 24) && rep_nth < (1 << 16) {
                append_last_repair(
                    &mut b, back, s.span, s.k, s.brief, s.uncut, rep_nth, &rep_sym,
                );
            } else {
                append_repair(
                    &mut b, s.first, s.span, s.k, s.brief, s.uncut, rep_seed, &rep_sym,
                );
            }
            frames.push(SentFrameInfo {
                typ: F_REPAIR,
                id: 0,
                len: 0,
                fin: false,
            });
        } else if with_data {
            let limit = max_packet.saturating_sub(MEMBER_ROOM);
            self.fill_packet(&mut b, head_len, limit, &mut frames);
            if frames.is_empty() && (self.ping_due || self.probes_due > 0) {
                b.push(F_PING);
                frames.push(SentFrameInfo {
                    typ: F_PING,
                    id: 0,
                    len: 0,
                    fin: false,
                });
            }
            for f in &frames {
                if f.typ != F_PING {
                    is_member = true;
                    if f.typ != F_DATAGRAM {
                        must = true;
                    }
                }
            }
            if is_member {
                // Choose open stripe or start a new one.
                if let Some(open_first) = self.open_stripe
                    && let Some(idx) = self.stripes.iter().position(|s| s.first == open_first)
                    && (pn - self.stripes[idx].first >= MAX_STRIPE_SPAN
                        || self.stripes[idx].member_pns.len() >= STRIPE_MAX)
                {
                    let conf = self.ahead_conf();
                    self.close_stripe_idx(idx, conf);
                }
                let (first, index) = if let Some(open_first) = self.open_stripe
                    && let Some(s) = self.stripes.iter().find(|s| s.first == open_first)
                {
                    (s.first, s.member_pns.len())
                } else {
                    (pn, 0)
                };
                member_stripe_first = Some(first);
                append_member(&mut b, index, false, pn - first);
            }
        }

        if frames.is_empty() && (!has_ack || ack_rides) {
            self.pn -= 1;
            return (false, false);
        }
        if has_ack {
            self.last_ack = Some(now);
            self.ack_now = false;
            self.ack_due = None;
            self.elicited_no_ack = 0;
            self.reports_sent(now);
        }
        if frames.is_empty() {
            self.pn -= 1;
            b.truncate(own_start);
            self.out_batch.push(b);
            return (true, false);
        }

        let pkt_len = b.len();
        self.ping_due = false;
        self.last_send_at = now;
        if self.inflight == 0 {
            self.first_sent_at = now;
            self.delivered_at = now;
        }

        let carries = rep_idx.is_some()
            || frames
                .iter()
                .any(|f| f.typ == F_STREAM || f.typ == F_DATAGRAM);
        let limited = self.app_limited_until > 0 || !carries || self.cc.mode == BbrMode::ProbeRtt;
        let phase = self.cc.phase(limited);

        let mut pkt_stripe_first = None;
        if let Some(idx) = rep_idx {
            let s = &mut self.stripes[idx];
            pkt_stripe_first = Some(s.first);
            s.rep_pns.push(pn);
            s.poke = s.poke.saturating_sub(1);
            s.rep_fly += 1;
        } else if is_member {
            let first = member_stripe_first.unwrap();
            pkt_stripe_first = Some(first);
            let s = if let Some(existing) = self.stripes.iter_mut().find(|s| s.first == first) {
                existing
            } else {
                self.stripes.push(SenderStripe::new(first));
                self.open_stripe = Some(first);
                self.live_stripes += 1;
                self.stripes.last_mut().unwrap()
            };
            self.last_member = pn;
            s.member_pns.push(pn);
            s.size += pkt_len - own_start;
            s.member_bytes.push(b[own_start..].to_vec());
            s.k = s.member_pns.len();
            s.span = pn - s.first;
            s.fly += 1;
            if must {
                s.must += 1;
            }
            if self.burst_left > 0 {
                s.burst_rate = self.burst_rate;
            }
            self.quiet_due = None;
            self.quiet_done = false;
        }

        self.out_batch.push(b);
        self.unacked.push_back(SentPacket {
            pn,
            at: now,
            size: pkt_len,
            frames,
            delivered: self.delivered,
            delivered_at: self.delivered_at,
            first_sent_at: self.first_sent_at,
            app_limited: limited,
            phase,
            mark,
            stripe_first: pkt_stripe_first,
            acked_in: false,
        });
        self.listed += pkt_len;
        self.inflight += pkt_len;
        self.last_eliciting = Some(now);

        let srtt = self.srtt.unwrap_or(self.shared.cfg.initial_rtt);
        let mut rate = self.cc.pacing_rate(Some(srtt));
        if self.burst_left > 0 {
            rate = rate.max(self.burst_rate);
            self.burst_left = self.burst_left.saturating_sub(pkt_len);
        } else if let Some(idx) = rep_idx {
            rate = rate.max(self.stripes[idx].burst_rate);
        }
        if self.shared.cfg.max_rate > 0 {
            rate = rate.min(self.shared.cfg.max_rate as f64);
        }
        if rate > 0.0 {
            let gap = Duration::from_secs_f64((pkt_len as f64) / rate);
            let floor = now.checked_sub(Duration::from_millis(2)).unwrap_or(now);
            if self.next_send < floor {
                self.next_send = floor;
            }
            self.next_send += gap;
        }
        (true, true)
    }

    fn fill_packet(
        &mut self,
        b: &mut Vec<u8>,
        head_len: usize,
        max_packet: usize,
        frames: &mut Vec<SentFrameInfo>,
    ) {
        if self.windows_due {
            let start = b.len();
            append_windows(
                b,
                self.shared.cfg.stream_window,
                self.shared.cfg.conn_window,
            );
            if b.len() <= max_packet {
                frames.push(SentFrameInfo {
                    typ: F_WINDOWS,
                    id: 0,
                    len: 0,
                    fin: false,
                });
                self.windows_due = false;
            } else {
                b.truncate(start);
            }
        }

        while let Some(ctrl) = self.ctrl.front().cloned() {
            let start = b.len();
            let typ = match ctrl {
                CtrlFrame::MaxData { id, max } => {
                    append_max_data(b, id, max);
                    F_MAX_DATA
                }
                CtrlFrame::Reset { id, code } => {
                    append_reset(b, id, code);
                    F_RESET
                }
                CtrlFrame::AckFreq {
                    seq,
                    every,
                    delay_us,
                } => {
                    append_ack_freq(b, seq, every, delay_us);
                    F_ACK_FREQ
                }
            };
            if b.len() > max_packet {
                b.truncate(start);
                break;
            }
            let id = match ctrl {
                CtrlFrame::Reset { id, .. } | CtrlFrame::MaxData { id, .. } => id,
                CtrlFrame::AckFreq { .. } => 0,
            };
            frames.push(SentFrameInfo {
                typ,
                id,
                len: 0,
                fin: false,
            });
            self.ctrl.pop_front();
        }

        // Fill queued datagrams.
        {
            let now = Instant::now();
            let mut tbl = self.shared.mu.lock();
            while let Some(dg) = tbl.dg_out.front() {
                if now.saturating_duration_since(dg.at) > DATAGRAM_MAX_AGE {
                    tbl.dg_out.pop_front();
                    continue;
                }
                let start = b.len();
                append_datagram(b, dg.stream_id, &dg.data);
                if b.len() > max_packet {
                    let frame_len = b.len() - start;
                    b.truncate(start);
                    if head_len + frame_len > max_packet {
                        tbl.dg_out.pop_front();
                        continue;
                    }
                    break;
                }
                let sid = dg.stream_id;
                tbl.dg_out.pop_front();
                frames.push(SentFrameInfo {
                    typ: F_DATAGRAM,
                    id: sid,
                    len: 0,
                    fin: false,
                });
            }
        }

        // Least recently served bytes first. Reinsert after charging the
        // payload, behind streams at the same score. Never hold two stream locks.
        while max_packet.saturating_sub(b.len()) > STREAM_FRAME_OVERHEAD {
            let Some(mut ready) = self.ready_streams.pop() else {
                break;
            };
            let s = &ready.stream;
            let mut st = s.state.lock();
            if !st.has_sendable(s.local, self.conn_peer_max > self.conn_sent) {
                continue;
            }
            let before = b.len();
            self.fill_stream(s, &mut st, b, max_packet, frames);
            if !st.has_sendable(s.local, self.conn_peer_max > self.conn_sent) {
                continue;
            }
            ready.recent = st.recent_sent;
            drop(st);
            let at = self.ready_streams.partition_point(|other| {
                (other.is_last, other.recent) > (ready.is_last, ready.recent)
            });
            self.ready_streams.insert(at, ready);
            if b.len() == before {
                break;
            }
        }
    }

    fn fill_stream(
        &mut self,
        s: &StreamInner,
        st: &mut StreamState,
        b: &mut Vec<u8>,
        max_packet: usize,
        frames: &mut Vec<SentFrameInfo>,
    ) {
        if s.local && !st.open_sent {
            let start = b.len();
            append_open(b, s.id, &st.addr);
            if b.len() + STREAM_FRAME_OVERHEAD < max_packet {
                frames.push(SentFrameInfo {
                    typ: F_OPEN,
                    id: s.id,
                    len: 0,
                    fin: false,
                });
                st.open_sent = true;
            } else {
                b.truncate(start);
                return;
            }
        }

        loop {
            let room = max_packet.saturating_sub(b.len() + STREAM_FRAME_OVERHEAD);
            if room == 0 {
                return;
            }
            let end_avail = st.fin_off();
            let mut limit = st.peer_max;
            if self.conn_peer_max > self.conn_sent {
                limit = limit.min(st.send_next + (self.conn_peer_max - self.conn_sent));
            } else {
                limit = st.send_next;
            }
            let end = end_avail.min(limit);
            let (off, n, fin) = if st.send_next >= end {
                if st.write_closed && !st.fin_sent && st.send_next == end_avail {
                    (st.send_next, 0u64, true)
                } else {
                    return;
                }
            } else {
                let take = (end - st.send_next).min(room as u64);
                self.conn_sent += take;
                let f = st.write_closed && (st.send_next + take) == end_avail;
                (st.send_next, take, f)
            };

            append_stream_header(b, s.id, off, n, fin);
            if n > 0 {
                let take = n as usize;
                let (front, back) = st.send_q.as_slices();
                let first = take.min(front.len());
                b.extend_from_slice(&front[..first]);
                if first < take {
                    b.extend_from_slice(&back[..take - first]);
                }
                st.send_q.drain(..take);
                st.send_next += n;
                st.recent_sent += n;
                st.unacked += n;
                if let Some(writer) = st.write_waker.take() {
                    self.writers.push(writer);
                }
            }
            if fin {
                st.fin_sent = true;
            }
            frames.push(SentFrameInfo {
                typ: F_STREAM,
                id: s.id,
                len: n,
                fin,
            });
            if n == 0 {
                return;
            }
        }
    }

    pub(super) fn reap(&mut self, now: Instant) {
        let mut tbl = self.shared.mu.lock();
        let mut done_ids: Vec<(u64, u64, u64)> = Vec::new();
        for (&id, s) in &tbl.streams {
            let st = s.state.lock();
            if st.finished() {
                done_ids.push((id, st.consumed, st.recv_high));
            }
        }
        for (id, consumed, high) in done_ids {
            self.conn_consumed_base += consumed;
            tbl.streams.remove(&id);
            if tbl.forgotten.insert(id, (now, high)).is_none() {
                tbl.gone_order.push_back(id);
            }
        }
        if tbl.forgotten.len() > 1024 {
            let cut = now.checked_sub(Duration::from_secs(60)).unwrap_or(now);
            while let Some(&oldest_id) = tbl.gone_order.front() {
                let expired = tbl
                    .forgotten
                    .get(&oldest_id)
                    .is_none_or(|(at, _)| *at < cut);
                if !expired {
                    break;
                }
                tbl.gone_order.pop_front();
                tbl.forgotten.remove(&oldest_id);
            }
        }
    }
}
