//! Receive stripe reconstruction, tally processing, RTT estimation, and sender stripe scheduling
//! for [`StreamConnDriver`].

use std::time::{Duration, Instant};

use crate::gf256::{FEC_TOGETHER, Repair};
use crate::stream::bbr::RateSample;
use crate::stream::stripe::{
    BULK, LossShare, MARK_DELAY, MAX_RECV_SETS, MAX_STRIPE_SPAN, REPORT_REPEAT, RecvSet,
    STRIPE_MAX, STRIPE_MIN, SURE, SenderStripe, covered,
};
use crate::stream::tally::{FarState, Tally};
use crate::stream::wire::{F_GONE, F_OPEN, F_RESET, F_STREAM, append_report_part};

use super::{SentPacket, StreamConnDriver};

impl StreamConnDriver {
    // ---- Receive Stripes ----

    pub(super) fn recv_advance(&mut self, w: u64) {
        if w <= self.store.base {
            return;
        }
        self.store.advance(w);
        self.sets.retain(|s| s.first >= w);
    }

    pub(super) fn recv_next(&mut self) -> u64 {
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

    pub(super) fn sets_below(&mut self, next: u64) {
        let mut after = [false; 2];
        let n = self.sets.partition_point(|s| s.first <= next);
        let mut keep = vec![true; n];
        for i in (0..n).rev() {
            let k = usize::from(self.sets[i].brief);
            if after[k] && self.sets[i].got > 0 {
                keep[i] = false;
            }
            if self.sets[i].got > 0 {
                after[k] = true;
            }
        }
        let mut idx = 0usize;
        self.sets.retain(|_| {
            let k = if idx < n { keep[idx] } else { true };
            idx += 1;
            k
        });
    }

    fn find_set(&self, first: u64) -> std::result::Result<usize, usize> {
        self.sets.binary_search_by_key(&first, |s| s.first)
    }

    pub(super) fn set_fits(&self, first: u64) -> bool {
        self.find_set(first).is_ok() || self.sets.len() < MAX_RECV_SETS
    }

    pub(super) fn set_of(&mut self, first: u64, brief: bool) -> &mut RecvSet {
        match self.find_set(first) {
            Ok(i) => &mut self.sets[i],
            Err(i) => {
                self.sets.insert(i, RecvSet::new(first, brief));
                &mut self.sets[i]
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn on_repair(
        &mut self,
        first: u64,
        span: u64,
        k: usize,
        seed: u32,
        coded: &[u8],
        brief: bool,
        uncut: bool,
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
        let set = self.set_of(first, brief);
        if set.uncut && !uncut && !brief {
            set.k = 0;
            set.repairs.clear();
        }
        if set.k == 0 {
            set.span = span;
            set.k = k;
            set.e = coded.len();
            set.uncut = uncut;
        }
        if set.span != span
            || set.k != k
            || coded.len() != set.e
            || set.uncut != uncut
            || set.repairs.len() >= 2 * k + 8
        {
            return;
        }
        set.repairs.push(Repair {
            seed,
            coded: coded.to_vec(),
        });
        self.try_rebuild_set(first, now);
    }

    pub(super) fn try_rebuild_set(&mut self, first: u64, now: Instant) {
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

    pub(super) fn reports_sent(&mut self, now: Instant) {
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

    pub(super) fn on_tally(&mut self, t: &Tally, now: Instant) {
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

    pub(super) fn watermark(&mut self, pn: u64) -> u64 {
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

    pub(super) fn ahead_conf(&self) -> f64 {
        if self.app_limited_until > 0 {
            SURE
        } else {
            BULK
        }
    }

    pub(super) fn close_stripe_idx(&mut self, idx: usize, conf: f64) {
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

    pub(super) fn stripe_full(&mut self) {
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

    pub(super) fn review_stripes(&mut self, now: Instant) {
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

    pub(super) fn stripe_wants(&self, s: &SenderStripe) -> bool {
        if s.done {
            return false;
        }
        self.stripe_grants(s, s.poke, s.rep_fly)
    }

    fn stripe_grants(&self, s: &SenderStripe, poke: usize, fly: usize) -> bool {
        if poke > 0 {
            return true;
        }
        if s.aim > 0.0 && fly < 2 * s.cut() * s.member_pns.len() + 8 {
            let srcs = if s.ahead { s.fly } else { 0 };
            let mut p = self.sizing_loss().sized(s.tail || s.size <= 512);
            if s.aim < SURE && self.cc.fate_runs > 0 {
                p = p.min(self.cc.loss_down);
            }
            return covered(p, s.need(), srcs, fly) < s.aim;
        }
        false
    }

    pub(super) fn stripe_due(&self, s: &SenderStripe) -> usize {
        let mut n = 1usize;
        while n < FEC_TOGETHER && self.stripe_grants(s, s.poke.saturating_sub(n), s.rep_fly + n) {
            n += 1;
        }
        n
    }

    pub(super) fn next_owing_stripe_idx(&mut self) -> Option<usize> {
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

    pub(super) fn next_probe_stripe_idx(&mut self) -> Option<usize> {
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
                let cut = s.cut() as isize;
                s.poke = 2 * s.cut();
                let p = loss_est.sized(true);
                let conf = s.sure_conf();
                while s.poke < 16 && covered(p, cut, 0, s.poke) < conf {
                    s.poke += 1;
                }
            }
            return Some(i);
        }
        None
    }
}
