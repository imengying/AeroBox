//! BBR congestion control & pacing for Tsubasa's reliable stream layer.

use std::time::{Duration, Instant};

use crate::protocol::tsubasa::frame::LineHint;

const BBR_HIGH_GAIN: f64 = 2.885;
const BW_ROUNDS: usize = 10;
const MIN_DELIVERY_RATIO: f64 = 0.6;
const MIN_RTT_WINDOW: Duration = Duration::from_secs(10);
const PROBE_RTT_TIME: Duration = Duration::from_millis(200);
const MIN_CWND_PACKETS: usize = 4;
pub const INIT_CWND_PACKETS: usize = 32;
const PROBE_BW_GAINS: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BbrMode {
    Startup,
    Drain,
    ProbeBw,
    ProbeRtt,
}

#[derive(Default, Clone, Copy)]
pub struct RateSample {
    pub rate: f64,
    pub prior_delivered: u64,
    pub app_limited: bool,
    pub rtt: Option<Duration>,
}

#[derive(Default, Clone, Copy)]
struct PhaseFate {
    delivered: f64,
    lost: f64,
}

#[derive(Default, Clone, Copy)]
struct MaxSlot {
    round: u64,
    rate: f64,
    delivery_share: f64,
}

#[derive(Default)]
struct MaxFilter {
    slots: [MaxSlot; BW_ROUNDS],
    best: MaxSlot,
}

impl MaxFilter {
    fn update(&mut self, round: u64, rate: f64, delivery_share: f64) {
        let slot = &mut self.slots[round as usize % BW_ROUNDS];
        if slot.round != round || rate > slot.rate {
            *slot = MaxSlot {
                round,
                rate,
                delivery_share,
            };
        }
        self.best = MaxSlot::default();
        for &sample in &self.slots {
            if round.saturating_sub(sample.round) < BW_ROUNDS as u64 && sample.rate > self.best.rate
            {
                self.best = sample;
            }
        }
    }

    fn get(&self) -> f64 {
        self.best.rate
    }
}

pub struct Bbr {
    pub mss: usize,
    init_cwnd: usize,
    pub mode: BbrMode,
    pacing_gain: f64,
    cwnd_gain: f64,
    bw: MaxFilter,
    pub min_rtt: Option<Duration>,
    min_at: Option<Instant>,
    pub round: u64,
    next_round_at: u64,
    round_started: Option<Instant>,
    idle_peak: Option<MaxSlot>,
    full_bw: f64,
    full_bw_rounds: usize,
    pub filled: bool,
    seeded: bool,
    seeded_round: u64,
    path_sampled: bool,
    cycle_idx: usize,
    cycle_at: Option<Instant>,
    probe_rtt_until: Option<Instant>,
    probe_rtt_from: u64,
    probe_rtt_min: Option<Duration>,
    fate: [PhaseFate; 2],
    round_fate: PhaseFate,
    previous_fate: PhaseFate,
    pub loss_down: f64,
    pub loss_up: f64,
    pub fate_runs: usize,
    cruise_runs: usize,
    pub congested: bool,
}

impl Bbr {
    pub fn new(mss: usize) -> Self {
        let mss = mss.max(1200);
        Self {
            mss,
            init_cwnd: INIT_CWND_PACKETS * mss,
            mode: BbrMode::Startup,
            pacing_gain: BBR_HIGH_GAIN,
            cwnd_gain: BBR_HIGH_GAIN,
            bw: MaxFilter::default(),
            min_rtt: None,
            min_at: None,
            round: 0,
            next_round_at: 0,
            round_started: None,
            idle_peak: None,
            full_bw: 0.0,
            full_bw_rounds: 0,
            filled: false,
            seeded: false,
            seeded_round: 0,
            path_sampled: false,
            cycle_idx: 0,
            cycle_at: None,
            probe_rtt_until: None,
            probe_rtt_from: 0,
            probe_rtt_min: None,
            fate: [PhaseFate::default(); 2],
            round_fate: PhaseFate::default(),
            previous_fate: PhaseFate::default(),
            loss_down: 0.0,
            loss_up: 0.0,
            fate_runs: 0,
            cruise_runs: 0,
            congested: false,
        }
    }

    pub fn bw(&self) -> f64 {
        self.bw.get()
    }

    /// Seeds initial BBR estimates from a `CapLine` (`FIELD_LINE`) hint (Careful Resume).
    pub fn seed_line(&mut self, hint: LineHint, now: Instant) {
        if self.mode != BbrMode::Startup || self.filled || self.bw.get() > 0.0 {
            return;
        }
        if !hint.bandwidth_bps.is_finite() || hint.bandwidth_bps <= 0.0 || hint.min_rtt_ms == 0 {
            return;
        }
        let clamped_bw = (hint.bandwidth_bps * 0.5).clamp(64_000.0, 250_000_000.0);
        let delivery_share = (1.0 - hint.seen.clamp(0.0, 0.5)).max(0.5);
        self.bw.update(self.round, clamped_bw, delivery_share);
        self.idle_peak = None;
        self.seeded = true;
        self.seeded_round = self.round;
        let rtt = Duration::from_millis(hint.min_rtt_ms.clamp(1, 5_000) as u64);
        if self.min_rtt.is_none() {
            self.min_rtt = Some(rtt);
            self.min_at = Some(now);
        }
    }

    /// Summarizes measured line performance for `FIELD_LINE` when enough data has flowed.
    pub fn line_hint(&self) -> Option<LineHint> {
        let bw = self.bw.get();
        let min_rtt = self.min_rtt?;
        if bw <= 0.0 || (!self.filled && !self.path_sampled) {
            return None;
        }
        let min_rtt_ms = min_rtt.as_millis().clamp(1, u16::MAX as u128) as u16;
        let seen = (1.0 - self.bw.best.delivery_share).clamp(0.0, 1.0);
        Some(LineHint {
            bandwidth_bps: bw,
            min_rtt_ms,
            loss: self.loss_down.clamp(0.0, 1.0),
            seen,
            all_bps: bw,
        })
    }

    pub fn phase(&self, app_limited: bool) -> u8 {
        if app_limited || self.mode == BbrMode::Drain {
            return 0;
        }
        if self.mode != BbrMode::ProbeBw {
            return 3;
        }
        if self.pacing_gain < 1.0 {
            0
        } else if self.pacing_gain > 1.0 {
            2
        } else {
            1
        }
    }

    pub fn fate_of(&mut self, phase: u8, delivered: f64, lost: f64) {
        self.round_fate.delivered += delivered;
        self.round_fate.lost += lost;
        if phase > 1 {
            return;
        }
        self.fate[phase as usize].delivered += delivered;
        self.fate[phase as usize].lost += lost;

        const MIN_BYTES: f64 = (64 << 10) as f64;
        let d = self.fate[0];
        if d.delivered + d.lost >= MIN_BYTES {
            let ld = d.lost / (d.delivered + d.lost);
            if self.fate_runs == 0 {
                self.loss_down = ld;
            } else {
                self.loss_down += (ld - self.loss_down) / 4.0;
            }
            self.fate_runs += 1;
            self.fate[0] = PhaseFate::default();
        }
        let u = self.fate[1];
        if u.delivered + u.lost >= MIN_BYTES {
            let lu = u.lost / (u.delivered + u.lost);
            if self.cruise_runs == 0 {
                self.loss_up = lu;
            } else {
                self.loss_up += (lu - self.loss_up) / 4.0;
            }
            self.cruise_runs += 1;
            self.fate[1] = PhaseFate::default();
        }
        self.congested = self.cruise_runs > 0
            && self.fate_runs > 0
            && self.loss_up > self.loss_down + (self.loss_down / 2.0).max(0.02);
    }

    /// Compensates sending rate for random path loss when not congested.
    pub fn loss_factor(&self) -> f64 {
        if self.fate_runs == 0 || self.congested || self.loss_down >= 1.0 {
            return 1.0;
        }
        // A short burst through a rate limiter can overstate sustainable
        // bandwidth. Bound compensation by the delivery share at that peak.
        let floor = MIN_DELIVERY_RATIO * self.bw.best.delivery_share;
        1.0 / (1.0 - self.loss_down).max(floor).max(0.25)
    }

    pub fn on_ack(&mut self, now: Instant, delivered: u64, rs: RateSample, inflight: usize) {
        if rs.prior_delivered >= self.next_round_at {
            self.previous_fate = std::mem::take(&mut self.round_fate);
            self.round += 1;
            self.next_round_at = delivered;
            self.track_idle_peak(now, rs.app_limited);
            if !self.filled && !rs.app_limited {
                let bw = self.bw.get();
                if bw >= self.full_bw * 1.25 {
                    self.full_bw = bw;
                    self.full_bw_rounds = 0;
                } else {
                    self.full_bw_rounds += 1;
                    if self.full_bw_rounds >= 3 {
                        self.filled = true;
                    }
                }
            }
        }
        if self.seeded && self.mode == BbrMode::Startup {
            let received = self.round_fate.delivered + self.previous_fate.delivered;
            let lost = self.round_fate.lost + self.previous_fate.lost;
            let excess_loss = lost > 0.0 && lost / (received + lost) > 0.25;
            if self.congested || excess_loss {
                // Careful Resume retreat: discard inflated seeded rate and idle_peak.
                self.bw = MaxFilter::default();
                self.idle_peak = None;
                self.full_bw = 0.0;
                self.full_bw_rounds = 0;
                self.filled = false;
                self.seeded = false;
            } else if self.filled || self.round >= self.seeded_round.saturating_add(2) {
                self.seeded = false;
            }
        }
        if rs.rate > 0.0 && (!rs.app_limited || rs.rate > self.bw.get()) {
            let received = self.round_fate.delivered + self.previous_fate.delivered;
            let lost = self.round_fate.lost + self.previous_fate.lost;
            self.bw
                .update(self.round, rs.rate, received / (received + lost).max(1.0));
            self.path_sampled |= !rs.app_limited;
        }
        let stale = self
            .min_at
            .is_some_and(|t| now.saturating_duration_since(t) > MIN_RTT_WINDOW);
        if let Some(rtt) = rs.rtt {
            if self.min_rtt.is_none_or(|m| rtt <= m)
                || (stale && rs.app_limited && self.mode != BbrMode::ProbeRtt)
            {
                self.min_rtt = Some(rtt);
                self.min_at = Some(now);
            }
            if self.mode == BbrMode::ProbeRtt
                && self.probe_rtt_until.is_some()
                && self.probe_rtt_min.is_none_or(|m| rtt < m)
            {
                self.probe_rtt_min = Some(rtt);
            }
        }

        match self.mode {
            BbrMode::Startup => {
                if self.filled {
                    self.mode = BbrMode::Drain;
                    self.pacing_gain = 1.0 / BBR_HIGH_GAIN;
                    self.cwnd_gain = BBR_HIGH_GAIN;
                }
            }
            BbrMode::Drain => {
                if (inflight as f64) <= (self.bdp() as f64) * self.loss_factor() {
                    self.enter_probe_bw(now);
                }
            }
            BbrMode::ProbeBw => {
                self.advance_cycle(now, inflight);
            }
            BbrMode::ProbeRtt => {
                if self.probe_rtt_until.is_none() && inflight <= self.cwnd() {
                    self.probe_rtt_until = Some(now + PROBE_RTT_TIME);
                    self.probe_rtt_from = self.round;
                } else if let Some(until) = self.probe_rtt_until
                    && self.round > self.probe_rtt_from
                    && now >= until
                {
                    if let Some(m) = self.probe_rtt_min {
                        self.min_rtt = Some(m);
                    }
                    self.min_at = Some(now);
                    if self.filled {
                        self.enter_probe_bw(now);
                    } else {
                        self.mode = BbrMode::Startup;
                        self.pacing_gain = BBR_HIGH_GAIN;
                        self.cwnd_gain = BBR_HIGH_GAIN;
                    }
                }
            }
        }

        if self.mode != BbrMode::ProbeRtt
            && self
                .min_at
                .is_some_and(|t| now.saturating_duration_since(t) > MIN_RTT_WINDOW)
        {
            self.mode = BbrMode::ProbeRtt;
            self.pacing_gain = 1.0;
            self.cwnd_gain = 1.0;
            self.probe_rtt_until = None;
            self.probe_rtt_min = None;
        }
    }

    // A short response sharing the link with a download can age a good sample
    // out of the filter. Reuse it at the next pause, for at most two gain
    // cycles. Without a separate limiter estimate, discard it on any loss.
    fn track_idle_peak(&mut self, now: Instant, app_limited: bool) {
        let Some(start) = self.round_started.replace(now) else {
            return;
        };
        let elapsed = now.saturating_duration_since(start);
        if self.mode != BbrMode::ProbeBw
            || self.congested
            || self.previous_fate.lost > 0.0
            || elapsed >= MIN_RTT_WINDOW
        {
            self.idle_peak = None;
            return;
        }
        let peak = self.bw.best;
        if !app_limited
            || peak.delivery_share == 0.0
            || self.previous_fate.delivered * peak.delivery_share
                >= peak.rate * elapsed.as_secs_f64() / 2.0
        {
            return;
        }
        if let Some(saved) = self.idle_peak
            && self.round - saved.round <= 2 * PROBE_BW_GAINS.len() as u64
            && saved.rate > peak.rate
        {
            self.bw.update(self.round, saved.rate, saved.delivery_share);
        }
        self.idle_peak = Some(MaxSlot {
            round: self.round,
            ..self.bw.best
        });
    }

    fn enter_probe_bw(&mut self, now: Instant) {
        self.mode = BbrMode::ProbeBw;
        self.cwnd_gain = 2.0;
        self.cycle_idx = 2;
        self.pacing_gain = PROBE_BW_GAINS[self.cycle_idx];
        self.cycle_at = Some(now);
    }

    fn advance_cycle(&mut self, now: Instant, inflight: usize) {
        let Some(min_rtt) = self.min_rtt else { return };
        let elapsed = self
            .cycle_at
            .is_some_and(|t| now.saturating_duration_since(t) > min_rtt);
        if self.pacing_gain > 1.0 {
            if !elapsed || inflight < self.bdp_gain(1.25) {
                return;
            }
        } else if self.pacing_gain < 1.0 {
            if !elapsed && inflight > self.bdp() {
                return;
            }
        } else if !elapsed {
            return;
        }
        self.cycle_idx = (self.cycle_idx + 1) % PROBE_BW_GAINS.len();
        self.pacing_gain = PROBE_BW_GAINS[self.cycle_idx];
        self.cycle_at = Some(now);
    }

    pub fn bdp(&self) -> usize {
        self.bdp_gain(1.0)
    }

    pub fn bdp_gain(&self, g: f64) -> usize {
        let bw = self.bw.get();
        let Some(rtt) = self.min_rtt else {
            return self.init_cwnd;
        };
        if bw <= 0.0 || rtt.is_zero() {
            return self.init_cwnd;
        }
        (g * bw * rtt.as_secs_f64()) as usize
    }

    pub fn cwnd(&self) -> usize {
        let min_w = MIN_CWND_PACKETS * self.mss;
        if self.mode == BbrMode::ProbeRtt {
            return min_w.max(self.bdp_gain(0.5));
        }
        let mut w =
            ((self.bdp_gain(self.cwnd_gain) as f64) * self.loss_factor()) as usize + 3 * self.mss;
        if self.bw.get() <= 0.0 || (!self.path_sampled && w < self.init_cwnd) {
            w = self.init_cwnd;
        }
        w.max(min_w)
    }

    pub fn pacing_rate(&self, srtt: Option<Duration>) -> f64 {
        let rtt = srtt
            .filter(|d| !d.is_zero())
            .unwrap_or(Duration::from_millis(100))
            .as_secs_f64();
        let mut floor = (MIN_CWND_PACKETS * self.mss) as f64 / rtt;
        let initial = self.pacing_gain * (self.init_cwnd as f64) / rtt;
        let bw = self.bw.get();
        if bw > 0.0 {
            if !self.filled {
                floor = floor.max(initial);
            }
            (self.pacing_gain * bw * self.loss_factor()).max(floor)
        } else {
            initial.max(floor)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_responses_recover_the_previous_peak_only_after_a_lossless_pause() {
        let mut cc = Bbr::new(1200);
        let start = Instant::now();
        cc.enter_probe_bw(start);
        cc.filled = true;
        let mut now = start;
        let mut delivered = 0;
        let mut ack = |cc: &mut Bbr, bytes: u64, lost: f64, app_limited: bool| {
            now += Duration::from_millis(100);
            let sample = RateSample {
                prior_delivered: delivered,
                rate: bytes as f64 * 10.0,
                app_limited,
                rtt: Some(Duration::from_millis(100)),
            };
            delivered += bytes;
            cc.fate_of(0, bytes as f64, lost);
            cc.on_ack(now, delivered, sample, 0);
        };
        ack(&mut cc, 100_000, 0.0, false);
        ack(&mut cc, 1_200, 0.0, true);
        for _ in 0..BW_ROUNDS {
            ack(&mut cc, 25_000, 0.0, false);
        }
        assert_eq!(cc.bw(), 250_000.0);
        ack(&mut cc, 1_200, 0.0, true);
        assert_eq!(cc.bw(), 1_000_000.0);
        assert_eq!(cc.bw.best.delivery_share, 1.0);

        // A loss during the next burst invalidates that estimate.
        ack(&mut cc, 25_000, 1_200.0, false);
        for _ in 0..BW_ROUNDS {
            ack(&mut cc, 25_000, 0.0, false);
        }
        ack(&mut cc, 1_200, 0.0, true);
        assert_eq!(cc.bw(), 250_000.0);
    }

    #[test]
    fn idle_peak_expires_after_two_probe_cycles_or_a_long_silence() {
        let now = Instant::now();
        for (rounds, elapsed) in [
            (
                2 * PROBE_BW_GAINS.len() as u64 + 1,
                Duration::from_millis(100),
            ),
            (1, MIN_RTT_WINDOW),
        ] {
            let mut cc = Bbr::new(1200);
            cc.enter_probe_bw(now);
            cc.round_started = Some(now);
            cc.round = rounds;
            cc.idle_peak = Some(MaxSlot {
                round: 0,
                rate: 1_000_000.0,
                delivery_share: 1.0,
            });
            cc.bw.update(rounds, 250_000.0, 1.0);
            cc.track_idle_peak(now + elapsed, true);
            assert_eq!(cc.bw(), 250_000.0);
        }
    }

    #[test]
    fn loss_compensation_tracks_the_delivery_share_at_peak_rate() {
        let mut cc = Bbr::new(1200);
        cc.fate_of(0, 16_384.0, 49_152.0);
        assert_eq!(cc.loss_factor(), 4.0);
        cc.bw.update(1, 100.0, 1.0);
        cc.bw.update(2, 20.0, 0.25);
        assert_eq!(cc.loss_factor(), 1.0 / MIN_DELIVERY_RATIO);
        cc.bw.update(1 + BW_ROUNDS as u64, 25.0, 0.25);
        assert_eq!(cc.loss_factor(), 4.0);
        cc.loss_down = 1.0;
        assert_eq!(cc.loss_factor(), 1.0);
    }

    #[test]
    fn seed_line_retreats_and_clears_idle_peak_on_excess_loss() {
        let now = Instant::now();
        let mut cc = Bbr::new(1200);
        cc.seed_line(
            LineHint {
                bandwidth_bps: 10_000_000.0,
                min_rtt_ms: 40,
                loss: 0.0,
                seen: 0.0,
                all_bps: 10_000_000.0,
            },
            now,
        );
        assert_eq!(cc.bw(), 5_000_000.0);
        assert!(cc.seeded);
        cc.idle_peak = Some(MaxSlot {
            round: 0,
            rate: 5_000_000.0,
            delivery_share: 1.0,
        });
        cc.fate_of(3, 1_000.0, 2_000.0);
        cc.on_ack(
            now + Duration::from_millis(40),
            1_000,
            RateSample {
                rate: 400_000.0,
                prior_delivered: 0,
                app_limited: false,
                rtt: Some(Duration::from_millis(45)),
            },
            0,
        );
        assert!(!cc.seeded);
        assert!(cc.idle_peak.is_none());
        assert_eq!(cc.bw(), 400_000.0);
    }
}
