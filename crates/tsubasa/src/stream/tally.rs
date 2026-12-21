//! `TALLY` report wire codec and receiver arrival account.

use std::time::{Duration, Instant};

use crate::stream::stripe::STRIPE_MAX;
use crate::stream::wire::{F_TALLY, WireReader, put_uv};
use crate::{Error, Result};

const ARRIVAL_SPAN: usize = 4096;
const LATE_SPAN: usize = 512;
pub const MAX_STRIPES_NAMED: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldStripe {
    pub first: u64,
    pub whole: bool,
    pub packets: usize,
    pub repairs: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tally {
    pub largest: u64,
    pub delay_us: u64,
    pub settled: u64,
    pub next: u64,
    pub missing: u64,
    pub bytes: u64,
    pub ahead: u64,
    pub stripes: Vec<HeldStripe>,
    pub more: bool,
}

pub fn append_tally(b: &mut Vec<u8>, t: &Tally) {
    b.push(F_TALLY);
    put_uv(b, t.largest);
    put_uv(b, t.delay_us);
    put_uv(b, t.largest + 1 - t.settled);
    put_uv(b, t.largest + 1 - t.next);
    put_uv(b, t.missing);
    put_uv(b, t.bytes);
    put_uv(b, t.ahead);
    let n = ((t.stripes.len() as u64) << 1) | u64::from(t.more);
    put_uv(b, n);
    let mut prev = t.largest;
    for (i, s) in t.stripes.iter().enumerate() {
        if i == 0 {
            put_uv(b, prev - s.first);
        } else {
            put_uv(b, s.first - prev);
        }
        prev = s.first;
        if s.whole {
            b.push(0);
        } else {
            put_uv(b, s.packets as u64 + 1);
            put_uv(b, s.repairs as u64);
        }
    }
}

pub fn read_tally(r: &mut WireReader<'_>) -> Result<Tally> {
    let largest = r.uv()?;
    let delay_us = r.uv()?;
    let settled_delta = r.uv()?;
    let next_delta = r.uv()?;
    let missing = r.uv()?;
    let bytes = r.uv()?;
    let ahead = r.uv()?;
    let n = r.uv()?;
    if settled_delta > largest + 1
        || next_delta > largest + 1
        || (n >> 1) as usize > MAX_STRIPES_NAMED
    {
        return Err(Error::StreamFrame);
    }
    let settled = largest + 1 - settled_delta;
    let next = largest + 1 - next_delta;
    let more = (n & 1) != 0;
    let count = (n >> 1) as usize;

    let mut stripes = Vec::with_capacity(count);
    let mut prev = largest;
    for i in 0..count {
        let gap = r.uv()?;
        let first = if i == 0 {
            if gap > prev {
                return Err(Error::StreamFrame);
            }
            prev - gap
        } else {
            if gap == 0 || gap > largest.saturating_sub(prev) {
                return Err(Error::StreamFrame);
            }
            prev + gap
        };
        if first == 0 {
            return Err(Error::StreamFrame);
        }
        prev = first;
        let st = r.uv()?;
        if st == 0 {
            stripes.push(HeldStripe {
                first,
                whole: true,
                packets: 0,
                repairs: 0,
            });
        } else {
            let rep = r.uv()?;
            if (st - 1) as usize > STRIPE_MAX || rep as usize > 4 * STRIPE_MAX {
                return Err(Error::StreamFrame);
            }
            stripes.push(HeldStripe {
                first,
                whole: false,
                packets: (st - 1) as usize,
                repairs: rep as usize,
            });
        }
    }
    Ok(Tally {
        largest,
        delay_us,
        settled,
        next,
        missing,
        bytes,
        ahead,
        stripes,
        more,
    })
}

#[derive(Clone, Copy)]
struct TopMark {
    n: u64,
    at: Instant,
}

/// Receiver's account of numbered stream packets that have arrived.
pub struct Arrivals {
    pub top: u64,
    pub top_at: Option<Instant>,
    pub settled: u64,
    pub next: u64,
    sizes: Vec<u16>,
    open: usize,
    pub missing: u64,
    pub bytes: u64,
    pub ahead: u64,
    tops: Vec<TopMark>,
    past: usize,
    late: Duration,
    late_was: Duration,
    late_in: usize,
}

impl Default for Arrivals {
    fn default() -> Self {
        Self::new()
    }
}

impl Arrivals {
    pub fn new() -> Self {
        Self {
            top: 0,
            top_at: None,
            settled: 0,
            next: 1,
            sizes: Vec::new(),
            open: 0,
            missing: 0,
            bytes: 0,
            ahead: 0,
            tops: Vec::new(),
            past: 0,
            late: Duration::ZERO,
            late_was: Duration::ZERO,
            late_in: 0,
        }
    }

    pub fn lateness(&self) -> Duration {
        self.late.max(self.late_was)
    }

    pub fn add(&mut self, pn: u64, size: usize, now: Instant, fresh: bool) {
        if self.settled == 0 {
            self.settled = 1;
        }
        if pn >= self.settled {
            if pn - self.settled >= (4 * ARRIVAL_SPAN) as u64 {
                self.settle_to(pn - ARRIVAL_SPAN as u64);
            }
            let i = (pn - self.settled) as usize;
            while self.sizes.len() <= i {
                self.sizes.push(0);
                self.open += 1;
            }
            if self.sizes[i] != 0 {
                return;
            }
            let sz = size.clamp(1, u16::MAX as usize) as u16;
            self.sizes[i] = sz;
            self.open -= 1;
            self.ahead += sz as u64;
            self.bytes += sz as u64;
        } else if fresh {
            self.bytes += size as u64;
            self.missing = self.missing.saturating_sub(1);
        } else {
            return;
        }

        self.late_in += 1;
        if self.late_in >= LATE_SPAN {
            self.late_was = self.late;
            self.late = Duration::ZERO;
            self.late_in = 0;
        }
        if pn > self.top || self.top_at.is_none() {
            self.top = pn;
            self.top_at = Some(now);
            self.tops.push(TopMark { n: pn, at: now });
            if self.tops.len() >= 2 * ARRIVAL_SPAN {
                let drop_n = self.tops.len() - ARRIVAL_SPAN;
                if self.past < drop_n {
                    self.settle_to(self.tops[drop_n - 1].n + 1);
                }
                self.past = self.past.saturating_sub(drop_n);
                self.tops.drain(..drop_n);
            }
            return;
        }
        let idx = self.tops.partition_point(|m| m.n <= pn);
        if idx < self.tops.len() {
            let d = now.saturating_duration_since(self.tops[idx].at);
            if d > self.late {
                self.late = d;
            }
        }
    }

    pub fn settle(&mut self, now: Instant) -> bool {
        let Some(before) = now.checked_sub(self.lateness()) else {
            return false;
        };
        let mut i = self.past;
        while i < self.tops.len() && self.tops[i].at <= before {
            i += 1;
        }
        if i == self.past {
            return false;
        }
        self.settle_to(self.tops[i - 1].n + 1)
    }

    pub fn settle_to(&mut self, w: u64) -> bool {
        if self.settled == 0 {
            self.settled = 1;
        }
        if w <= self.settled {
            return false;
        }
        let n = (w - self.settled) as usize;
        let mut lost = false;
        let take = n.min(self.sizes.len());
        for &s in &self.sizes[..take] {
            if s != 0 {
                self.ahead = self.ahead.saturating_sub(s as u64);
            } else {
                self.open = self.open.saturating_sub(1);
                self.missing += 1;
                lost = true;
            }
        }
        if n > self.sizes.len() {
            self.missing += (n - self.sizes.len()) as u64;
            lost = true;
            self.sizes.clear();
        } else {
            self.sizes.drain(..n);
        }
        self.settled = w;
        while self.past < self.tops.len() && self.tops[self.past].n < w {
            self.past += 1;
        }
        lost
    }

    pub fn settle_due(&self) -> Option<Instant> {
        if self.open == 0 || self.past >= self.tops.len() {
            return None;
        }
        Some(self.tops[self.past].at + self.lateness())
    }
}

/// Sender's monotonic view of the peer's latest `TALLY`.
#[derive(Default, Clone, Copy)]
pub struct FarState {
    pub largest: u64,
    pub settled: u64,
    pub next: u64,
    pub bytes: u64,
    pub ahead: u64,
    pub missing: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tally_roundtrip_with_stripes() {
        let t = Tally {
            largest: 500,
            delay_us: 1234,
            settled: 480,
            next: 450,
            missing: 7,
            bytes: 400_000,
            ahead: 18_000,
            stripes: vec![
                HeldStripe {
                    first: 450,
                    whole: false,
                    packets: 12,
                    repairs: 4,
                },
                HeldStripe {
                    first: 470,
                    whole: true,
                    packets: 0,
                    repairs: 0,
                },
            ],
            more: true,
        };
        let mut buf = Vec::new();
        append_tally(&mut buf, &t);
        let mut r = WireReader::new(&buf);
        assert_eq!(r.byte().unwrap(), F_TALLY);
        let decoded = read_tally(&mut r).unwrap();
        assert_eq!(decoded, t);
        assert!(r.b.is_empty());
    }
}
