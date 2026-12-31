//! `TALLY` report wire codec (wire v2) and receiver arrival account.

use std::time::{Duration, Instant};

use crate::protocol::tsubasa::stream::stripe::STRIPE_MAX;
use crate::protocol::tsubasa::stream::wire::{F_TALLY, WireReader, put_uv, uv_len};
use crate::protocol::tsubasa::{Error, Result};

const ARRIVAL_SPAN: usize = 4096;
const LATE_SPAN: usize = 512;
pub const MAX_STRIPES_ALL: usize = 400;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldStripe {
    pub first: u64,
    pub whole: bool,
    pub packets: usize,
    pub repairs: usize,
}

/// Wire v2 stream `TALLY` report (`0x0D`):
/// `0x0D | largest uv | largest+1-settled uv | largest+1-next uv | 2n+more uv | n stripes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tally {
    pub largest: u64,
    pub settled: u64,
    pub next: u64,
    pub stripes: Vec<HeldStripe>,
    pub more: bool,
}

/// Write only complete stripe entries, reserving space for the count before the first one.
pub fn append_tally(
    b: &mut Vec<u8>,
    largest: u64,
    settled: u64,
    next: u64,
    stripes: impl ExactSizeIterator<Item = HeldStripe>,
    budget: usize,
) {
    b.push(F_TALLY);
    put_uv(b, largest);
    put_uv(b, largest + 1 - settled);
    put_uv(b, largest + 1 - next);
    let total = stripes.len();
    let start = b.len();
    b.push(0);
    let mut count = 0;
    let mut prev = largest;
    for stripe in stripes.take(MAX_STRIPES_ALL) {
        let entry = b.len();
        put_uv(b, prev.abs_diff(stripe.first));
        if stripe.whole {
            b.push(0);
        } else {
            put_uv(b, stripe.packets as u64 + 1);
            put_uv(b, stripe.repairs as u64);
        }
        if b.len() + (uv_len((count + 1) << 1) - 1) > budget {
            b.truncate(entry);
            break;
        }
        prev = stripe.first;
        count += 1;
    }
    let n = (count << 1) | u64::from(count < total as u64);
    // A count up to 400 plus the continuation bit needs at most two varint bytes.
    b[start] = n as u8;
    if n >= 128 {
        b[start] |= 0x80;
        b.insert(start + 1, (n >> 7) as u8);
    }
}

pub fn read_tally(r: &mut WireReader<'_>) -> Result<Tally> {
    let largest = r.uv()?;
    let settled_delta = r.uv()?;
    let next_delta = r.uv()?;
    let n = r.uv()?;
    let after = largest.checked_add(1).ok_or(Error::StreamFrame)?;
    if settled_delta > after || next_delta > after || n >> 1 > MAX_STRIPES_ALL as u64 {
        return Err(Error::StreamFrame);
    }
    let settled = after - settled_delta;
    let next = after - next_delta;
    let more = (n & 1) != 0;
    let count = (n >> 1) as usize;

    if count > r.b.len() / 2 {
        return Err(Error::StreamFrame);
    }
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
        settled,
        next,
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
    here: Vec<bool>,
    open: usize,
    pub passed: u64,
    pub gone: u64,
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
            here: Vec::new(),
            open: 0,
            passed: 0,
            gone: 0,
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

    pub fn add(&mut self, pn: u64, now: Instant, fresh: bool) {
        if self.settled == 0 {
            self.settled = 1;
        }
        if pn >= self.settled {
            if pn - self.settled >= (4 * ARRIVAL_SPAN) as u64 {
                self.settle_to(pn - ARRIVAL_SPAN as u64);
            }
            let i = (pn - self.settled) as usize;
            while self.here.len() <= i {
                self.here.push(false);
                self.open += 1;
            }
            if self.here[i] {
                return;
            }
            self.here[i] = true;
            self.open -= 1;
        } else if !fresh {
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
        self.passed += n as u64;
        let mut lost = false;
        let take = n.min(self.here.len());
        for &arrived in &self.here[..take] {
            if !arrived {
                self.open = self.open.saturating_sub(1);
                self.gone += 1;
                lost = true;
            }
        }
        if n > self.here.len() {
            self.gone += (n - self.here.len()) as u64;
            lost = true;
            self.here.clear();
        } else {
            self.here.drain(..n);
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extended_tally_respects_packet_and_stripe_limits() {
        for (total, budget, expected) in [
            (63, 1200, 63),
            (64, 1200, 64),
            (400, 1200, 400),
            (401, 1200, 400),
            (400, 256, 124),
        ] {
            let stripes = (0..total).map(|i| HeldStripe {
                first: i as u64 + 1,
                whole: true,
                packets: 0,
                repairs: 0,
            });
            let mut buf = Vec::new();
            append_tally(&mut buf, 500, 500, 500, stripes, budget);
            assert!(buf.len() <= budget);
            let mut reader = WireReader::new(&buf[1..]);
            let report = read_tally(&mut reader).unwrap();
            assert_eq!(report.stripes.len(), expected);
            assert_eq!(report.more, total > expected);
            assert!(reader.b.is_empty());
        }
    }

    #[test]
    fn tally_roundtrip_with_stripes() {
        let t = Tally {
            largest: 500,
            settled: 480,
            next: 450,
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
        let mut all = t.stripes.clone();
        all.push(HeldStripe {
            first: 480,
            whole: true,
            packets: 0,
            repairs: 0,
        });
        append_tally(&mut buf, t.largest, t.settled, t.next, all.into_iter(), 11);
        // Wire v2 TALLY has no delay/missing/bytes/ahead varints:
        // 0x0D | largest(500) | 501-480(21) | 501-450(51) | (2<<1)|1(5) | stripes...
        assert_eq!(&buf[..6], &[F_TALLY, 0xF4, 0x03, 21, 51, 5]);
        let mut r = WireReader::new(&buf);
        assert_eq!(r.byte().unwrap(), F_TALLY);
        let decoded = read_tally(&mut r).unwrap();
        assert_eq!(decoded, t);
        assert!(r.b.is_empty());
    }
}
