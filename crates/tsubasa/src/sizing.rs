//! Packet sizing & drop-window avoidance (`Window`, `SizingPolicy`, `SizingParams`).

use crate::{Error, Result};

/// Largest IPv4 UDP payload that fits in one unfragmented IP packet.
pub const MAX_UDP_PAYLOAD: usize = 65507;
/// Default safe max wire payload (conservative MTU below 1500 IP/UDP overhead).
pub const DEFAULT_MAX_WIRE: usize = 1380;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SizingPolicy {
    #[default]
    Auto,
    PadUp,
    Split,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Window {
    pub lo: usize,
    pub hi: usize,
}

impl Window {
    pub fn active(self) -> bool {
        self.hi >= self.lo && self.hi > 0
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SizingParams {
    pub overhead: usize,
    pub data_hdr: usize,
    pub frag_hdr: usize,
    pub max_wire: usize,
    pub win: Window,
    pub policy: SizingPolicy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Chunk {
    pub off: usize,
    pub len: usize,
    pub frag: bool,
    pub pad_to: usize,
}

impl SizingParams {
    pub fn wire(self, plaintext: usize) -> usize {
        self.overhead + plaintext
    }

    pub fn in_win(self, wire: usize) -> bool {
        self.win.active() && wire >= self.win.lo && wire <= self.win.hi
    }

    pub fn validate(self) -> Result<()> {
        if self.max_wire > MAX_UDP_PAYLOAD {
            return Err(Error::InvalidConfig(format!(
                "max_wire {} exceeds max IPv4 UDP payload {}",
                self.max_wire, MAX_UDP_PAYLOAD
            )));
        }
        if self.max_wire <= self.overhead + self.frag_hdr {
            return Err(Error::InvalidConfig(format!(
                "max_wire {} too small for overhead {} + frag_hdr {}",
                self.max_wire, self.overhead, self.frag_hdr
            )));
        }
        if self.win.active()
            && self.win.lo <= self.overhead + self.frag_hdr
            && self.win.hi >= self.max_wire
        {
            return Err(Error::InvalidConfig(format!(
                "drop window [{}, {}] swallows every legal size up to {}",
                self.win.lo, self.win.hi, self.max_wire
            )));
        }
        Ok(())
    }

    pub fn plan(self, app: usize) -> Result<Vec<Chunk>> {
        let plain = self.data_hdr + app;
        let wire = self.wire(plain);
        if wire <= self.max_wire && !self.in_win(wire) {
            return Ok(vec![Chunk {
                off: 0,
                len: app,
                frag: false,
                pad_to: plain,
            }]);
        }

        let pad_target_wire = self.win.hi + 1;
        let can_pad_up = self.win.active() && pad_target_wire <= self.max_wire;

        if self.in_win(wire) && wire <= self.max_wire {
            match self.policy {
                SizingPolicy::Split => return self.split(app),
                SizingPolicy::PadUp if !can_pad_up => {
                    return Err(Error::InvalidConfig(format!(
                        "pad-up impossible: window [{}, {}] reaches max_wire {}",
                        self.win.lo, self.win.hi, self.max_wire
                    )));
                }
                SizingPolicy::Auto | SizingPolicy::PadUp if can_pad_up => {
                    let pad_plain = pad_target_wire.saturating_sub(self.overhead).max(plain);
                    return Ok(vec![Chunk {
                        off: 0,
                        len: app,
                        frag: false,
                        pad_to: pad_plain,
                    }]);
                }
                SizingPolicy::Auto | SizingPolicy::PadUp => return self.split(app),
            }
        }

        self.split(app)
    }

    fn split(self, app: usize) -> Result<Vec<Chunk>> {
        let target = if self.win.active() && self.win.hi < self.max_wire {
            self.max_wire
        } else if self.win.active() {
            self.win.lo.saturating_sub(1)
        } else {
            self.max_wire
        };
        let per_chunk = target.saturating_sub(self.overhead + self.frag_hdr);
        if per_chunk == 0 {
            return Err(Error::InvalidConfig("no legal fragment chunk size".into()));
        }
        let mut chunks = Vec::new();
        let mut off = 0;
        while off < app {
            let n = (app - off).min(per_chunk);
            let plain = self.frag_hdr + n;
            chunks.push(Chunk {
                off,
                len: n,
                frag: true,
                pad_to: self.frag_pad_to(plain),
            });
            off += n;
        }
        if chunks.is_empty() {
            chunks.push(Chunk {
                off: 0,
                len: 0,
                frag: true,
                pad_to: self.frag_pad_to(self.frag_hdr),
            });
        }
        Ok(chunks)
    }

    fn frag_pad_to(self, plain: usize) -> usize {
        if self.in_win(self.wire(plain)) && self.win.hi < self.max_wire {
            let up = (self.win.hi + 1).saturating_sub(self.overhead);
            if up > plain {
                return up;
            }
        }
        plain
    }
}
