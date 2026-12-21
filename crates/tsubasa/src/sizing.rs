//! Packet sizing & drop-window avoidance (`Window`, `SizingParams`).

use crate::{Error, Result};

/// Largest IPv4 UDP payload that fits in one unfragmented IP packet.
pub const MAX_UDP_PAYLOAD: usize = 65507;
/// Default safe max wire payload (conservative MTU below 1500 IP/UDP overhead).
pub const DEFAULT_MAX_WIRE: usize = 1380;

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
    pub header: usize,
    pub max_wire: usize,
    pub win: Window,
}

impl SizingParams {
    fn in_win(self, wire: usize) -> bool {
        self.win.active() && wire >= self.win.lo && wire <= self.win.hi
    }

    pub fn validate(self) -> Result<()> {
        if self.max_wire > MAX_UDP_PAYLOAD {
            return Err(Error::InvalidConfig(format!(
                "max_wire {} exceeds max IPv4 UDP payload {}",
                self.max_wire, MAX_UDP_PAYLOAD
            )));
        }
        if self.max_wire <= self.overhead + self.header {
            return Err(Error::InvalidConfig(format!(
                "max_wire {} too small for overhead {} + header {}",
                self.max_wire, self.overhead, self.header
            )));
        }
        if self.win.active()
            && self.win.lo <= self.overhead + self.header
            && self.win.hi >= self.max_wire
        {
            return Err(Error::InvalidConfig(format!(
                "drop window [{}, {}] swallows every legal size up to {}",
                self.win.lo, self.win.hi, self.max_wire
            )));
        }
        Ok(())
    }

    /// Computes the target inner plaintext length for a single stream packet,
    /// padding above any active drop window when room permits.
    pub fn pad_to(self, payload: usize) -> Result<usize> {
        let plain = self.header + payload;
        let wire = self.overhead + plain;
        if wire > self.max_wire {
            return Err(Error::FrameBounds);
        }
        if !self.in_win(wire) {
            return Ok(plain);
        }
        let target_wire = self.win.hi + 1;
        if target_wire <= self.max_wire {
            Ok(target_wire.saturating_sub(self.overhead).max(plain))
        } else {
            Err(Error::FrameBounds)
        }
    }
}
