//! Reliable, ordered, stripe-FEC-protected multiplexed stream & datagram layer
//! matching Tsubasa `internal/stream` (1.0.0-rc.3+).

pub mod bbr;
pub mod conn;
pub mod stripe;
pub mod tally;
pub mod wire;

pub use conn::{
    LAST_PREFIX, RESET_DIAL_FAILED, RESET_TARGET, StreamConfig, StreamConn, StreamConnDriver,
    StreamTransport, TsubasaStream, UDP_PREFIX,
};
