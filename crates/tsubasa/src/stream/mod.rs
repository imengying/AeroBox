//! Reliable, ordered, stripe-FEC-protected multiplexed stream & datagram layer
//! matching Tsubasa `internal/stream` (1.0.0-rc.3+).

pub mod bbr;
pub mod conn;
pub mod stripe;
pub mod tally;
pub mod wire;

pub use conn::{
    DEFAULT_CONN_WINDOW, DEFAULT_STREAM_WINDOW, RESET_DIAL_FAILED, RESET_STOPPED, RESET_TARGET,
    StreamConfig, StreamConn, StreamConnDriver, StreamTransport, TsubasaStream, UDP_PREFIX,
};
