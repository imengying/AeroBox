//! Pure-Rust native implementation of the Tsubasa UDP tunnel and multiplexed stream protocol.

pub mod argon2id;
pub mod client;
pub mod crypto;
pub mod frame;
pub mod gf256;
pub mod link;
pub mod mimic;
pub mod obfs;
pub mod pq;
pub mod server;
pub mod sizing;
pub mod stream;

pub use argon2id::derive_psk;
pub use client::{
    ClientConfig, DefaultUdpSocketFactory, TsubasaClient, TsubasaClientDriver, UdpSocketFactory,
};
pub use mimic::LookMode;
pub use obfs::ObfsMode;
pub use server::{
    AsyncStream, DefaultOutboundDialer, OutboundDialer, ServerConfig, ServerUser, TsubasaServer,
};
pub use stream::TsubasaStream;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("tsubasa: I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("tsubasa: short packet")]
    ShortPacket,
    #[error("tsubasa: not a handshake-init")]
    NotInit,
    #[error("tsubasa: authentication failed")]
    AuthFailed,
    #[error("tsubasa: stale handshake timestamp")]
    StaleHandshake,
    #[error("tsubasa: malformed handshake")]
    MalformedHandshake,
    #[error("tsubasa: replayed packet")]
    Replay,
    #[error("tsubasa: packet counter older than replay window")]
    ReplayTooOld,
    #[error("tsubasa: wrong session id")]
    WrongSession,
    #[error(
        "tsubasa: protocol version mismatch (peer {peer_min}..={peer_max}, local {local_min}..={local_max})"
    )]
    VersionMismatch {
        peer_min: u8,
        peer_max: u8,
        local_min: u8,
        local_max: u8,
    },
    #[error("tsubasa: cryptographic failure")]
    Crypto,
    #[error("tsubasa: OS randomness failed")]
    RandomFailed,
    #[error("tsubasa: session cannot be upgraded")]
    NoUpgrade,
    #[error("tsubasa: post-quantum exchange not finished")]
    NotReady,
    #[error("tsubasa: frame under wrong key phase")]
    WrongKeyPhase,
    #[error("tsubasa: post-quantum exchange failed: {0}")]
    PqFailed(String),
    #[error("tsubasa: frame field out of bounds")]
    FrameBounds,
    #[error("tsubasa: unknown inner frame type 0x{0:02x}")]
    UnknownFrameType(u8),
    #[error("tsubasa: invalid stream frame")]
    StreamFrame,
    #[error("tsubasa: server does not support streams")]
    NoStreams,
    #[error("tsubasa: server does not support datagrams")]
    NoDatagrams,
    #[error("tsubasa: datagram too large for packet")]
    DatagramTooLarge,
    #[error("tsubasa: connection closed")]
    Closed,
    #[error("tsubasa: timed out")]
    Timeout,
    #[error("tsubasa: invalid config: {0}")]
    InvalidConfig(String),
}

use std::io;

pub type Result<T> = std::result::Result<T, Error>;
