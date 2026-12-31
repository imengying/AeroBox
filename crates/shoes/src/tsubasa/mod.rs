//! Pure-Rust native implementation of the Tsubasa UDP tunnel and multiplexed stream protocol.

#![forbid(unsafe_code)]

mod argon2id;
mod client;
mod connector;
mod crypto;
mod frame;
mod gf256;
mod link;
mod mimic;
mod obfs;
mod server;
mod sizing;
mod stream;

#[cfg(test)]
mod interop_tests;
#[cfg(test)]
mod roundtrip_tests;

pub use crate::config::client::{TsubasaLookMode as LookMode, TsubasaObfsMode as ObfsMode};
pub use argon2id::derive_psk;
pub use client::{
    ClientConfig, DefaultUdpSocketFactory, TsubasaClient, TsubasaClientDriver, UdpSocketFactory,
};
pub(crate) use connector::{Client, validate, validate_resolved};
pub use frame::MAX_PORTS;
pub use server::{
    AsyncStream, DefaultOutboundDialer, DialTcpFuture, DialUdpFuture, OutboundDialer, ServerConfig,
    ServerCredential, TsubasaServer,
};
pub use stream::TsubasaStream;

use std::io;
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
    #[error("tsubasa: handshake piece accepted, waiting for more")]
    More,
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
    #[error("tsubasa: frame field out of bounds")]
    FrameBounds,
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

pub type Result<T> = std::result::Result<T, Error>;
