//! Shared rustls transport, including record-preserving Vision transitions.

mod crypto_handshake;
mod crypto_tls_stream;
mod ktls;
mod tls_connection;
pub use aerobox_net_common::tls_deframer;
pub(crate) mod rustcrypto_kx;
mod tls_reader_writer;

pub use crypto_tls_stream::{CryptoTlsStream, TlsReadMode};
pub use tls_connection::TlsConnection;
pub(crate) use tls_connection::tls_error;

#[cfg(test)]
mod stream_interop;

#[cfg(test)]
mod transport_tests;
