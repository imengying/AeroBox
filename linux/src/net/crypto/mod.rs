//! Shared rustls transport, including record-preserving Vision transitions.

mod crypto_handshake;
mod crypto_tls_stream;
pub(crate) mod rustcrypto_kx;
mod tls_connection;
pub use aerobox_net_common::tls_deframer;
mod tls_reader_writer;

pub use crypto_tls_stream::{CryptoTlsStream, TlsReadMode};
pub use tls_connection::TlsConnection;
pub(crate) use tls_connection::tls_error;

pub(crate) mod ktls;
