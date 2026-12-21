//! Platform-independent network parsing and checksums used by both cores.
pub mod buf_reader;
pub mod crc32;
pub mod domain;
pub mod fnv1a;
pub mod ssrf;
pub mod tls_deframer;
