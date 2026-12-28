//! Section 8 QUIC look: 1-RTT hybrid ML-KEM-768 + X25519 handshake carried in
//! RFC 9001 QUIC v1 Initial/Handshake packets with a Chrome-shaped TLS 1.3
//! ClientHello, QUIC short-header + 0-RTT early data packet framing (`Cap312` & `CapBack`),
//! and server-side HTTP/3 active-probe fallback with RFC 9000 §8.1 anti-amplification.

mod handshake;
mod quic;
mod tls;

use std::time::Duration;

use aes::Aes128;
use aes::cipher::{BlockEncrypt, generic_array::GenericArray};
use hkdf::Hkdf;
use sha2::Sha256;

use crate::crypto::{HEADER_SIZE, HYBRID_KEM_CIPHER_SIZE, HYBRID_KEM_KEY_SIZE};
use crate::{Error, Result};

pub use handshake::{AcceptOutcome, QuicAcceptor, QuicClientHandshake};
pub use quic::{QuicDataShaper, is_quic_long_header, parse_long_header_cids};

/// Outer wire mode for Tsubasa UDP tunnels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LookMode {
    /// Standard Tsubasa wire (bare or Section 7 AES-256 obfuscation).
    #[default]
    None,
    /// Section 8 QUIC look (Chrome HTTP/3 Initial + 1-RTT hybrid PQ + QUIC short headers).
    Quic,
}

impl LookMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "",
            Self::Quic => "quic",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "none" => Some(Self::None),
            "quic" => Some(Self::Quic),
            _ => None,
        }
    }
}

/// Default handshake datagram size matching Chrome's QUIC Initial flight.
pub const DEFAULT_HANDSHAKE_DATAGRAM: usize = 1250;
/// Overhead added to a client-to-server data packet (`first[1] + cid[8]`).
pub const DATA_OVERHEAD_CLIENT: usize = 1 + CONN_ID_LEN;
/// Overhead added to a server-to-client data packet (`first[1]`).
pub const DATA_OVERHEAD_SERVER: usize = 1;
/// Extra overhead of a 0-RTT early packet over a regular client short-header data packet.
pub const EARLY_OVERHEAD: usize = EARLY_HEADER - DATA_OVERHEAD_CLIENT;

pub(super) const CONN_ID_LEN: usize = 8;
pub(super) const EARLY_HEADER: usize = 1 + 4 + 1 + CONN_ID_LEN + 1 + 2; // 17
pub(super) const SHORT_HDR_INNER: usize = HEADER_SIZE; // 12
pub(super) const SHORT_SAMPLE: usize = 16;
pub(super) const ECH_NONCE_LEN: usize = 12;
pub(super) const ECH_PAYLOAD_LENS: [usize; 4] = [144, 176, 208, 240];
pub(super) const HELLO_TAIL: usize = 64;
pub(super) const MAX_HELD_INITIALS: usize = 8;
pub(super) const MAX_HELD_HANDSHAKES: usize = 16;
pub(super) const MAX_HELLO: usize = 8 << 10;

pub(super) const GROUP_X25519: u16 = 0x001d;
pub(super) const GROUP_X25519_MLKEM768: u16 = 0x11ec;
pub(super) const HYBRID_CLIENT_SHARE_LEN: usize = HYBRID_KEM_KEY_SIZE + 32; // 1216
pub(super) const HYBRID_SERVER_SHARE_LEN: usize = HYBRID_KEM_CIPHER_SIZE + 32; // 1120
pub(super) const X25519_SHARE_LEN: usize = 32;

pub(super) const EXT_PRE_SHARED_KEY: u16 = 0x0029;
pub(super) const EXT_EARLY_DATA: u16 = 0x002a;

pub(super) const OFFERED_CIPHER_SUITES: [u16; 3] = [0x1301, 0x1302, 0x1303];

// RFC 9001 Section 5.2 QUIC v1 Initial salt.
pub(super) const QUIC_V1_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

// RFC 8446 Section 4.1.3 HelloRetryRequest sentinel random.
pub(super) const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

pub(super) const ACCEPTOR_TTL: Duration = Duration::from_secs(15);
pub(super) const ACCEPTOR_MAX_ENTRIES: usize = 1024;
pub(super) const ACCEPTOR_MAX_REJECTED: usize = 512;

pub(super) fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|_| Error::RandomFailed)?;
    Ok(b)
}

pub(super) fn aes128_encrypt_block(cipher: &Aes128, block: &[u8; 16]) -> [u8; 16] {
    let mut out = *block;
    cipher.encrypt_block(GenericArray::from_mut_slice(&mut out));
    out
}

pub(super) fn hkdf_expand_label(prk: &[u8; 32], label: &[u8], out: &mut [u8]) {
    let hk = Hkdf::<Sha256>::from_prk(prk).expect("32-byte PRK");
    let mut info = Vec::with_capacity(2 + 1 + 6 + label.len() + 1);
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0);
    hk.expand(&info, out).expect("HKDF-Expand-Label");
}
