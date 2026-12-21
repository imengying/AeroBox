//! Outer AES-256-CTR obfuscation layer (constant 17-byte overhead).
//!
//! Wire layout:
//! `[prefix: 5B][nonce: 12B][body = inner XOR AES-256-CTR(key, nonce || 0x00000000)]`
//!
//! Receiver is always mode-agnostic (ignores `prefix[0..5]`).

use std::sync::atomic::{AtomicU8, Ordering};

use aes::Aes256;
use ctr::cipher::{KeyIvInit, StreamCipher};
use sha2::{Digest, Sha256};

use crate::{Error, Result};

type Aes256Ctr = ctr::Ctr32BE<Aes256>;

/// Constant overhead of the outer obfuscation layer (`5` prefix + `12` nonce).
pub const OBFS_OVERHEAD: usize = 17;
const PREFIX_LEN: usize = 5;
const NONCE_LEN: usize = 12;

/// Decorative 5-byte prefix mode for obfuscated UDP datagrams.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum ObfsMode {
    /// 5 uniformly random bytes (no fixed prefix anywhere).
    Plain = 0,
    /// Fake TLS 1.2 application-data record header (`0x17 0x03 0x03 <len16>`).
    #[default]
    Tls = 1,
}

impl ObfsMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Plain => "plain",
            Self::Tls => "tls",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "plain" | "none" => Some(Self::Plain),
            "tls" | "" => Some(Self::Tls),
            _ => None,
        }
    }
}

/// PSK-keyed AES-256-CTR datagram obfuscator.
pub struct Obfuscator {
    key: [u8; 32],
    mode: AtomicU8,
}

impl Drop for Obfuscator {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.key.zeroize();
    }
}

impl Obfuscator {
    /// Derives the AES-256 obfuscation key from the 32-byte PSK.
    pub fn new(psk: &[u8; 32], mode: ObfsMode) -> Self {
        let mut h = Sha256::new();
        h.update(b"tsubasa-obfs-v1\x00");
        h.update(psk);
        let key: [u8; 32] = h.finalize().into();
        Self {
            key,
            mode: AtomicU8::new(mode as u8),
        }
    }

    pub fn mode(&self) -> ObfsMode {
        match self.mode.load(Ordering::Relaxed) {
            0 => ObfsMode::Plain,
            _ => ObfsMode::Tls,
        }
    }

    pub fn set_mode(&self, mode: ObfsMode) {
        self.mode.store(mode as u8, Ordering::Relaxed);
    }

    /// Wraps an inner wire datagram into an obfuscated datagram (`17 + pkt.len()` bytes).
    pub fn wrap(&self, pkt: &[u8]) -> Result<Vec<u8>> {
        let mut out = vec![0u8; OBFS_OVERHEAD + pkt.len()];
        match self.mode() {
            ObfsMode::Tls => {
                let rlen = (NONCE_LEN + pkt.len()) as u16;
                out[0] = 0x17;
                out[1] = 0x03;
                out[2] = 0x03;
                out[3..5].copy_from_slice(&rlen.to_be_bytes());
                getrandom::fill(&mut out[PREFIX_LEN..OBFS_OVERHEAD])
                    .map_err(|_| Error::RandomFailed)?;
            }
            ObfsMode::Plain => {
                getrandom::fill(&mut out[..OBFS_OVERHEAD]).map_err(|_| Error::RandomFailed)?;
            }
        }
        let mut iv = [0u8; 16];
        iv[..NONCE_LEN].copy_from_slice(&out[PREFIX_LEN..OBFS_OVERHEAD]);
        out[OBFS_OVERHEAD..].copy_from_slice(pkt);
        let mut cipher = Aes256Ctr::new(&self.key.into(), &iv.into());
        cipher.apply_keystream(&mut out[OBFS_OVERHEAD..]);
        Ok(out)
    }

    /// Unwraps an obfuscated datagram regardless of the sender's prefix mode.
    pub fn unwrap(&self, pkt: &[u8]) -> Result<Vec<u8>> {
        if pkt.len() < OBFS_OVERHEAD {
            return Err(Error::ShortPacket);
        }
        let mut iv = [0u8; 16];
        iv[..NONCE_LEN].copy_from_slice(&pkt[PREFIX_LEN..OBFS_OVERHEAD]);
        let mut out = pkt[OBFS_OVERHEAD..].to_vec();
        let mut cipher = Aes256Ctr::new(&self.key.into(), &iv.into());
        cipher.apply_keystream(&mut out);
        Ok(out)
    }

    /// Un-obfuscates only the first 4 bytes of the inner datagram (the session ID
    /// or `0` for handshake-init) for fast multi-user server demultiplexing.
    pub fn peek_sid(&self, pkt: &[u8]) -> Option<u32> {
        if pkt.len() < OBFS_OVERHEAD + 4 {
            return None;
        }
        let mut iv = [0u8; 16];
        iv[..NONCE_LEN].copy_from_slice(&pkt[PREFIX_LEN..OBFS_OVERHEAD]);
        let mut sid = [0u8; 4];
        sid.copy_from_slice(&pkt[OBFS_OVERHEAD..OBFS_OVERHEAD + 4]);
        let mut cipher = Aes256Ctr::new(&self.key.into(), &iv.into());
        cipher.apply_keystream(&mut sid);
        Some(u32::from_be_bytes(sid))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn obfs_roundtrip_both_modes_and_peek_sid() {
        let psk = [0x42u8; 32];
        let obf_tls = Obfuscator::new(&psk, ObfsMode::Tls);
        let obf_plain = Obfuscator::new(&psk, ObfsMode::Plain);

        let mut inner = vec![0xDE, 0xAD, 0xBE, 0xEF];
        inner.extend_from_slice(b"hello tsubasa wire");

        let wrapped_tls = obf_tls.wrap(&inner).unwrap();
        assert_eq!(wrapped_tls.len(), inner.len() + OBFS_OVERHEAD);
        assert_eq!(&wrapped_tls[..3], &[0x17, 0x03, 0x03]);
        assert_eq!(
            u16::from_be_bytes([wrapped_tls[3], wrapped_tls[4]]) as usize,
            12 + inner.len()
        );
        assert_eq!(obf_plain.peek_sid(&wrapped_tls), Some(0xDEAD_BEEF));
        assert_eq!(obf_plain.unwrap(&wrapped_tls).unwrap(), inner);

        let wrapped_plain = obf_plain.wrap(&inner).unwrap();
        assert_eq!(obf_tls.peek_sid(&wrapped_plain), Some(0xDEAD_BEEF));
        assert_eq!(obf_tls.unwrap(&wrapped_plain).unwrap(), inner);
    }
}
