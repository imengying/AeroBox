//! Outer UDP datagram obfuscation (`PROTOCOL.md` §7 & §7.1):
//!
//! Full form (handshake & pre-312):
//!   `[prefix:5][nonce:12][pkt XOR AES-256-CTR(key, nonce || 0u32)]` (+17B)
//!
//! Short form (`Cap312` data packets, `PROTOCOL.md` §7.1):
//!   `[optional TLS record hdr:5][header(8) XOR AES-256(key, sealed[0..12] || 0u32)[..8]][sealed]`
//!   (+5B in `ObfsMode::Tls`, +0B in `ObfsMode::Plain`).

use aes::Aes256;
use aes::cipher::{BlockEncrypt, KeyInit as BlockKeyInit, generic_array::GenericArray};
use ctr::cipher::{KeyIvInit, StreamCipher};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::crypto::SHORT_HEADER;
use crate::{Error, Result};

type Aes256Ctr = ctr::Ctr32BE<Aes256>;

/// Constant overhead of the full outer obfuscation layer (`5` prefix + `12` nonce).
pub const OBFS_OVERHEAD: usize = 17;
/// Overhead of `Cap312` short obfuscation when using `ObfsMode::Tls`.
pub const OBFS_SHORT_TLS_OVERHEAD: usize = PREFIX_LEN;

const PREFIX_LEN: usize = 5;
const NONCE_LEN: usize = 12;
const LEAST_SHORT: usize = SHORT_HEADER + 16;

/// Decorative 5-byte prefix mode for obfuscated UDP datagrams.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum ObfsMode {
    /// Random prefix (full) or no prefix (`Cap312` short).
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

/// Reports whether `raw` begins with a matching 5-byte TLS 1.2 application-data record header.
#[inline]
pub fn has_tls_record_prefix(raw: &[u8]) -> bool {
    raw.len() > PREFIX_LEN
        && raw[0] == 0x17
        && raw[1] == 0x03
        && raw[2] == 0x03
        && (u16::from_be_bytes([raw[3], raw[4]]) as usize) == raw.len() - PREFIX_LEN
}

#[inline]
fn behind(raw: &[u8]) -> &[u8] {
    if has_tls_record_prefix(raw) {
        &raw[PREFIX_LEN..]
    } else {
        raw
    }
}

/// PSK-keyed AES-256 obfuscator supporting both full (§7) and `Cap312` short (§7.1) wire forms.
pub struct Obfuscator {
    key: [u8; 32],
    block: Aes256,
    mode: ObfsMode,
}

impl Drop for Obfuscator {
    fn drop(&mut self) {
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
        let block = Aes256::new_from_slice(&key).expect("32-byte AES-256 key");
        Self { key, block, mode }
    }

    pub fn with_mode(&self, mode: ObfsMode) -> Self {
        let block = Aes256::new_from_slice(&self.key).expect("32-byte AES-256 key");
        Self {
            key: self.key,
            block,
            mode,
        }
    }

    pub fn short_overhead(&self) -> usize {
        match self.mode {
            ObfsMode::Tls => OBFS_SHORT_TLS_OVERHEAD,
            ObfsMode::Plain => 0,
        }
    }

    /// Wraps an inner wire datagram into a full obfuscated datagram (`17 + pkt.len()` bytes).
    pub fn wrap(&self, pkt: &[u8]) -> Result<Vec<u8>> {
        let mut out = vec![0u8; OBFS_OVERHEAD + pkt.len()];
        match self.mode {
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

    /// Unwraps a full obfuscated datagram regardless of the sender's prefix mode.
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

    /// Peeks the 32-bit session ID (or `0` for Handshake-Init) of a full obfuscated datagram.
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

    #[inline]
    fn short_mask(&self, sealed_prefix: &[u8]) -> [u8; SHORT_HEADER] {
        let mut blk = [0u8; 16];
        blk[..NONCE_LEN].copy_from_slice(&sealed_prefix[..NONCE_LEN]);
        self.block
            .encrypt_block(GenericArray::from_mut_slice(&mut blk));
        let mut out = [0u8; SHORT_HEADER];
        out.copy_from_slice(&blk[..SHORT_HEADER]);
        out
    }

    /// Wraps a `Cap312` short-header data packet (`len >= 24`) per `PROTOCOL.md` §7.1.
    pub fn wrap_short(&self, pkt: &[u8]) -> Result<Vec<u8>> {
        if pkt.len() < LEAST_SHORT {
            return Err(Error::ShortPacket);
        }
        let mask = self.short_mask(&pkt[SHORT_HEADER..SHORT_HEADER + NONCE_LEN]);
        let pre = self.short_overhead();
        let mut out = Vec::with_capacity(pre + pkt.len());
        if pre == PREFIX_LEN {
            let rlen = pkt.len() as u16;
            out.extend_from_slice(&[0x17, 0x03, 0x03]);
            out.extend_from_slice(&rlen.to_be_bytes());
        }
        out.extend_from_slice(pkt);
        for i in 0..SHORT_HEADER {
            out[pre + i] ^= mask[i];
        }
        Ok(out)
    }

    /// Unwraps a `Cap312` short-header obfuscated datagram regardless of prefix mode.
    pub fn unwrap_short(&self, raw: &[u8]) -> Result<Vec<u8>> {
        let body = behind(raw);
        if body.len() < LEAST_SHORT {
            return Err(Error::ShortPacket);
        }
        let mask = self.short_mask(&body[SHORT_HEADER..SHORT_HEADER + NONCE_LEN]);
        let mut out = body.to_vec();
        for i in 0..SHORT_HEADER {
            out[i] ^= mask[i];
        }
        Ok(out)
    }

    /// Peeks the 32-bit session ID of a `Cap312` short-header obfuscated datagram.
    pub fn peek_sid_short(&self, raw: &[u8]) -> Option<u32> {
        let body = behind(raw);
        if body.len() < LEAST_SHORT {
            return None;
        }
        let mask = self.short_mask(&body[SHORT_HEADER..SHORT_HEADER + NONCE_LEN]);
        let sid = [
            body[0] ^ mask[0],
            body[1] ^ mask[1],
            body[2] ^ mask[2],
            body[3] ^ mask[3],
        ];
        Some(u32::from_be_bytes(sid))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn obfs_roundtrip_full_and_short_both_modes() {
        let psk = [0x42u8; 32];
        let obf_tls = Obfuscator::new(&psk, ObfsMode::Tls);
        let obf_plain = Obfuscator::new(&psk, ObfsMode::Plain);

        let mut inner = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x80, 0x00, 0x00, 0x07];
        inner.extend_from_slice(&[0x5Au8; 24]);

        let wrapped_tls = obf_tls.wrap(&inner).unwrap();
        assert_eq!(wrapped_tls.len(), inner.len() + OBFS_OVERHEAD);
        assert!(has_tls_record_prefix(&wrapped_tls));
        assert_eq!(obf_plain.peek_sid(&wrapped_tls), Some(0xDEAD_BEEF));
        assert_eq!(obf_plain.unwrap(&wrapped_tls).unwrap(), inner);

        let wrapped_plain = obf_plain.wrap(&inner).unwrap();
        assert_eq!(obf_tls.peek_sid(&wrapped_plain), Some(0xDEAD_BEEF));
        assert_eq!(obf_tls.unwrap(&wrapped_plain).unwrap(), inner);

        let short_tls = obf_tls.wrap_short(&inner).unwrap();
        assert_eq!(short_tls.len(), inner.len() + OBFS_SHORT_TLS_OVERHEAD);
        assert!(has_tls_record_prefix(&short_tls));
        assert_eq!(&short_tls[5 + SHORT_HEADER..], &inner[SHORT_HEADER..]);
        assert_eq!(obf_plain.peek_sid_short(&short_tls), Some(0xDEAD_BEEF));
        assert_eq!(obf_plain.unwrap_short(&short_tls).unwrap(), inner);

        let short_plain = obf_plain.wrap_short(&inner).unwrap();
        assert_eq!(short_plain.len(), inner.len());
        assert_eq!(&short_plain[SHORT_HEADER..], &inner[SHORT_HEADER..]);
        assert_eq!(obf_tls.peek_sid_short(&short_plain), Some(0xDEAD_BEEF));
        assert_eq!(obf_tls.unwrap_short(&short_plain).unwrap(), inner);
    }
}
