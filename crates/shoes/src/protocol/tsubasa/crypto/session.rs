//! Established Tsubasa session state, data-plane AEAD (full 12B and `Cap312` 8B headers),
//! and RFC 6479 anti-replay filter.

use aes_gcm::{
    Aes256Gcm,
    aead::{AeadInPlace, Nonce, Tag},
};
use hkdf::Hkdf;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::protocol::tsubasa::{Error, Result};

use super::{
    CAP_312, CRYPTO_OVERHEAD, HEADER_SIZE, MAX_PATHS, NUMBER_MASK, PATH_SHIFT, PHASE_BIT,
    PacketHeader, PhaseKeys, REPLAY_BLOCK_BITS, REPLAY_RING_BLOCKS, REPLAY_WINDOW_SIZE,
    SHORT_HEADER, SHORT_NUMBERS, SHORT_OVERHEAD, TAG_SIZE, directional_keys, nonce_for_counter,
    parse_counter,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReplayVerdict {
    Accepted,
    Duplicate,
    TooOld,
}

struct ReplayWindow {
    last: u64,
    ring: [u64; REPLAY_RING_BLOCKS],
    init: bool,
    got: u64,
}

impl ReplayWindow {
    fn new() -> Self {
        Self {
            last: 0,
            ring: [0u64; REPLAY_RING_BLOCKS],
            init: false,
            got: 0,
        }
    }

    fn next(&self) -> u64 {
        if self.init { self.last + 1 } else { 0 }
    }

    fn admit(&mut self, ctr: u64) -> ReplayVerdict {
        let v = self.verdict(ctr);
        if v == ReplayVerdict::Accepted {
            self.got += 1;
        }
        v
    }

    fn verdict(&mut self, ctr: u64) -> ReplayVerdict {
        if !self.init {
            self.init = true;
            self.last = ctr;
            self.mark(ctr);
            return ReplayVerdict::Accepted;
        }
        if ctr > self.last {
            let cur = self.last / REPLAY_BLOCK_BITS;
            let next = ctr / REPLAY_BLOCK_BITS;
            let mut b = cur + 1;
            let mut cleared = 0;
            while b <= next && cleared < REPLAY_RING_BLOCKS {
                self.ring[(b as usize) % REPLAY_RING_BLOCKS] = 0;
                b += 1;
                cleared += 1;
            }
            self.last = ctr;
            self.mark(ctr);
            return ReplayVerdict::Accepted;
        }
        if self.last - ctr >= REPLAY_WINDOW_SIZE {
            return ReplayVerdict::TooOld;
        }
        let blk = &mut self.ring[((ctr / REPLAY_BLOCK_BITS) as usize) % REPLAY_RING_BLOCKS];
        let bit = 1u64 << (ctr % REPLAY_BLOCK_BITS);
        if (*blk & bit) != 0 {
            return ReplayVerdict::Duplicate;
        }
        *blk |= bit;
        ReplayVerdict::Accepted
    }

    fn mark(&mut self, ctr: u64) {
        let idx = ((ctr / REPLAY_BLOCK_BITS) as usize) % REPLAY_RING_BLOCKS;
        self.ring[idx] |= 1u64 << (ctr % REPLAY_BLOCK_BITS);
    }
}

/// Reconstructs the 56-bit packet number nearest to `next` whose low 24 bits equal `low`.
#[inline]
fn nearest(next: u64, low: u64) -> u64 {
    let mut n = (next & !(SHORT_NUMBERS - 1)) | low;
    if n + SHORT_NUMBERS / 2 < next {
        n += SHORT_NUMBERS;
    } else if n > next + SHORT_NUMBERS / 2 && n >= SHORT_NUMBERS {
        n -= SHORT_NUMBERS;
    }
    n
}

struct SessionState {
    send_num: [u64; MAX_PATHS],
    windows: [Option<Box<ReplayWindow>>; MAX_PATHS],
}

/// Established, authenticated Tsubasa session.
pub struct Session {
    id: u32,
    caps: u64,
    peer_caps: u64,
    upgraded: bool,
    keys: PhaseKeys,
    state: Mutex<SessionState>,
}

impl Session {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        psk: &[u8; 32],
        dh: &[u8; 32],
        eph_c: &[u8; 32],
        eph_s: &[u8; 32],
        sid: u32,
        initiator: bool,
        version: u8,
        mine: u64,
        peer: u64,
    ) -> Result<Self> {
        let caps = mine & peer;
        // CRITICAL: Rust Hkdf::new(salt, ikm) vs Go hkdf.Extract(ikm, salt)
        let hk = Hkdf::<Sha256>::new(Some(psk), dh);
        let mut transcript = [0u8; 65];
        transcript[..32].copy_from_slice(eph_c);
        transcript[32..64].copy_from_slice(eph_s);
        transcript[64] = version;

        let mut ctx = Vec::with_capacity(3 + transcript.len());
        ctx.extend_from_slice(b"v0|");
        ctx.extend_from_slice(&transcript);
        let keys = directional_keys(&hk, &ctx, initiator)?;

        Ok(Self {
            id: sid,
            caps,
            peer_caps: peer,
            upgraded: false,
            keys,
            state: Mutex::new(SessionState {
                send_num: [0; MAX_PATHS],
                windows: [const { None }; MAX_PATHS],
            }),
        })
    }

    /// Derives a 1-RTT post-quantum upgraded session directly from X25519 + ML-KEM-768 secrets.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new_hybrid(
        psk: &[u8; 32],
        dh: &[u8; 32],
        eph_c: &[u8; 32],
        eph_s: &[u8; 32],
        sid: u32,
        initiator: bool,
        version: u8,
        mine: u64,
        peer: u64,
        shared: &[u8],
        pq_transcript: &[u8],
    ) -> Result<Self> {
        let caps = mine & peer;
        let hk0 = Hkdf::<Sha256>::new(Some(psk), dh);
        let mut transcript = [0u8; 65];
        transcript[..32].copy_from_slice(eph_c);
        transcript[32..64].copy_from_slice(eph_s);
        transcript[64] = version;

        let mut chain_info = Vec::with_capacity(17 + 65 + 8);
        chain_info.extend_from_slice(b"tsubasa chain v1|");
        chain_info.extend_from_slice(&transcript);
        chain_info.extend_from_slice(&caps.to_le_bytes());
        let mut chain = Zeroizing::new([0u8; 32]);
        hk0.expand(&chain_info, chain.as_mut())
            .map_err(|_| Error::Crypto)?;

        let hk1 = Hkdf::<Sha256>::new(Some(chain.as_ref()), shared);
        let h: [u8; 32] = Sha256::digest(pq_transcript).into();
        let mut ctx = Vec::with_capacity(6 + 32);
        ctx.extend_from_slice(b"pq v1|");
        ctx.extend_from_slice(&h);
        let keys = directional_keys(&hk1, &ctx, initiator)?;

        Ok(Self {
            id: sid,
            caps,
            peer_caps: peer,
            upgraded: true,
            keys,
            state: Mutex::new(SessionState {
                send_num: [0; MAX_PATHS],
                windows: [const { None }; MAX_PATHS],
            }),
        })
    }

    pub fn id(&self) -> u32 {
        self.id
    }

    pub fn has(&self, cap: u64) -> bool {
        (self.caps & cap) == cap
    }

    pub fn peer_announced(&self, cap: u64) -> bool {
        (self.peer_caps & cap) == cap
    }

    /// Reports whether this session uses `Cap312` 8-byte short data packet headers.
    pub fn short(&self) -> bool {
        self.has(CAP_312)
    }

    /// Number of packets sealed so far on `path`.
    pub fn sealed_count(&self, path: u8) -> u64 {
        if (path as usize) >= MAX_PATHS {
            return 0;
        }
        self.state.lock().send_num[path as usize]
    }

    /// Reconstructs the full counter for a sent packet on `path` from its low 24 bits (`CapBrief`).
    pub fn sent_counter(&self, path: u8, low24: u32) -> Option<u64> {
        if (path as usize) >= MAX_PATHS {
            return None;
        }
        let next = self.state.lock().send_num[path as usize];
        if next == 0 {
            return None;
        }
        let num = nearest(next - 1, (low24 as u64) & (SHORT_NUMBERS - 1));
        if num >= next {
            return None;
        }
        let ph = if self.upgraded { PHASE_BIT } else { 0 };
        Some(ph | ((path as u64) << PATH_SHIFT) | num)
    }

    #[cfg(test)]
    pub fn header_size(&self) -> usize {
        if self.short() {
            SHORT_HEADER
        } else {
            HEADER_SIZE
        }
    }

    pub fn overhead(&self) -> usize {
        if self.short() {
            SHORT_OVERHEAD
        } else {
            CRYPTO_OVERHEAD
        }
    }

    #[cfg(test)]
    pub fn upgraded(&self) -> bool {
        self.upgraded
    }

    /// Seals an inner frame on path 0 under the session's keys.
    #[cfg(test)]
    pub fn seal(&self, frame: &[u8]) -> Vec<u8> {
        self.seal_path_with_ctr(0, frame).0
    }

    /// Seals an inner frame on `path` (`0..MAX_PATHS`) under the session's keys.
    #[cfg(test)]
    pub fn seal_path(&self, path: u8, frame: &[u8]) -> Vec<u8> {
        self.seal_path_with_ctr(path, frame).0
    }

    /// Seals an inner frame on `path`, returning both the sealed packet and full 64-bit counter.
    pub fn seal_path_with_ctr(&self, path: u8, frame: &[u8]) -> (Vec<u8>, u64) {
        assert!((path as usize) < MAX_PATHS, "tsubasa: path out of range");
        let short = self.short();
        let hdr_len = if short { SHORT_HEADER } else { HEADER_SIZE };
        let num = {
            let mut st = self.state.lock();
            let n = st.send_num[path as usize];
            assert!(n <= NUMBER_MASK, "tsubasa: packet numbers exhausted");
            st.send_num[path as usize] = n + 1;
            n
        };
        let ph = u64::from(self.upgraded);
        let ctr = (ph << 63) | ((path as u64) << PATH_SHIFT) | num;
        let ctr_be = ctr.to_be_bytes();

        let mut out = Vec::with_capacity(hdr_len + frame.len() + TAG_SIZE);
        out.extend_from_slice(&self.id.to_be_bytes());
        if short {
            out.push(ctr_be[0]);
            out.extend_from_slice(&ctr_be[5..8]);
        } else {
            out.extend_from_slice(&ctr_be);
        }
        out.extend_from_slice(frame);

        let nonce = nonce_for_counter(ctr);
        let (aad, payload) = out.split_at_mut(hdr_len);
        let tag = self
            .keys
            .send
            .encrypt_in_place_detached(Nonce::<Aes256Gcm>::from_slice(&nonce), aad, payload)
            .expect("AES-256-GCM encrypt");
        out.extend_from_slice(tag.as_slice());
        (out, ctr)
    }

    /// Authenticates and decrypts a wire data packet, enforcing RFC 6479 replay protection.
    pub fn open_packet(&self, wire: &[u8]) -> Result<(Vec<u8>, PacketHeader)> {
        let short = self.short();
        let hdr_len = if short { SHORT_HEADER } else { HEADER_SIZE };
        if wire.len() < hdr_len + TAG_SIZE {
            return Err(Error::ShortPacket);
        }
        let id = u32::from_be_bytes([wire[0], wire[1], wire[2], wire[3]]);
        if id != self.id {
            return Err(Error::WrongSession);
        }

        let (ctr, hdr) = if short {
            let first = wire[4];
            let upgraded = (first & 0x80) != 0;
            let path = first & 0x7f;
            if upgraded != self.upgraded || (path as usize) >= MAX_PATHS {
                return Err(Error::AuthFailed);
            }
            let next = {
                let st = self.state.lock();
                st.windows[path as usize]
                    .as_deref()
                    .map_or(0, ReplayWindow::next)
            };
            let low24 = ((wire[5] as u64) << 16) | ((wire[6] as u64) << 8) | (wire[7] as u64);
            let number = nearest(next, low24);
            let ctr = (u64::from(upgraded) << 63) | ((path as u64) << PATH_SHIFT) | number;
            (ctr, parse_counter(ctr))
        } else {
            let ctr = u64::from_be_bytes(wire[4..12].try_into().unwrap());
            let hdr = parse_counter(ctr);
            if hdr.upgraded != self.upgraded || (hdr.path as usize) >= MAX_PATHS {
                return Err(Error::AuthFailed);
            }
            (ctr, hdr)
        };

        let split = wire.len() - TAG_SIZE;
        let mut pt = wire[hdr_len..split].to_vec();
        let tag = Tag::<Aes256Gcm>::from_slice(&wire[split..]);
        let nonce = nonce_for_counter(ctr);

        self.keys
            .recv
            .decrypt_in_place_detached(
                Nonce::<Aes256Gcm>::from_slice(&nonce),
                &wire[..hdr_len],
                &mut pt,
                tag,
            )
            .map_err(|_| Error::AuthFailed)?;

        let mut st = self.state.lock();
        let win =
            st.windows[hdr.path as usize].get_or_insert_with(|| Box::new(ReplayWindow::new()));
        match win.admit(hdr.number) {
            ReplayVerdict::Accepted => Ok((pt, hdr)),
            ReplayVerdict::Duplicate => Err(Error::Replay),
            ReplayVerdict::TooOld => Err(Error::ReplayTooOld),
        }
    }
}
