//! Established Tsubasa session state, data-plane AEAD, RFC 6479 replay filter, and phase-1 PQ upgrade.

use aes_gcm::{
    Aes256Gcm,
    aead::{AeadInPlace, Nonce, Tag},
};
use hkdf::Hkdf;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{Error, Result};

use super::{
    CAP_PQ, MAX_PATHS, NUMBER_MASK, PATH_SHIFT, PacketHeader, PhaseKeys, REPLAY_BLOCK_BITS,
    REPLAY_RING_BLOCKS, REPLAY_WINDOW_SIZE, TAG_SIZE, directional_keys, nonce_for_counter,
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

struct SessionState {
    phase: [Option<PhaseKeys>; 2],
    send_num: [[u64; MAX_PATHS]; 2],
    windows: [[Option<Box<ReplayWindow>>; MAX_PATHS]; 2],
    upgraded: bool,
    chain: Option<Zeroizing<[u8; 32]>>,
}

/// Established, authenticated Tsubasa session supporting phase-0 and phase-1 (PQ) keys.
pub struct Session {
    id: u32,
    initiator: bool,
    caps: u64,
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
        let phase0 = directional_keys(&hk, &ctx, initiator)?;

        let chain = if (caps & CAP_PQ) != 0 {
            let mut chain_info = Vec::with_capacity(17 + 65 + 8);
            chain_info.extend_from_slice(b"tsubasa chain v1|");
            chain_info.extend_from_slice(&transcript);
            chain_info.extend_from_slice(&caps.to_le_bytes());
            let mut c = Zeroizing::new([0u8; 32]);
            hk.expand(&chain_info, c.as_mut())
                .map_err(|_| Error::Crypto)?;
            Some(c)
        } else {
            None
        };

        Ok(Self {
            id: sid,
            initiator,
            caps,
            state: Mutex::new(SessionState {
                phase: [Some(phase0), None],
                send_num: [[0; MAX_PATHS]; 2],
                windows: [const { [const { None }; MAX_PATHS] }; 2],
                upgraded: false,
                chain,
            }),
        })
    }

    pub fn id(&self) -> u32 {
        self.id
    }

    pub fn has(&self, cap: u64) -> bool {
        (self.caps & cap) == cap
    }

    pub fn upgraded(&self) -> bool {
        self.state.lock().upgraded
    }

    pub(super) fn drop_phase0_keys(&self) {
        self.state.lock().phase[0] = None;
    }

    /// Upgrades the session to phase-1 post-quantum keys using `shared` (32B ML-KEM
    /// shared secret) and `transcript` (`ek[1184] || ct[1088]`).
    pub fn upgrade(&self, shared: &[u8], transcript: &[u8]) -> Result<()> {
        let mut st = self.state.lock();
        let Some(chain) = st.chain.take() else {
            return Err(Error::NoUpgrade);
        };
        // CRITICAL: salt = chain, ikm = shared
        let hk = Hkdf::<Sha256>::new(Some(chain.as_ref()), shared);
        let h: [u8; 32] = Sha256::digest(transcript).into();
        let mut ctx = Vec::with_capacity(6 + 32);
        ctx.extend_from_slice(b"pq v1|");
        ctx.extend_from_slice(&h);
        let phase1 = directional_keys(&hk, &ctx, self.initiator)?;
        st.phase[1] = Some(phase1);
        st.upgraded = true;
        Ok(())
    }

    /// Seals an inner frame on path 0 under the session's current keys.
    pub fn seal(&self, frame: &[u8]) -> Vec<u8> {
        self.seal_inner(0, false, frame)
    }

    /// Seals an inner frame on `path` (`0..MAX_PATHS`) under the current keys.
    pub fn seal_path(&self, path: u8, frame: &[u8]) -> Vec<u8> {
        self.seal_inner(path, false, frame)
    }

    /// Seals an inner frame on path 0 under phase-0 keys (used for PQ KEM exchange).
    pub fn seal_initial(&self, frame: &[u8]) -> Vec<u8> {
        self.seal_inner(0, true, frame)
    }

    fn seal_inner(&self, path: u8, initial: bool, frame: &[u8]) -> Vec<u8> {
        assert!((path as usize) < MAX_PATHS, "tsubasa: path out of range");
        let mut st = self.state.lock();
        let ph = usize::from(st.upgraded && !initial);
        let num = st.send_num[ph][path as usize];
        assert!(num <= NUMBER_MASK, "tsubasa: packet numbers exhausted");
        st.send_num[ph][path as usize] = num + 1;
        let ctr = ((ph as u64) << 63) | ((path as u64) << PATH_SHIFT) | num;

        let mut out = Vec::with_capacity(12 + frame.len() + TAG_SIZE);
        out.extend_from_slice(&self.id.to_be_bytes());
        out.extend_from_slice(&ctr.to_be_bytes());
        out.extend_from_slice(frame);

        let cipher = &st.phase[ph]
            .as_ref()
            .expect("tsubasa: missing phase keys")
            .send;
        let nonce = nonce_for_counter(ctr);
        let (aad, payload) = out.split_at_mut(12);
        let tag = cipher
            .encrypt_in_place_detached(Nonce::<Aes256Gcm>::from_slice(&nonce), aad, payload)
            .expect("AES-256-GCM encrypt");
        out.extend_from_slice(tag.as_slice());
        out
    }

    /// Authenticates and decrypts a wire data packet, enforcing RFC 6479 replay protection.
    pub fn open_packet(&self, wire: &[u8]) -> Result<(Vec<u8>, PacketHeader)> {
        if wire.len() < 12 + TAG_SIZE {
            return Err(Error::ShortPacket);
        }
        let id = u32::from_be_bytes([wire[0], wire[1], wire[2], wire[3]]);
        if id != self.id {
            return Err(Error::WrongSession);
        }
        let ctr = u64::from_be_bytes(wire[4..12].try_into().unwrap());
        let hdr = parse_counter(ctr);
        if (hdr.path as usize) >= MAX_PATHS {
            return Err(Error::AuthFailed);
        }
        let ph = usize::from(hdr.upgraded);

        let split = wire.len() - TAG_SIZE;
        let mut pt = wire[12..split].to_vec();
        let tag = Tag::<Aes256Gcm>::from_slice(&wire[split..]);
        let nonce = nonce_for_counter(ctr);

        let mut st = self.state.lock();
        let Some(keys) = st.phase[ph].as_ref() else {
            return Err(Error::AuthFailed);
        };
        keys.recv
            .decrypt_in_place_detached(
                Nonce::<Aes256Gcm>::from_slice(&nonce),
                &wire[..12],
                &mut pt,
                tag,
            )
            .map_err(|_| Error::AuthFailed)?;

        let win =
            st.windows[ph][hdr.path as usize].get_or_insert_with(|| Box::new(ReplayWindow::new()));
        match win.admit(hdr.number) {
            ReplayVerdict::Accepted => Ok((pt, hdr)),
            ReplayVerdict::Duplicate => Err(Error::Replay),
            ReplayVerdict::TooOld => Err(Error::ReplayTooOld),
        }
    }
}
