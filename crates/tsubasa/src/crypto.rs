//! Tsubasa cryptographic handshake, key schedule, data-plane AEAD, and RFC 6479
//! anti-replay filter.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::{
    Aes256Gcm, KeyInit,
    aead::{AeadInPlace, Nonce, Tag},
};
use hkdf::Hkdf;
use ml_kem::{
    MlKem768,
    kem::{Decapsulate, KeyExport, TryKeyInit},
};
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::{Error, Result};

/// Wire overhead added by a data packet: `sid(4) + counter(8) + GCM tag(16)`.
pub const CRYPTO_OVERHEAD: usize = 28;
/// Minimum handshake datagram length.
pub const HS_PAD_TO: usize = 128;
/// Maximum handshake datagram length.
pub const HS_MAX: usize = 280;
/// Pre-shared key length in bytes.
pub const PSK_SIZE: usize = 32;

const PUB_SIZE: usize = 32;
const NONCE_SIZE: usize = 12;
const TAG_SIZE: usize = 16;
const MAX_SKEW_SECS: i64 = 120;

const HS_INIT_HEAD: usize = 4 + PUB_SIZE + NONCE_SIZE; // 48
const HS_RESP_HEAD: usize = PUB_SIZE + NONCE_SIZE; // 44
const HS_INIT_MIN: usize = HS_INIT_HEAD + 8 + TAG_SIZE; // 72
const HS_RESP_MIN: usize = HS_RESP_HEAD + 8 + 4 + TAG_SIZE; // 72

pub const VERSION: u8 = 1;
pub const MIN_VERSION: u8 = 1;

/// Capability flags bitmask (encoded as LE64 on the wire).
pub const CAP_PQ: u64 = 1 << 0;
pub const CAP_STREAM: u64 = 1 << 3;
pub const CAP_DATAGRAM: u64 = 1 << 4;
pub const CAP_CARRY: u64 = 1 << 5;
/// Default capabilities announced by AeroBox client & server (`0x19`).
pub const CAPABILITIES_DEFAULT: u64 = CAP_PQ | CAP_STREAM | CAP_DATAGRAM;

const FIELD_END: u8 = 0;
const FIELD_VERSIONS: u8 = 1;
const FIELD_CAPS: u8 = 2;
const FIELD_PATH: u8 = 3;

/// Size of an ML-KEM-768 encapsulation key in bytes.
pub const HYBRID_KEM_KEY_SIZE: usize = 1184;
/// Size of an ML-KEM-768 ciphertext in bytes.
pub const HYBRID_KEM_CIPHER_SIZE: usize = 1088;
/// Minimum sealed length of a hybrid init payload (`ts(8) + fields(16) + tag(16)`).
pub const HYBRID_INIT_MIN: usize = 8 + 16 + TAG_SIZE;
/// Minimum sealed length of a hybrid reply payload (`ts(8) + sid(4) + fields(16) + tag(16)`).
pub const HYBRID_REPLY_MIN: usize = 8 + 4 + 16 + TAG_SIZE;
const HYBRID_LABEL: &[u8] = b"tsubasa-hybrid-v1|";

const PHASE_BIT: u64 = 1u64 << 63;
const PATH_SHIFT: u32 = 56;
const NUMBER_MASK: u64 = (1u64 << PATH_SHIFT) - 1;

/// Maximum number of concurrent paths per session.
pub const MAX_PATHS: usize = 16;

// RFC 6479 replay window: 127 * 64 = 8128 packet numbers per (phase, path).
const REPLAY_BLOCK_BITS: u64 = 64;
const REPLAY_RING_BLOCKS: usize = 128;
const REPLAY_WINDOW_SIZE: u64 = (REPLAY_RING_BLOCKS as u64 - 1) * REPLAY_BLOCK_BITS;

/// Parsed fields of a data packet's 8-byte counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketHeader {
    pub path: u8,
    pub upgraded: bool,
    pub number: u64,
    pub raw_counter: u64,
}

pub fn parse_counter(ctr: u64) -> PacketHeader {
    PacketHeader {
        path: ((ctr >> PATH_SHIFT) & 0x7f) as u8,
        upgraded: (ctr & PHASE_BIT) != 0,
        number: ctr & NUMBER_MASK,
        raw_counter: ctr,
    }
}

/// Reports whether a wire packet has `sid == 0` (Handshake-Init).
pub fn is_init(pkt: &[u8]) -> bool {
    pkt.len() >= 4 && u32::from_be_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]) == 0
}

/// Draws a random handshake packet length in `[HS_PAD_TO, HS_MAX]`.
pub fn random_handshake_size() -> usize {
    let mut b = [0u8; 2];
    let _ = getrandom::fill(&mut b);
    let span = (HS_MAX - HS_PAD_TO + 1) as u16;
    HS_PAD_TO + (u16::from_le_bytes(b) % span) as usize
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|_| Error::RandomFailed)?;
    Ok(b)
}

fn random_sid() -> Result<u32> {
    loop {
        let v = u32::from_be_bytes(random_bytes::<4>()?);
        if v != 0 {
            return Ok(v);
        }
    }
}

/// Derives a per-handshake AEAD key by calling HKDF-Expand directly with `psk`
/// as the PRK (exact match to Go `hkdf.Expand(sha256.New, psk, info, 32)`).
fn handshake_key(psk: &[u8; 32], bind: &[u8]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::from_prk(psk).expect("32-byte PRK is valid for SHA-256");
    let mut info = Vec::with_capacity(21 + bind.len());
    info.extend_from_slice(b"tsubasa-handshake-v1|");
    info.extend_from_slice(bind);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(&info, out.as_mut())
        .expect("32-byte HKDF expand succeeds");
    out
}

fn gcm_seal_append(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| Error::Crypto)?;
    let start = out.len();
    out.extend_from_slice(plaintext);
    let tag = cipher
        .encrypt_in_place_detached(
            Nonce::<Aes256Gcm>::from_slice(nonce),
            aad,
            &mut out[start..],
        )
        .map_err(|_| Error::Crypto)?;
    out.extend_from_slice(tag.as_slice());
    Ok(())
}

fn gcm_open(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ct_and_tag: &[u8]) -> Result<Vec<u8>> {
    if ct_and_tag.len() < TAG_SIZE {
        return Err(Error::ShortPacket);
    }
    let split = ct_and_tag.len() - TAG_SIZE;
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| Error::Crypto)?;
    let mut buf = ct_and_tag[..split].to_vec();
    let tag = Tag::<Aes256Gcm>::from_slice(&ct_and_tag[split..]);
    cipher
        .decrypt_in_place_detached(Nonce::<Aes256Gcm>::from_slice(nonce), aad, &mut buf, tag)
        .map_err(|_| Error::AuthFailed)?;
    Ok(buf)
}

fn nonce_for_counter(ctr: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..12].copy_from_slice(&ctr.to_be_bytes());
    n
}

fn put_fields(dst: &mut [u8], versions: &[u8], caps: u64) {
    dst[0] = FIELD_VERSIONS;
    dst[1] = versions.len() as u8;
    dst[2..2 + versions.len()].copy_from_slice(versions);
    let n = 2 + versions.len();
    dst[n] = FIELD_CAPS;
    dst[n + 1] = 8;
    dst[n + 2..n + 10].copy_from_slice(&caps.to_le_bytes());
}

fn parse_fields(mut b: &[u8]) -> Option<(Vec<u8>, u64)> {
    let mut versions = Vec::new();
    let mut caps = 0u64;
    while b.len() >= 2 && b[0] != FIELD_END {
        let t = b[0];
        let l = b[1] as usize;
        if 2 + l > b.len() {
            return None;
        }
        let v = &b[2..2 + l];
        match t {
            FIELD_VERSIONS => {
                versions.clear();
                versions.extend_from_slice(v);
            }
            FIELD_CAPS => {
                let mut c = [0u8; 8];
                let copy_len = v.len().min(8);
                c[..copy_len].copy_from_slice(&v[..copy_len]);
                caps = u64::from_le_bytes(c);
            }
            _ => {} // skip unknown TLVs
        }
        b = &b[2 + l..];
    }
    Some((versions, caps))
}

struct PhaseKeys {
    send: Aes256Gcm,
    recv: Aes256Gcm,
}

fn directional_keys(hk: &Hkdf<Sha256>, context: &[u8], initiator: bool) -> Result<PhaseKeys> {
    let mut info_c2s = Vec::with_capacity(16 + context.len());
    info_c2s.extend_from_slice(b"tsubasa key c2s ");
    info_c2s.extend_from_slice(context);

    let mut info_s2c = Vec::with_capacity(16 + context.len());
    info_s2c.extend_from_slice(b"tsubasa key s2c ");
    info_s2c.extend_from_slice(context);

    let mut k_c2s = Zeroizing::new([0u8; 32]);
    let mut k_s2c = Zeroizing::new([0u8; 32]);
    hk.expand(&info_c2s, k_c2s.as_mut())
        .map_err(|_| Error::Crypto)?;
    hk.expand(&info_s2c, k_s2c.as_mut())
        .map_err(|_| Error::Crypto)?;

    let (send_k, recv_k) = if initiator {
        (&k_c2s, &k_s2c)
    } else {
        (&k_s2c, &k_c2s)
    };
    let send = Aes256Gcm::new_from_slice(send_k.as_ref()).map_err(|_| Error::Crypto)?;
    let recv = Aes256Gcm::new_from_slice(recv_k.as_ref()).map_err(|_| Error::Crypto)?;
    Ok(PhaseKeys { send, recv })
}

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
    version: u8,
    caps: u64,
    peer_caps: u64,
    state: Mutex<SessionState>,
}

impl Session {
    #[allow(clippy::too_many_arguments)]
    fn new(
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
            version,
            caps,
            peer_caps: peer,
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

    pub fn version(&self) -> u8 {
        self.version
    }

    pub fn has(&self, cap: u64) -> bool {
        (self.caps & cap) == cap
    }

    pub fn peer_announced(&self, cap: u64) -> bool {
        (self.peer_caps & cap) != 0
    }

    pub fn upgraded(&self) -> bool {
        self.state.lock().upgraded
    }

    /// Returns `(admitted_packets, total_sequence_span)` across all paths & phases.
    pub fn arrived(&self) -> (u64, u64) {
        let st = self.state.lock();
        let mut got = 0u64;
        let mut of = 0u64;
        for ph in &st.windows {
            for w in ph.iter().flatten() {
                if w.init {
                    got += w.got;
                    of += w.last + 1;
                }
            }
        }
        (got, of)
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

/// Client-side handshake state.
pub struct Initiator {
    psk: Zeroizing<[u8; 32]>,
    secret: StaticSecret,
    pub_key: [u8; 32],
    min_version: u8,
    max_version: u8,
    caps: u64,
}

impl Initiator {
    pub fn new(psk: [u8; 32], caps: u64) -> Result<Self> {
        let mut raw = Zeroizing::new(random_bytes::<32>()?);
        let secret = StaticSecret::from(*raw);
        let pub_key = PublicKey::from(&secret).to_bytes();
        raw.zeroize();
        Ok(Self {
            psk: Zeroizing::new(psk),
            secret,
            pub_key,
            min_version: MIN_VERSION,
            max_version: VERSION,
            caps,
        })
    }

    pub fn hello(&self) -> Result<Vec<u8>> {
        let k_init = handshake_key(&self.psk, &self.pub_key);
        let nonce = random_bytes::<NONCE_SIZE>()?;
        let size = random_handshake_size();
        let pt_len = size - HS_INIT_HEAD - TAG_SIZE;
        let mut pt = vec![0u8; pt_len];
        pt[..8].copy_from_slice(&(unix_now() as u64).to_be_bytes());
        put_fields(
            &mut pt[8..],
            &[self.min_version, self.max_version],
            self.caps,
        );

        let mut out = Vec::with_capacity(size);
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&self.pub_key);
        out.extend_from_slice(&nonce);
        gcm_seal_append(&k_init, &nonce, &self.pub_key, &pt, &mut out)?;
        Ok(out)
    }

    pub fn finish(&self, resp: &[u8]) -> Result<Session> {
        if resp.len() < HS_RESP_MIN {
            return Err(Error::ShortPacket);
        }
        let eph_s: [u8; 32] = resp[..PUB_SIZE].try_into().unwrap();
        let nonce: [u8; 12] = resp[PUB_SIZE..HS_RESP_HEAD].try_into().unwrap();
        let ct = &resp[HS_RESP_HEAD..];

        let mut bind = [0u8; 64];
        bind[..32].copy_from_slice(&self.pub_key);
        bind[32..64].copy_from_slice(&eph_s);
        let k_resp = handshake_key(&self.psk, &bind);
        let pt = gcm_open(&k_resp, &nonce, &eph_s, ct)?;
        if pt.len() < 12 {
            return Err(Error::MalformedHandshake);
        }

        let raw_ts = u64::from_be_bytes(pt[..8].try_into().unwrap());
        if raw_ts > i64::MAX as u64 {
            return Err(Error::StaleHandshake);
        }
        let ts = raw_ts as i64;
        let now = unix_now();
        if ts < now - MAX_SKEW_SECS || ts > now + MAX_SKEW_SECS {
            return Err(Error::StaleHandshake);
        }
        let sid = u32::from_be_bytes(pt[8..12].try_into().unwrap());
        let (versions, peer_caps) = parse_fields(&pt[12..]).ok_or(Error::MalformedHandshake)?;
        if sid == 0 {
            if versions.len() == 2 {
                return Err(Error::VersionMismatch {
                    peer_min: versions[0],
                    peer_max: versions[1],
                    local_min: self.min_version,
                    local_max: self.max_version,
                });
            }
            return Err(Error::MalformedHandshake);
        }
        if versions.len() != 1 || versions[0] < self.min_version || versions[0] > self.max_version {
            return Err(Error::MalformedHandshake);
        }

        let dh = Zeroizing::new(
            self.secret
                .diffie_hellman(&PublicKey::from(eph_s))
                .to_bytes(),
        );
        Session::new(
            &self.psk,
            &dh,
            &self.pub_key,
            &eph_s,
            sid,
            true,
            versions[0],
            self.caps,
            peer_caps,
        )
    }
}

/// Server-side multi-PSK handshake responder with 240s `ephC` replay protection.
pub struct Responder {
    psks: Vec<Zeroizing<[u8; 32]>>,
    min_version: u8,
    max_version: u8,
    caps: u64,
    seen: Mutex<HashMap<[u8; 32], i64>>,
}

impl Responder {
    pub fn new(psks: Vec<[u8; 32]>, caps: u64) -> Self {
        Self {
            psks: psks.into_iter().map(Zeroizing::new).collect(),
            min_version: MIN_VERSION,
            max_version: VERSION,
            caps,
            seen: Mutex::new(HashMap::new()),
        }
    }

    /// Validates a Handshake-Init and returns `(response_bytes, session, key_index)`.
    /// If `only_key` is `Some(idx)`, only that PSK index is tried.
    pub fn accept_key(
        &self,
        pkt: &[u8],
        only_key: Option<usize>,
    ) -> Result<(Vec<u8>, Session, usize)> {
        if pkt.len() < HS_INIT_MIN {
            return Err(Error::ShortPacket);
        }
        if !is_init(pkt) {
            return Err(Error::NotInit);
        }
        let eph_c: [u8; 32] = pkt[4..4 + PUB_SIZE].try_into().unwrap();
        let nonce: [u8; 12] = pkt[4 + PUB_SIZE..HS_INIT_HEAD].try_into().unwrap();
        let ct = &pkt[HS_INIT_HEAD..];

        let mut matched: Option<(usize, Vec<u8>)> = None;
        for (i, psk) in self.psks.iter().enumerate() {
            if let Some(only) = only_key
                && i != only
            {
                continue;
            }
            let k_init = handshake_key(psk, &eph_c);
            if let Ok(pt) = gcm_open(&k_init, &nonce, &eph_c, ct) {
                matched = Some((i, pt));
                break;
            }
        }
        let Some((key_idx, pt)) = matched else {
            return Err(Error::AuthFailed);
        };

        let (versions, peer_caps, now) = self.vet(&eph_c, &pt)?;

        let psk = &self.psks[key_idx];
        let version = versions[1].min(self.max_version);
        if version < versions[0] || version < self.min_version {
            return Err(Error::VersionMismatch {
                peer_min: versions[0],
                peer_max: versions[1],
                local_min: self.min_version,
                local_max: self.max_version,
            });
        }

        let mut raw = Zeroizing::new(random_bytes::<32>()?);
        let secret = StaticSecret::from(*raw);
        let eph_s = PublicKey::from(&secret).to_bytes();
        raw.zeroize();

        let dh = Zeroizing::new(secret.diffie_hellman(&PublicKey::from(eph_c)).to_bytes());
        let sid = random_sid()?;
        let sess = Session::new(
            psk, &dh, &eph_c, &eph_s, sid, false, version, self.caps, peer_caps,
        )?;
        let resp = self.respond(psk, &eph_c, &eph_s, now, sid, &[version])?;
        Ok((resp, sess, key_idx))
    }

    /// Returns the number of configured PSKs.
    pub fn psk_count(&self) -> usize {
        self.psks.len()
    }

    /// Returns the PSK at `idx`.
    pub fn psk_at(&self, idx: usize) -> Option<&[u8; 32]> {
        self.psks.get(idx).map(|p| &**p)
    }

    /// Validates a 1-RTT hybrid handshake (QUIC look, Section 8.1), sharing the `ephC`
    /// replay cache with plain handshakes.
    pub fn accept_hybrid(
        &self,
        init: &HybridInit,
        only_key: Option<usize>,
        reply_len: usize,
    ) -> Result<(HybridReply, Session, usize)> {
        let (reply, sess, key_idx, _) = self.accept_hybrid_path(init, only_key, reply_len)?;
        Ok((reply, sess, key_idx))
    }

    /// Like [`Self::accept_hybrid`], also returning any [`PathJoin`] field announced by
    /// the client for opening an additional multipath flow under a look.
    pub fn accept_hybrid_path(
        &self,
        init: &HybridInit,
        only_key: Option<usize>,
        reply_len: usize,
    ) -> Result<(HybridReply, Session, usize, Option<PathJoin>)> {
        if init.kem_key.len() != HYBRID_KEM_KEY_SIZE || init.sealed.len() < HYBRID_INIT_MIN {
            return Err(Error::ShortPacket);
        }
        if reply_len < HYBRID_REPLY_MIN {
            return Err(Error::InvalidConfig(
                "hybrid reply shorter than minimum fields".into(),
            ));
        }
        let mut aad = Vec::with_capacity(PUB_SIZE + HYBRID_KEM_KEY_SIZE);
        aad.extend_from_slice(&init.x25519);
        aad.extend_from_slice(&init.kem_key);

        let mut matched: Option<(usize, Vec<u8>)> = None;
        for (i, psk) in self.psks.iter().enumerate() {
            if let Some(only) = only_key
                && i != only
            {
                continue;
            }
            let k_init = hybrid_init_key(psk, &init.x25519);
            if let Ok(pt) = gcm_open(&k_init, &init.nonce, &aad, &init.sealed) {
                matched = Some((i, pt));
                break;
            }
        }
        let Some((key_idx, pt)) = matched else {
            return Err(Error::AuthFailed);
        };

        let (versions, peer_caps, now) = self.vet(&init.x25519, &pt)?;
        let path_join = parse_path_join(&pt[8..]);

        let psk = &self.psks[key_idx];
        let version = versions[1].min(self.max_version);
        if version < versions[0] || version < self.min_version {
            return Err(Error::VersionMismatch {
                peer_min: versions[0],
                peer_max: versions[1],
                local_min: self.min_version,
                local_max: self.max_version,
            });
        }

        let ek = ml_kem::EncapsulationKey::<MlKem768>::new_from_slice(&init.kem_key)
            .map_err(|_| Error::MalformedHandshake)?;
        let mut raw = Zeroizing::new(random_bytes::<32>()?);
        let secret = StaticSecret::from(*raw);
        let eph_s = PublicKey::from(&secret).to_bytes();
        raw.zeroize();

        let dh = Zeroizing::new(
            secret
                .diffie_hellman(&PublicKey::from(init.x25519))
                .to_bytes(),
        );
        let mut kem_rnd = Zeroizing::new([0u8; 32]);
        getrandom::fill(kem_rnd.as_mut()).map_err(|_| Error::RandomFailed)?;
        let (ct, shared) = ek.encapsulate_deterministic(&(*kem_rnd).into());
        let ct_bytes: Vec<u8> = ct.as_slice().to_vec();
        let shared_bytes: Zeroizing<[u8; 32]> = Zeroizing::new(shared.into());

        let sid = random_sid()?;
        let sess = hybrid_session(
            psk,
            &dh,
            &init.x25519,
            &eph_s,
            sid,
            false,
            version,
            self.caps,
            peer_caps,
            shared_bytes.as_ref(),
            &init.kem_key,
            &ct_bytes,
        )?;
        let reply = self.build_hybrid_reply(
            psk,
            &init.x25519,
            &eph_s,
            &ct_bytes,
            now,
            sid,
            &[version],
            reply_len,
        )?;
        Ok((reply, sess, key_idx, path_join))
    }

    fn vet(&self, eph_c: &[u8; 32], pt: &[u8]) -> Result<(Vec<u8>, u64, i64)> {
        if pt.len() < 8 {
            return Err(Error::MalformedHandshake);
        }
        let raw_ts = u64::from_be_bytes(pt[..8].try_into().unwrap());
        if raw_ts > i64::MAX as u64 {
            return Err(Error::StaleHandshake);
        }
        let ts = raw_ts as i64;
        let now = unix_now();
        if ts < now - MAX_SKEW_SECS || ts > now + MAX_SKEW_SECS {
            return Err(Error::StaleHandshake);
        }
        let (versions, peer_caps) = parse_fields(&pt[8..]).ok_or(Error::MalformedHandshake)?;
        if versions.len() != 2 || versions[0] > versions[1] {
            return Err(Error::MalformedHandshake);
        }
        {
            let mut seen = self.seen.lock();
            seen.retain(|_, t| now - *t <= 2 * MAX_SKEW_SECS);
            if seen.contains_key(eph_c) {
                return Err(Error::Replay);
            }
            seen.insert(*eph_c, now);
        }
        Ok((versions, peer_caps, now))
    }

    #[allow(clippy::too_many_arguments)]
    fn build_hybrid_reply(
        &self,
        psk: &[u8; 32],
        eph_c: &[u8; 32],
        eph_s: &[u8; 32],
        ct: &[u8],
        now: i64,
        sid: u32,
        versions: &[u8],
        reply_len: usize,
    ) -> Result<HybridReply> {
        let nonce = random_bytes::<NONCE_SIZE>()?;
        let mut pt = vec![0u8; reply_len - TAG_SIZE];
        pt[..8].copy_from_slice(&(now as u64).to_be_bytes());
        pt[8..12].copy_from_slice(&sid.to_be_bytes());
        put_fields(&mut pt[12..], versions, self.caps);

        let k_reply = hybrid_reply_key(psk, eph_c, eph_s);
        let mut aad = Vec::with_capacity(PUB_SIZE + ct.len());
        aad.extend_from_slice(eph_s);
        aad.extend_from_slice(ct);
        let mut sealed = Vec::with_capacity(reply_len);
        gcm_seal_append(&k_reply, &nonce, &aad, &pt, &mut sealed)?;
        Ok(HybridReply {
            x25519: *eph_s,
            kem_cipher: ct.to_vec(),
            nonce,
            sealed,
        })
    }

    fn respond(
        &self,
        psk: &[u8; 32],
        eph_c: &[u8; 32],
        eph_s: &[u8; 32],
        now: i64,
        sid: u32,
        versions: &[u8],
    ) -> Result<Vec<u8>> {
        let nonce = random_bytes::<NONCE_SIZE>()?;
        let size = random_handshake_size();
        let pt_len = size - HS_RESP_HEAD - TAG_SIZE;
        let mut pt = vec![0u8; pt_len];
        pt[..8].copy_from_slice(&(now as u64).to_be_bytes());
        pt[8..12].copy_from_slice(&sid.to_be_bytes());
        put_fields(&mut pt[12..], versions, self.caps);

        let mut bind = [0u8; 64];
        bind[..32].copy_from_slice(eph_c);
        bind[32..64].copy_from_slice(eph_s);
        let k_resp = handshake_key(psk, &bind);

        let mut resp = Vec::with_capacity(size);
        resp.extend_from_slice(eph_s);
        resp.extend_from_slice(&nonce);
        gcm_seal_append(&k_resp, &nonce, eph_s, &pt, &mut resp)?;
        Ok(resp)
    }
}

/// Identifies an additional path flow opened under a look (e.g. QUIC look).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathJoin {
    pub sid: u32,
    pub path: u8,
}

/// Initiator message of a 1-RTT hybrid handshake (`PROTOCOL.md` §8.1).
#[derive(Debug, Clone)]
pub struct HybridInit {
    pub x25519: [u8; 32],
    pub kem_key: Vec<u8>,
    pub nonce: [u8; 12],
    pub sealed: Vec<u8>,
}

/// Responder message of a 1-RTT hybrid handshake (`PROTOCOL.md` §8.1).
#[derive(Debug, Clone)]
pub struct HybridReply {
    pub x25519: [u8; 32],
    pub kem_cipher: Vec<u8>,
    pub nonce: [u8; 12],
    pub sealed: Vec<u8>,
}

fn hybrid_init_key(psk: &[u8; 32], eph_c: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut bind = Vec::with_capacity(HYBRID_LABEL.len() + 5 + PUB_SIZE);
    bind.extend_from_slice(HYBRID_LABEL);
    bind.extend_from_slice(b"init|");
    bind.extend_from_slice(eph_c);
    handshake_key(psk, &bind)
}

fn hybrid_reply_key(psk: &[u8; 32], eph_c: &[u8; 32], eph_s: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut bind = Vec::with_capacity(HYBRID_LABEL.len() + 6 + 2 * PUB_SIZE);
    bind.extend_from_slice(HYBRID_LABEL);
    bind.extend_from_slice(b"reply|");
    bind.extend_from_slice(eph_c);
    bind.extend_from_slice(eph_s);
    handshake_key(psk, &bind)
}

fn parse_path_join(mut fields: &[u8]) -> Option<PathJoin> {
    while fields.len() >= 2 && fields[0] != FIELD_END {
        let t = fields[0];
        let l = fields[1] as usize;
        if 2 + l > fields.len() {
            return None;
        }
        if t == FIELD_PATH && l == 5 {
            let sid = u32::from_be_bytes([fields[2], fields[3], fields[4], fields[5]]);
            return Some(PathJoin {
                sid,
                path: fields[6],
            });
        }
        fields = &fields[2 + l..];
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn hybrid_session(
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
    kem_key: &[u8],
    kem_cipher: &[u8],
) -> Result<Session> {
    let sess = Session::new(
        psk,
        dh,
        eph_c,
        eph_s,
        sid,
        initiator,
        version,
        mine | CAP_PQ,
        peer | CAP_PQ,
    )?;
    let mut transcript = Vec::with_capacity(HYBRID_LABEL.len() + kem_key.len() + kem_cipher.len());
    transcript.extend_from_slice(HYBRID_LABEL);
    transcript.extend_from_slice(kem_key);
    transcript.extend_from_slice(kem_cipher);
    sess.upgrade(shared, &transcript)?;
    // Nothing is ever sent under phase-0 keys on a hybrid session.
    sess.state.lock().phase[0] = None;
    Ok(sess)
}

/// Client-side state for a 1-RTT hybrid X25519 + ML-KEM-768 handshake (`PROTOCOL.md` §8.1).
pub struct HybridInitiator {
    psk: Zeroizing<[u8; 32]>,
    secret: StaticSecret,
    pub_key: [u8; 32],
    dk: ml_kem::DecapsulationKey<MlKem768>,
    ek_bytes: Vec<u8>,
    min_version: u8,
    max_version: u8,
    caps: u64,
    path_join: Option<PathJoin>,
}

impl HybridInitiator {
    pub fn new(psk: [u8; 32], caps: u64) -> Result<Self> {
        let mut raw = Zeroizing::new(random_bytes::<32>()?);
        let secret = StaticSecret::from(*raw);
        let pub_key = PublicKey::from(&secret).to_bytes();
        raw.zeroize();

        let mut kem_seed = Zeroizing::new([0u8; 64]);
        getrandom::fill(kem_seed.as_mut()).map_err(|_| Error::RandomFailed)?;
        let dk = ml_kem::DecapsulationKey::<MlKem768>::from_seed((*kem_seed).into());
        let ek_bytes = dk.encapsulation_key().to_bytes().to_vec();
        debug_assert_eq!(ek_bytes.len(), HYBRID_KEM_KEY_SIZE);

        Ok(Self {
            psk: Zeroizing::new(psk),
            secret,
            pub_key,
            dk,
            ek_bytes,
            min_version: MIN_VERSION,
            max_version: VERSION,
            caps: caps | CAP_PQ,
            path_join: None,
        })
    }

    pub fn for_path(&mut self, join: PathJoin) {
        self.path_join = Some(join);
    }

    pub fn x25519_pub(&self) -> &[u8; 32] {
        &self.pub_key
    }

    pub fn init(&self, sealed_len: usize) -> Result<HybridInit> {
        if sealed_len < HYBRID_INIT_MIN {
            return Err(Error::InvalidConfig(
                "hybrid init shorter than minimum fields".into(),
            ));
        }
        let k_init = hybrid_init_key(&self.psk, &self.pub_key);
        let nonce = random_bytes::<NONCE_SIZE>()?;
        let mut pt = vec![0u8; sealed_len - TAG_SIZE];
        pt[..8].copy_from_slice(&(unix_now() as u64).to_be_bytes());
        put_fields(
            &mut pt[8..],
            &[self.min_version, self.max_version],
            self.caps,
        );
        if let Some(join) = self.path_join {
            const AT: usize = 8 + 4 + 10;
            if pt.len() < AT + 7 {
                return Err(Error::InvalidConfig(
                    "hybrid init too short for path join field".into(),
                ));
            }
            pt[AT] = FIELD_PATH;
            pt[AT + 1] = 5;
            pt[AT + 2..AT + 6].copy_from_slice(&join.sid.to_be_bytes());
            pt[AT + 6] = join.path;
        }

        let mut aad = Vec::with_capacity(PUB_SIZE + self.ek_bytes.len());
        aad.extend_from_slice(&self.pub_key);
        aad.extend_from_slice(&self.ek_bytes);
        let mut sealed = Vec::with_capacity(sealed_len);
        gcm_seal_append(&k_init, &nonce, &aad, &pt, &mut sealed)?;
        Ok(HybridInit {
            x25519: self.pub_key,
            kem_key: self.ek_bytes.clone(),
            nonce,
            sealed,
        })
    }

    pub fn finish(&self, reply: &HybridReply) -> Result<Session> {
        if reply.kem_cipher.len() != HYBRID_KEM_CIPHER_SIZE || reply.sealed.len() < HYBRID_REPLY_MIN
        {
            return Err(Error::ShortPacket);
        }
        let k_reply = hybrid_reply_key(&self.psk, &self.pub_key, &reply.x25519);
        let mut aad = Vec::with_capacity(PUB_SIZE + reply.kem_cipher.len());
        aad.extend_from_slice(&reply.x25519);
        aad.extend_from_slice(&reply.kem_cipher);
        let pt = gcm_open(&k_reply, &reply.nonce, &aad, &reply.sealed)?;
        if pt.len() < 12 {
            return Err(Error::MalformedHandshake);
        }
        let raw_ts = u64::from_be_bytes(pt[..8].try_into().unwrap());
        if raw_ts > i64::MAX as u64 {
            return Err(Error::StaleHandshake);
        }
        let ts = raw_ts as i64;
        let now = unix_now();
        if ts < now - MAX_SKEW_SECS || ts > now + MAX_SKEW_SECS {
            return Err(Error::StaleHandshake);
        }
        let sid = u32::from_be_bytes(pt[8..12].try_into().unwrap());
        let (versions, peer_caps) = parse_fields(&pt[12..]).ok_or(Error::MalformedHandshake)?;
        if sid == 0 {
            if versions.len() == 2 {
                return Err(Error::VersionMismatch {
                    peer_min: versions[0],
                    peer_max: versions[1],
                    local_min: self.min_version,
                    local_max: self.max_version,
                });
            }
            return Err(Error::MalformedHandshake);
        }
        if versions.len() != 1 || versions[0] < self.min_version || versions[0] > self.max_version {
            return Err(Error::MalformedHandshake);
        }

        let dh = Zeroizing::new(
            self.secret
                .diffie_hellman(&PublicKey::from(reply.x25519))
                .to_bytes(),
        );
        let ct_arr: [u8; HYBRID_KEM_CIPHER_SIZE] = reply
            .kem_cipher
            .as_slice()
            .try_into()
            .map_err(|_| Error::ShortPacket)?;
        let shared = self.dk.decapsulate(&ct_arr.into());
        let shared_bytes: Zeroizing<[u8; 32]> = Zeroizing::new(shared.into());

        hybrid_session(
            &self.psk,
            &dh,
            &self.pub_key,
            &reply.x25519,
            sid,
            true,
            versions[0],
            self.caps,
            peer_caps,
            shared_bytes.as_ref(),
            &self.ek_bytes,
            &reply.kem_cipher,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_data_upgrade_and_replay_window() {
        let psk = [0x11u8; 32];
        let init = Initiator::new(psk, CAPABILITIES_DEFAULT).unwrap();
        let resp = Responder::new(vec![psk], CAPABILITIES_DEFAULT);

        let hello = init.hello().unwrap();
        assert!((HS_PAD_TO..=HS_MAX).contains(&hello.len()));
        assert!(is_init(&hello));

        let (resp_wire, srv_sess, key_idx) = resp.accept_key(&hello, None).unwrap();
        assert_eq!(key_idx, 0);
        // Replay of hello must be rejected.
        assert!(matches!(resp.accept_key(&hello, None), Err(Error::Replay)));

        let cli_sess = init.finish(&resp_wire).unwrap();
        assert_eq!(cli_sess.id(), srv_sess.id());
        assert!(cli_sess.has(CAP_PQ | CAP_STREAM | CAP_DATAGRAM));
        assert!(srv_sess.has(CAP_PQ | CAP_STREAM | CAP_DATAGRAM));

        // Phase-0 data exchange.
        let pkt = cli_sess.seal_initial(b"kem-chunk");
        let (pt, hdr) = srv_sess.open_packet(&pkt).unwrap();
        assert_eq!(pt, b"kem-chunk");
        assert!(!hdr.upgraded);
        assert_eq!(hdr.path, 0);
        assert_eq!(hdr.number, 0);

        // Replay must fail.
        assert!(matches!(srv_sess.open_packet(&pkt), Err(Error::Replay)));

        // PQ Upgrade both sides.
        let shared = [0x77u8; 32];
        let transcript = vec![0x99u8; 1184 + 1088];
        cli_sess.upgrade(&shared, &transcript).unwrap();
        srv_sess.upgrade(&shared, &transcript).unwrap();

        let p1 = cli_sess.seal_path(3, b"stream-data");
        let (pt1, hdr1) = srv_sess.open_packet(&p1).unwrap();
        assert_eq!(pt1, b"stream-data");
        assert!(hdr1.upgraded);
        assert_eq!(hdr1.path, 3);
        assert_eq!(hdr1.number, 0);
    }

    #[test]
    fn hybrid_handshake_starts_upgraded_and_rejects_phase0() {
        let psk = [0x22u8; 32];
        let mut init = HybridInitiator::new(psk, CAPABILITIES_DEFAULT).unwrap();
        init.for_path(PathJoin {
            sid: 0x1122_3344,
            path: 2,
        });
        let resp = Responder::new(vec![psk], CAPABILITIES_DEFAULT);

        let hi = init.init(164).unwrap();
        assert_eq!(hi.sealed.len(), 164);

        let (reply, srv_sess, key_idx, path_join) =
            resp.accept_hybrid_path(&hi, None, 1217).unwrap();
        assert_eq!(key_idx, 0);
        assert_eq!(
            path_join,
            Some(PathJoin {
                sid: 0x1122_3344,
                path: 2
            })
        );
        assert!(matches!(
            resp.accept_hybrid_path(&hi, None, 1217),
            Err(Error::Replay)
        ));

        let cli_sess = init.finish(&reply).unwrap();
        assert_eq!(cli_sess.id(), srv_sess.id());
        assert!(cli_sess.upgraded());
        assert!(srv_sess.upgraded());

        let pkt = cli_sess.seal(b"hybrid-1rtt");
        let (pt, hdr) = srv_sess.open_packet(&pkt).unwrap();
        assert_eq!(pt, b"hybrid-1rtt");
        assert!(hdr.upgraded);

        // Phase-0 packets must never open on a hybrid session.
        let mut forged = pkt.clone();
        forged[4] &= 0x7f;
        assert!(srv_sess.open_packet(&forged).is_err());
    }
}
