//! Tsubasa cryptographic handshake, key schedule, data-plane AEAD, and RFC 6479
//! anti-replay filter.

use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::{
    Aes256Gcm, KeyInit,
    aead::{AeadInPlace, Nonce, Tag},
};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{Error, Result};

mod handshake;
mod hybrid;
mod session;

pub use handshake::{Initiator, Responder};
pub use hybrid::{HybridInit, HybridInitiator, HybridReply, PathJoin};
pub use session::Session;

/// Wire overhead added by a data packet: `sid(4) + counter(8) + GCM tag(16)`.
pub const CRYPTO_OVERHEAD: usize = 28;
/// Minimum handshake datagram length.
pub const HS_PAD_TO: usize = 128;
/// Maximum handshake datagram length.
pub const HS_MAX: usize = 280;

const PUB_SIZE: usize = 32;
const NONCE_SIZE: usize = 12;
const TAG_SIZE: usize = 16;
const MAX_SKEW_SECS: i64 = 120;

const HS_INIT_HEAD: usize = 4 + PUB_SIZE + NONCE_SIZE; // 48
const HS_RESP_HEAD: usize = PUB_SIZE + NONCE_SIZE; // 44
const HS_INIT_MIN: usize = HS_INIT_HEAD + 8 + TAG_SIZE; // 72
const HS_RESP_MIN: usize = HS_RESP_HEAD + 8 + 4 + TAG_SIZE; // 72

pub const VERSION: u8 = 2;
pub const MIN_VERSION: u8 = 2;

/// Capability flags bitmask (encoded as LE64 on the wire).
pub const CAP_PQ: u64 = 1 << 0;
pub const CAP_STREAM: u64 = 1 << 3;
pub const CAP_DATAGRAM: u64 = 1 << 4;
#[allow(dead_code)]
pub const CAP_CARRY: u64 = 1 << 5;
#[allow(dead_code)]
pub const CAP_HOPS: u64 = 1 << 6;
/// Default capabilities announced by AeroBox client & server (`0x19`).
#[cfg(test)]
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

    #[test]
    fn v2_responder_rejects_v1_initiator_with_version_mismatch() {
        let psk = [0x42u8; 32];
        let mut v1_init = Initiator::new(psk, CAPABILITIES_DEFAULT).unwrap();
        v1_init.min_version = 1;
        v1_init.max_version = 1;
        let v1_hello = v1_init.hello().unwrap();

        let v2_resp = Responder::new(vec![psk], CAPABILITIES_DEFAULT);
        assert!(matches!(
            v2_resp.accept_key(&v1_hello, None),
            Err(Error::VersionMismatch {
                peer_min: 1,
                peer_max: 1,
                local_min: 2,
                local_max: 2,
            })
        ));
    }
}
