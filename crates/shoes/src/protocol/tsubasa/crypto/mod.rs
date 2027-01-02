//! Tsubasa cryptographic handshake, key schedule, data-plane AEAD, and RFC 6479
//! anti-replay filter (`PROTOCOL.md` §3-4, §8.1).

use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::{
    Aes256Gcm, KeyInit,
    aead::{AeadInPlace, Nonce, Tag},
};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::protocol::tsubasa::{Error, Result};

mod handshake;
mod hybrid;
mod pieces;
mod session;

pub use handshake::{Initiator, Responder};
pub use hybrid::{HybridInit, HybridInitiator, HybridReply, PathJoin};
pub use session::Session;

/// Wire header size of a full data packet: `sid(4) + counter(8)`.
pub const HEADER_SIZE: usize = 12;
/// Wire header size of a `Cap312` short data packet: `sid(4) + first(1) + low24(3)`.
pub const SHORT_HEADER: usize = 8;
/// Wire overhead added by a full data packet: `sid(4) + counter(8) + GCM tag(16)`.
pub const CRYPTO_OVERHEAD: usize = HEADER_SIZE + TAG_SIZE;
/// Wire overhead added by a `Cap312` short data packet: `sid(4) + short_ctr(4) + GCM tag(16)`.
pub const SHORT_OVERHEAD: usize = SHORT_HEADER + TAG_SIZE;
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
/// v310.34 capabilities: reports >32 stripes + brief datagram stripes.
pub const CAP_310: u64 = (1 << 7) | (1 << 8);
/// v312 QUIC-look flow rest & 0-RTT come-back (`PathJoin.back` + `FIELD_HERE`).
pub const CAP_BACK: u64 = 1 << 12;
/// v312 compact wire: 8B packet headers, §7.1 short obfs, §5.11 short frames, v312 stream frames.
pub const CAP_312: u64 = 1 << 15;
/// v313 QUIC-look server accepts browser-style independent X25519 + hybrid key shares.
pub const CAP_TWO_KEYS: u64 = 1 << 16;
/// v313 server & client keep idle stream sessions up to 24h when room permits.
pub const CAP_WAITS: u64 = 1 << 18;
/// v313.70 3-piece 1-RTT PQ handshake over bare/obfs UDP (`FIELD_LONG_PIECE`).
pub const CAP_THIRDS: u64 = 1 << 24;
/// v313.70 compact 17-byte path reports (`FIELD_BRIEF`).
pub const CAP_BRIEF: u64 = 1 << 25;
/// v313.90 per-flow datagram credit declaration (`FIELD_CREDIT`).
pub const CAP_CREDIT: u64 = 1 << 28;
/// v314.67 line bandwidth/RTT startup hint (`FIELD_LINE`).
pub const CAP_LINE: u64 = 1 << 29;
/// v314.67 server-initiated UDP knock for cut-resistant flows (`FIELD_KNOCK`/`FIELD_KNOCKED`).
pub const CAP_KNOCK: u64 = 1 << 31;
/// v314.67 low-priority background stream (`last/` address prefix).
pub const CAP_LAST: u64 = 1 << 32;
/// Full capability set announced by this build.
#[cfg(test)]
pub const CAPABILITIES_ALL: u64 = CAP_PQ
    | CAP_STREAM
    | CAP_DATAGRAM
    | CAP_310
    | CAP_BACK
    | CAP_312
    | CAP_TWO_KEYS
    | CAP_WAITS
    | CAP_THIRDS
    | CAP_BRIEF
    | CAP_CREDIT
    | CAP_LINE
    | CAP_KNOCK
    | CAP_LAST;

const FIELD_END: u8 = 0;
const FIELD_VERSIONS: u8 = 1;
const FIELD_CAPS: u8 = 2;
const FIELD_PATH: u8 = 3;
const FIELD_HERE: u8 = 4;
const FIELD_PIECE: u8 = 5;
const FIELD_LONG_PIECE: u8 = 7;
const THIRD_SPREAD: usize = 64;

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
pub const NUMBER_MASK: u64 = (1u64 << PATH_SHIFT) - 1;
const SHORT_NUMBERS: u64 = 1u64 << 24;

/// Maximum number of concurrent paths per session.
pub const MAX_PATHS: usize = 16;

// RFC 6479 replay window: 127 * 64 = 8128 packet numbers per (phase, path).
const REPLAY_BLOCK_BITS: u64 = 64;
const REPLAY_RING_BLOCKS: usize = 128;
const REPLAY_WINDOW_SIZE: u64 = (REPLAY_RING_BLOCKS as u64 - 1) * REPLAY_BLOCK_BITS;

/// Parsed fields of a data packet's 8-byte counter (or reconstructed short counter).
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

/// Draws a random handshake packet length in `[least.max(HS_PAD_TO), HS_MAX]`,
/// or `[least, least + THIRD_SPREAD)` when carrying a `CapThirds` long piece.
pub(super) fn handshake_size_at_least(least: usize) -> usize {
    let mut b = [0u8; 2];
    let _ = getrandom::fill(&mut b);
    let r = u16::from_le_bytes(b) as usize;
    if least > HS_MAX {
        return least + (r % THIRD_SPREAD);
    }
    let lo = least.max(HS_PAD_TO);
    let span = HS_MAX - lo + 1;
    lo + (r % span)
}

/// Byte length written by `put_fields`.
pub(super) fn fields_len(versions_len: usize) -> usize {
    2 + versions_len + 2 + 8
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
            _ => {}
        }
        b = &b[2 + l..];
    }
    Some((versions, caps))
}

fn find_field(mut b: &[u8], tag: u8) -> Option<&[u8]> {
    while b.len() >= 2 && b[0] != FIELD_END {
        let t = b[0];
        let l = b[1] as usize;
        if 2 + l > b.len() {
            return None;
        }
        if t == tag {
            return Some(&b[2..2 + l]);
        }
        b = &b[2 + l..];
    }
    None
}

fn parse_here(b: &[u8]) -> Option<bool> {
    find_field(b, FIELD_HERE).and_then(|v| (v.len() == 1).then_some(v[0] != 0))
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
        let mut init = Initiator::new(psk, CAPABILITIES_ALL).unwrap();
        let resp = Responder::new(vec![psk], CAPABILITIES_ALL);

        let hello = init.hello().unwrap();
        assert!((HS_PAD_TO..=HS_MAX).contains(&hello.len()));
        assert!(is_init(&hello));

        let (resp_wire, srv_sess, key_idx) = resp.accept_key(&hello, None).unwrap();
        assert_eq!(key_idx, 0);
        assert!(matches!(resp.accept_key(&hello, None), Err(Error::Replay)));

        let cli_sess = init.finish(&resp_wire).unwrap();
        assert_eq!(cli_sess.id(), srv_sess.id());
        assert!(cli_sess.has(CAPABILITIES_ALL));
        assert!(srv_sess.has(CAPABILITIES_ALL));
        assert!(cli_sess.short());
        assert_eq!(cli_sess.header_size(), SHORT_HEADER);
        assert_eq!(cli_sess.overhead(), SHORT_OVERHEAD);

        // Short-header data exchange + replay rejection.
        let pkt = cli_sess.seal_path(3, b"classic-data");
        assert_eq!(pkt.len(), SHORT_OVERHEAD + 12);
        let (pt, hdr) = srv_sess.open_packet(&pkt).unwrap();
        assert_eq!(pt, b"classic-data");
        assert!(!hdr.upgraded);
        assert_eq!(hdr.path, 3);
        assert_eq!(hdr.number, 0);
        assert!(matches!(srv_sess.open_packet(&pkt), Err(Error::Replay)));

        let reply = srv_sess.seal_path(3, b"server-reply");
        let (rpt, rhdr) = cli_sess.open_packet(&reply).unwrap();
        assert_eq!(rpt, b"server-reply");
        assert!(!rhdr.upgraded);
        assert_eq!(rhdr.path, 3);
    }

    #[test]
    fn handshake_in_pieces_roundtrip() {
        let psk = [0x5Au8; 32];
        let mut init = Initiator::new(psk, CAPABILITIES_ALL).unwrap();
        init.in_pieces().unwrap();
        let resp = Responder::new(vec![psk], CAPABILITIES_ALL);
        let peer_ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();

        let n = init.pieces();
        assert!((8..=10).contains(&n));

        // Drop piece 0 and send an extra repair piece to exercise FEC recovery.
        let _dropped = init.hello().unwrap();
        let mut server_resps = Vec::new();
        let mut server_sess = None;
        for _ in 0..n {
            let pkt = init.hello().unwrap();
            let (resps, sess, key_idx) = resp.accept_key_from(&pkt, None, peer_ip).unwrap();
            assert_eq!(key_idx, 0);
            server_resps.extend(resps);
            if sess.is_some() {
                server_sess = sess;
            }
        }
        let s_sess = server_sess.expect("server completes handshake in pieces");
        assert!(s_sess.upgraded());
        assert_eq!(server_resps.len(), n);

        // Drop first response and ask for one more repair response.
        let extra_init = init.hello().unwrap();
        let (extra_resps, dup_sess, _) = resp.accept_key_from(&extra_init, None, peer_ip).unwrap();
        assert!(dup_sess.is_none());
        assert_eq!(extra_resps.len(), 1);
        server_resps.remove(0);
        server_resps.extend(extra_resps);

        let mut client_sess = None;
        for r in &server_resps {
            match init.finish(r) {
                Ok(s) => {
                    client_sess = Some(s);
                    break;
                }
                Err(Error::More) => continue,
                Err(e) => panic!("unexpected finish error: {e}"),
            }
        }
        let c_sess = client_sess.expect("client completes handshake in pieces");
        assert!(c_sess.upgraded());
        assert_eq!(c_sess.id(), s_sess.id());
        let wire = c_sess.seal_path(0, b"hello-in-pieces");
        let (plain, _) = s_sess.open_packet(&wire).unwrap();
        assert_eq!(plain, b"hello-in-pieces");
    }

    #[test]
    fn hybrid_back_path_and_here_field_roundtrip() {
        let psk = [0x22u8; 32];
        let resp = Responder::new(vec![psk], CAPABILITIES_ALL);

        let mut hi_here = HybridInitiator::new(psk, CAPABILITIES_ALL).unwrap();
        hi_here.for_path(PathJoin {
            sid: 0x1234_5678,
            path: 2,
            back: true,
        });
        let init = hi_here.init(164).unwrap();
        let (reply, _, key_idx, pj) = resp
            .accept_hybrid_path_with_here(&init, None, 200, Some(&|_k, sid| sid == 0x1234_5678))
            .unwrap();
        assert_eq!(key_idx, 0);
        assert_eq!(
            pj,
            Some(PathJoin {
                sid: 0x1234_5678,
                path: 2,
                back: true,
            })
        );
        let _ = hi_here.finish(&reply).unwrap();
        assert!(!hi_here.gone());

        let mut hi_gone = HybridInitiator::new(psk, CAPABILITIES_ALL).unwrap();
        hi_gone.for_path(PathJoin {
            sid: 0x9999_8888,
            path: 0,
            back: true,
        });
        let init2 = hi_gone.init(164).unwrap();
        let (reply2, _, _, pj2) = resp
            .accept_hybrid_path_with_here(&init2, None, 200, Some(&|_k, sid| sid == 0x1234_5678))
            .unwrap();
        assert_eq!(
            pj2,
            Some(PathJoin {
                sid: 0x9999_8888,
                path: 0,
                back: true,
            })
        );
        let _ = hi_gone.finish(&reply2).unwrap();
        assert!(hi_gone.gone());
    }

    #[test]
    fn handshake_in_thirds_roundtrip() {
        let psk = [0x88u8; 32];
        let caps = CAP_PQ | CAP_312 | CAP_THIRDS | CAP_STREAM;
        let mut init = Initiator::new(psk, caps).unwrap();
        init.in_thirds().unwrap();
        assert_eq!(init.pieces(), 3);
        let resp = Responder::new(vec![psk], caps);
        let from: std::net::IpAddr = "127.0.0.1".parse().unwrap();

        // Drop source piece 1 to verify GF(256) repair recovery in 3-piece long mode.
        let h0 = init.hello().unwrap();
        let _dropped_h1 = init.hello().unwrap();
        let h2 = init.hello().unwrap();
        let h3_repair = init.hello().unwrap();
        assert!(h0.len() > HS_MAX && h0.len() < 600);

        let mut all_resps = Vec::new();
        let mut srv_sess = None;
        for h in [h0, h2, h3_repair] {
            let (resps, maybe_s, key_idx) = resp.accept_key_from(&h, None, from).unwrap();
            assert_eq!(key_idx, 0);
            all_resps.extend(resps);
            if let Some(s) = maybe_s {
                srv_sess = Some(s);
            }
        }
        let srv_sess = srv_sess.expect("responder built session from 3 long pieces");
        assert_eq!(all_resps.len(), 3);

        let mut cli_sess = None;
        for r in all_resps {
            match init.finish(&r) {
                Ok(s) => {
                    cli_sess = Some(s);
                    break;
                }
                Err(Error::More) => continue,
                Err(e) => panic!("unexpected thirds finish error: {e:?}"),
            }
        }
        let cli_sess = cli_sess.expect("initiator finished thirds");
        assert_eq!(cli_sess.id(), srv_sess.id());
        assert!(cli_sess.has(CAP_PQ | CAP_THIRDS));

        let wire = cli_sess.seal(b"pq in thirds");
        let (pt, _) = srv_sess.open_packet(&wire).unwrap();
        assert_eq!(pt, b"pq in thirds");
    }
}
