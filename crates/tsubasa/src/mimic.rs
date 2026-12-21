//! Section 8 QUIC look: 1-RTT hybrid ML-KEM-768 + X25519 handshake carried in
//! RFC 9001 QUIC v1 Initial/Handshake packets with a Chrome-shaped TLS 1.3
//! ClientHello, QUIC short-header data packet framing, and server-side HTTP/3
//! active-probe fallback with RFC 9000 §8.1 anti-amplification enforcement.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit as BlockKeyInit, generic_array::GenericArray};
use aes_gcm::{
    Aes128Gcm,
    aead::{AeadInPlace, Nonce, Tag},
};
use hkdf::Hkdf;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::crypto::{
    HYBRID_KEM_CIPHER_SIZE, HYBRID_KEM_KEY_SIZE, HYBRID_REPLY_MIN, HybridInit, HybridInitiator,
    HybridReply, PathJoin, Responder, Session,
};
use crate::{Error, Result};

/// Outer wire mode for Tsubasa UDP tunnels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LookMode {
    /// Standard Tsubasa wire (bare or Section 7 AES-256-CTR obfuscation).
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

const CONN_ID_LEN: usize = 8;
const SHORT_HDR_INNER: usize = 12;
const SHORT_SAMPLE: usize = 16;
const ECH_NONCE_LEN: usize = 12;
const ECH_PAYLOAD_LENS: [usize; 4] = [144, 176, 208, 240];
const HELLO_TAIL: usize = 64;
const MAX_HELD_INITIALS: usize = 8;
const MAX_HELD_HANDSHAKES: usize = 16;
const MAX_HELLO: usize = 8 << 10;

const GROUP_X25519: u16 = 0x001d;
const GROUP_X25519_MLKEM768: u16 = 0x11ec;
const HYBRID_CLIENT_SHARE_LEN: usize = HYBRID_KEM_KEY_SIZE + 32; // 1216
const HYBRID_SERVER_SHARE_LEN: usize = HYBRID_KEM_CIPHER_SIZE + 32; // 1120
const X25519_SHARE_LEN: usize = 32;

const OFFERED_CIPHER_SUITES: [u16; 3] = [0x1301, 0x1302, 0x1303];

// RFC 9001 Section 5.2 QUIC v1 Initial salt.
const QUIC_V1_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

// RFC 8446 Section 4.1.3 HelloRetryRequest sentinel random.
const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

const ACCEPTOR_TTL: Duration = Duration::from_secs(15);
const ACCEPTOR_MAX_ENTRIES: usize = 1024;
const ACCEPTOR_MAX_REJECTED: usize = 512;

fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|_| Error::RandomFailed)?;
    Ok(b)
}

fn aes128_encrypt_block(cipher: &Aes128, block: &[u8; 16]) -> [u8; 16] {
    let mut out = *block;
    cipher.encrypt_block(GenericArray::from_mut_slice(&mut out));
    out
}

fn hkdf_expand_label(prk: &[u8; 32], label: &[u8], out: &mut [u8]) {
    let hk = Hkdf::<Sha256>::from_prk(prk).expect("32-byte PRK");
    let mut info = Vec::with_capacity(2 + 1 + 6 + label.len() + 1);
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0);
    hk.expand(&info, out).expect("HKDF-Expand-Label");
}

// ---- QUIC Short-Header Data Shaper (`PROTOCOL.md` §8.4) ----

/// Computes the deterministic 8-byte QUIC connection ID for `(sid, path)` under `psk`.
pub fn conn_id(psk: &[u8; 32], sid: u32, path: u8) -> [u8; CONN_ID_LEN] {
    let shaper = QuicDataShaper::new(psk, false);
    let hdr = [
        (sid >> 24) as u8,
        (sid >> 16) as u8,
        (sid >> 8) as u8,
        sid as u8,
        path & 0x7f,
    ];
    shaper.conn_id_from_hdr(&hdr)
}

/// Wraps and unwraps Tsubasa data packets in QUIC short-header form (`PROTOCOL.md` §8.4).
pub struct QuicDataShaper {
    hp: Aes128,
    cid: Aes128,
    client: bool,
}

impl QuicDataShaper {
    pub fn new(psk: &[u8; 32], client: bool) -> Self {
        let derive = |label: &[u8]| -> Aes128 {
            let hk = Hkdf::<Sha256>::from_prk(psk).expect("32-byte PRK");
            let mut k = Zeroizing::new([0u8; 16]);
            hk.expand(label, k.as_mut()).expect("16-byte HKDF expand");
            Aes128::new_from_slice(k.as_ref()).expect("AES-128 key")
        };
        Self {
            hp: derive(b"tsubasa quic data hp v1"),
            cid: derive(b"tsubasa quic data cid v1"),
            client,
        }
    }

    pub fn overhead(&self) -> usize {
        if self.client {
            DATA_OVERHEAD_CLIENT
        } else {
            DATA_OVERHEAD_SERVER
        }
    }

    fn header_at(&self) -> usize {
        if self.client { 1 } else { 1 + CONN_ID_LEN }
    }

    fn conn_id_from_hdr(&self, hdr: &[u8]) -> [u8; CONN_ID_LEN] {
        let mut blk = [0u8; 16];
        blk[..4].copy_from_slice(&hdr[..4]);
        blk[4] = hdr[4] & 0x7f;
        let enc = aes128_encrypt_block(&self.cid, &blk);
        let mut id = [0u8; CONN_ID_LEN];
        id.copy_from_slice(&enc[..CONN_ID_LEN]);
        id
    }

    fn mask(&self, sample: &[u8]) -> [u8; 16] {
        let blk: [u8; 16] = sample[..SHORT_SAMPLE].try_into().unwrap();
        aes128_encrypt_block(&self.hp, &blk)
    }

    /// Wraps a sealed Tsubasa data packet (`sid[4] | counter[8] | sealed[>=16]`).
    pub fn wrap(&self, pkt: &[u8]) -> Result<Vec<u8>> {
        if pkt.len() < SHORT_HDR_INNER + SHORT_SAMPLE {
            return Err(Error::ShortPacket);
        }
        let first = random_bytes::<1>()?[0];
        let mut out = Vec::with_capacity(self.overhead() + pkt.len());
        out.push(0x40 | (first & 0x3f));
        if self.client {
            out.extend_from_slice(&self.conn_id_from_hdr(pkt));
        }
        let at = out.len();
        out.extend_from_slice(pkt);
        let m = self.mask(&out[at + SHORT_HDR_INNER..at + SHORT_HDR_INNER + SHORT_SAMPLE]);
        for i in 0..SHORT_HDR_INNER {
            out[at + i] ^= m[i];
        }
        Ok(out)
    }

    /// Unwraps a QUIC short-header data packet, verifying the fixed bit and (on server)
    /// the deterministic connection ID in constant time.
    pub fn unwrap(&self, wire: &[u8]) -> Result<Vec<u8>> {
        let at = self.header_at();
        if wire.len() < at + SHORT_HDR_INNER + SHORT_SAMPLE || (wire[0] & 0xc0) != 0x40 {
            return Err(Error::ShortPacket);
        }
        let mut out = wire[at..].to_vec();
        let m = self.mask(&out[SHORT_HDR_INNER..SHORT_HDR_INNER + SHORT_SAMPLE]);
        for i in 0..SHORT_HDR_INNER {
            out[i] ^= m[i];
        }
        if !self.client {
            let expected = self.conn_id_from_hdr(&out);
            if expected.ct_eq(&wire[1..1 + CONN_ID_LEN]).unwrap_u8() != 1 {
                return Err(Error::AuthFailed);
            }
        }
        Ok(out)
    }

    /// Peeks the 32-bit session ID of a short-header data packet without unwrapping it.
    pub fn peek_sid(&self, wire: &[u8]) -> Option<u32> {
        let at = self.header_at();
        if wire.len() < at + SHORT_HDR_INNER + SHORT_SAMPLE || (wire[0] & 0xc0) != 0x40 {
            return None;
        }
        let m = self.mask(&wire[at + SHORT_HDR_INNER..at + SHORT_HDR_INNER + SHORT_SAMPLE]);
        let mut hdr = [0u8; 5];
        for i in 0..5 {
            hdr[i] = wire[at + i] ^ m[i];
        }
        if !self.client {
            let expected = self.conn_id_from_hdr(&hdr);
            if expected.ct_eq(&wire[1..1 + CONN_ID_LEN]).unwrap_u8() != 1 {
                return None;
            }
        }
        Some(u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]))
    }
}

// ---- RFC 9001 QUIC v1 Initial Packet Protection ----

struct InitialKeys {
    aead: Aes128Gcm,
    iv: [u8; 12],
    hp: Aes128,
}

impl InitialKeys {
    fn derive_pair(dcid: &[u8]) -> (Self, Self) {
        let (prk, _) = Hkdf::<Sha256>::extract(Some(&QUIC_V1_SALT), dcid);
        let prk_arr: [u8; 32] = prk.into();
        let client = Self::from_initial_secret(&prk_arr, b"client in");
        let server = Self::from_initial_secret(&prk_arr, b"server in");
        (client, server)
    }

    fn from_initial_secret(initial_prk: &[u8; 32], label: &[u8]) -> Self {
        let mut secret = Zeroizing::new([0u8; 32]);
        hkdf_expand_label(initial_prk, label, secret.as_mut());
        let mut key = Zeroizing::new([0u8; 16]);
        let mut iv = [0u8; 12];
        let mut hp_key = Zeroizing::new([0u8; 16]);
        hkdf_expand_label(&secret, b"quic key", key.as_mut());
        hkdf_expand_label(&secret, b"quic iv", &mut iv);
        hkdf_expand_label(&secret, b"quic hp", hp_key.as_mut());
        Self {
            aead: Aes128Gcm::new_from_slice(key.as_ref()).expect("AES-128-GCM key"),
            iv,
            hp: Aes128::new_from_slice(hp_key.as_ref()).expect("AES-128 HP key"),
        }
    }

    fn nonce(&self, pn: u64) -> [u8; 12] {
        let mut n = self.iv;
        let p = pn.to_be_bytes();
        for i in 0..8 {
            n[4 + i] ^= p[i];
        }
        n
    }

    fn header_mask(&self, sample: &[u8]) -> [u8; 16] {
        let blk: [u8; 16] = sample[..16].try_into().unwrap();
        aes128_encrypt_block(&self.hp, &blk)
    }

    fn seal_initial(&self, dcid: &[u8], scid: &[u8], pn: u32, payload: &[u8]) -> Result<Vec<u8>> {
        // Always use a 4-byte packet number so the HP sample starts right after pn.
        let mut pkt = Vec::with_capacity(64 + payload.len());
        pkt.push(0xc3);
        pkt.extend_from_slice(&1u32.to_be_bytes());
        pkt.push(dcid.len() as u8);
        pkt.extend_from_slice(dcid);
        pkt.push(scid.len() as u8);
        pkt.extend_from_slice(scid);
        pkt.push(0); // token length = 0
        append_quic_varint_2(&mut pkt, (4 + payload.len() + 16) as u64);
        let pn_off = pkt.len();
        pkt.extend_from_slice(&pn.to_be_bytes());
        let pt_off = pkt.len();
        pkt.extend_from_slice(payload);

        let nonce = self.nonce(pn as u64);
        let (aad, ct) = pkt.split_at_mut(pt_off);
        let tag = self
            .aead
            .encrypt_in_place_detached(Nonce::<Aes128Gcm>::from_slice(&nonce), aad, ct)
            .map_err(|_| Error::Crypto)?;
        pkt.extend_from_slice(tag.as_slice());

        if pkt.len() < pn_off + 20 {
            return Err(Error::ShortPacket);
        }
        let mask = self.header_mask(&pkt[pn_off + 4..pn_off + 20]);
        pkt[0] ^= mask[0] & 0x0f;
        for i in 0..4 {
            pkt[pn_off + i] ^= mask[1 + i];
        }
        Ok(pkt)
    }

    fn open_initial<'a>(&self, pkt: &'a [u8]) -> Result<OpenedInitial<'a>> {
        let hdr = parse_initial_header(pkt)?;
        if hdr.pn_off + 20 > hdr.end {
            return Err(Error::ShortPacket);
        }
        let mask = self.header_mask(&pkt[hdr.pn_off + 4..hdr.pn_off + 20]);
        let first = pkt[0] ^ (mask[0] & 0x0f);
        let pn_len = ((first & 0x03) as usize) + 1;
        if hdr.pn_off + pn_len + 16 > hdr.end {
            return Err(Error::ShortPacket);
        }
        let mut pn_bytes = [0u8; 4];
        for i in 0..pn_len {
            pn_bytes[i] = pkt[hdr.pn_off + i] ^ mask[1 + i];
        }
        let mut pn = 0u64;
        for &b in &pn_bytes[..pn_len] {
            pn = (pn << 8) | (b as u64);
        }

        let mut aad = Vec::with_capacity(hdr.pn_off + pn_len);
        aad.push(first);
        aad.extend_from_slice(&pkt[1..hdr.pn_off]);
        aad.extend_from_slice(&pn_bytes[..pn_len]);

        let ct_start = hdr.pn_off + pn_len;
        let tag_start = hdr.end - 16;
        let mut pt = pkt[ct_start..tag_start].to_vec();
        let tag = Tag::<Aes128Gcm>::from_slice(&pkt[tag_start..hdr.end]);
        let nonce = self.nonce(pn);
        self.aead
            .decrypt_in_place_detached(Nonce::<Aes128Gcm>::from_slice(&nonce), &aad, &mut pt, tag)
            .map_err(|_| Error::AuthFailed)?;

        Ok(OpenedInitial {
            scid: hdr.scid,
            pn,
            plaintext: pt,
        })
    }
}

struct InitialHeader<'a> {
    dcid: &'a [u8],
    scid: &'a [u8],
    pn_off: usize,
    end: usize,
}

struct OpenedInitial<'a> {
    scid: &'a [u8],
    pn: u64,
    plaintext: Vec<u8>,
}

/// Parses a QUIC v1 Initial long header without decrypting it.
fn parse_initial_header(b: &[u8]) -> Result<InitialHeader<'_>> {
    if b.len() < 7 || (b[0] & 0xf0) != 0xc0 || u32::from_be_bytes([b[1], b[2], b[3], b[4]]) != 1 {
        return Err(Error::MalformedHandshake);
    }
    let mut p = 5usize;
    let dcid_len = *b.get(p).ok_or(Error::ShortPacket)? as usize;
    p += 1;
    if dcid_len > 20 || p + dcid_len > b.len() {
        return Err(Error::ShortPacket);
    }
    let dcid = &b[p..p + dcid_len];
    p += dcid_len;

    let scid_len = *b.get(p).ok_or(Error::ShortPacket)? as usize;
    p += 1;
    if scid_len > 20 || p + scid_len > b.len() {
        return Err(Error::ShortPacket);
    }
    let scid = &b[p..p + scid_len];
    p += scid_len;

    let (token_len, n) = read_quic_varint(&b[p..]).ok_or(Error::ShortPacket)?;
    p += n;
    let token_len = usize::try_from(token_len).map_err(|_| Error::ShortPacket)?;
    if token_len > b.len().saturating_sub(p) {
        return Err(Error::ShortPacket);
    }
    p += token_len;

    let (length, n) = read_quic_varint(&b[p..]).ok_or(Error::ShortPacket)?;
    p += n;
    let length = usize::try_from(length).map_err(|_| Error::ShortPacket)?;
    if length < 20 || length > b.len().saturating_sub(p) {
        return Err(Error::ShortPacket);
    }
    Ok(InitialHeader {
        dcid,
        scid,
        pn_off: p,
        end: p + length,
    })
}

/// Extracts `(dcid, scid)` from any QUIC v1 long header packet (used by active-probe relay).
pub fn parse_long_header_cids(b: &[u8]) -> Option<(&[u8], &[u8])> {
    if b.len() < 7 || (b[0] & 0x80) == 0 || u32::from_be_bytes([b[1], b[2], b[3], b[4]]) != 1 {
        return None;
    }
    let mut p = 5usize;
    let dcid_len = *b.get(p)? as usize;
    p += 1;
    if dcid_len > 20 || p + dcid_len > b.len() {
        return None;
    }
    let dcid = &b[p..p + dcid_len];
    p += dcid_len;
    let scid_len = *b.get(p)? as usize;
    p += 1;
    if scid_len > 20 || p + scid_len > b.len() {
        return None;
    }
    let scid = &b[p..p + scid_len];
    Some((dcid, scid))
}

fn read_quic_varint(b: &[u8]) -> Option<(u64, usize)> {
    let first = *b.first()?;
    let len = 1usize << (first >> 6);
    if b.len() < len {
        return None;
    }
    let mut v = (first & 0x3f) as u64;
    for &byte in &b[1..len] {
        v = (v << 8) | (byte as u64);
    }
    Some((v, len))
}

fn append_quic_varint(out: &mut Vec<u8>, v: u64) {
    if v < (1 << 6) {
        out.push(v as u8);
    } else if v < (1 << 14) {
        out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
    } else if v < (1 << 30) {
        out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

fn append_quic_varint_2(out: &mut Vec<u8>, v: u64) {
    debug_assert!(v < (1 << 14));
    out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
}

fn append_crypto_frame(out: &mut Vec<u8>, offset: u64, data: &[u8]) {
    out.push(0x06);
    append_quic_varint(out, offset);
    append_quic_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

fn append_ack_frame(out: &mut Vec<u8>, pns: &[u64]) {
    let Some(&largest) = pns.iter().max() else {
        return;
    };
    let smallest = pns.iter().copied().min().unwrap_or(largest);
    out.push(0x02); // ACK
    append_quic_varint(out, largest);
    append_quic_varint(out, 0); // ack_delay
    append_quic_varint(out, 0); // ack_range_count = 0
    append_quic_varint(out, largest - smallest); // first_ack_range
}

fn extract_crypto_frames(mut b: &[u8]) -> Result<Vec<(u64, Vec<u8>)>> {
    let mut chunks = Vec::new();
    while !b.is_empty() {
        let typ = b[0];
        b = &b[1..];
        match typ {
            0x00 | 0x01 => {} // PADDING / PING
            0x02 | 0x03 => {
                // ACK / ACK_ECN
                let (_, n) = read_quic_varint(b).ok_or(Error::MalformedHandshake)?;
                b = &b[n..];
                let (_, n) = read_quic_varint(b).ok_or(Error::MalformedHandshake)?;
                b = &b[n..];
                let (range_count, n) = read_quic_varint(b).ok_or(Error::MalformedHandshake)?;
                b = &b[n..];
                let (_, n) = read_quic_varint(b).ok_or(Error::MalformedHandshake)?;
                b = &b[n..];
                for _ in 0..range_count.min(256) {
                    let (_, n) = read_quic_varint(b).ok_or(Error::MalformedHandshake)?;
                    b = &b[n..];
                    let (_, n) = read_quic_varint(b).ok_or(Error::MalformedHandshake)?;
                    b = &b[n..];
                }
                if typ == 0x03 {
                    for _ in 0..3 {
                        let (_, n) = read_quic_varint(b).ok_or(Error::MalformedHandshake)?;
                        b = &b[n..];
                    }
                }
            }
            0x06 => {
                let (offset, n) = read_quic_varint(b).ok_or(Error::MalformedHandshake)?;
                b = &b[n..];
                let (len, n) = read_quic_varint(b).ok_or(Error::MalformedHandshake)?;
                b = &b[n..];
                let len = usize::try_from(len).map_err(|_| Error::MalformedHandshake)?;
                if len > b.len() {
                    return Err(Error::MalformedHandshake);
                }
                chunks.push((offset, b[..len].to_vec()));
                b = &b[len..];
            }
            _ => return Err(Error::MalformedHandshake),
        }
    }
    Ok(chunks)
}

// ---- QUIC v1 Handshake Packet (`PROTOCOL.md` §8.2) ----

fn handshake_hp(psk: &[u8; 32], eph_c: &[u8; 32], eph_s: &[u8; 32]) -> Aes128 {
    let hk = Hkdf::<Sha256>::from_prk(psk).expect("32-byte PRK");
    let mut info = Vec::with_capacity(21 + 64);
    info.extend_from_slice(b"tsubasa handshake hp|");
    info.extend_from_slice(eph_c);
    info.extend_from_slice(eph_s);
    let mut key = Zeroizing::new([0u8; 16]);
    hk.expand(&info, key.as_mut()).expect("16-byte HKDF expand");
    Aes128::new_from_slice(key.as_ref()).expect("AES-128 key")
}

fn hello_tail_mask(psk: &[u8; 32], eph_c: &[u8; 32]) -> [u8; HELLO_TAIL] {
    let hk = Hkdf::<Sha256>::from_prk(psk).expect("32-byte PRK");
    let mut info = Vec::with_capacity(19 + 32);
    info.extend_from_slice(b"tsubasa hello tail|");
    info.extend_from_slice(eph_c);
    let mut mask = [0u8; HELLO_TAIL];
    hk.expand(&info, &mut mask).expect("64-byte HKDF expand");
    mask
}

fn handshake_header_len(dcid: &[u8], scid: &[u8]) -> usize {
    1 + 4 + 1 + dcid.len() + 1 + scid.len() + 2 + 4
}

fn build_handshake_packet(
    hp: &Aes128,
    dcid: &[u8],
    scid: &[u8],
    pn: u32,
    payload: &[u8],
    datagram_size: usize,
) -> Result<Vec<u8>> {
    let hdr = handshake_header_len(dcid, scid);
    if payload.len() != datagram_size.saturating_sub(hdr) || payload.len() < 16 {
        return Err(Error::InvalidConfig(
            "handshake packet payload must fill its datagram".into(),
        ));
    }
    let mut pkt = Vec::with_capacity(datagram_size);
    pkt.push(0xe3);
    pkt.extend_from_slice(&1u32.to_be_bytes());
    pkt.push(dcid.len() as u8);
    pkt.extend_from_slice(dcid);
    pkt.push(scid.len() as u8);
    pkt.extend_from_slice(scid);
    append_quic_varint_2(&mut pkt, (4 + payload.len()) as u64);
    let pn_off = pkt.len();
    pkt.extend_from_slice(&pn.to_be_bytes());
    pkt.extend_from_slice(payload);

    let sample: [u8; 16] = pkt[pn_off + 4..pn_off + 20].try_into().unwrap();
    let mask = aes128_encrypt_block(hp, &sample);
    pkt[0] ^= mask[0] & 0x0f;
    for i in 0..4 {
        pkt[pn_off + i] ^= mask[1 + i];
    }
    Ok(pkt)
}

fn parse_handshake_header(d: &[u8]) -> Result<(usize, usize)> {
    if d.len() < 7 || (d[0] & 0xf0) != 0xe0 || u32::from_be_bytes([d[1], d[2], d[3], d[4]]) != 1 {
        return Err(Error::MalformedHandshake);
    }
    let mut p = 5usize;
    let dl = *d.get(p).ok_or(Error::ShortPacket)? as usize;
    p += 1;
    if dl > 20 || p + dl > d.len() {
        return Err(Error::ShortPacket);
    }
    p += dl;
    let sl = *d.get(p).ok_or(Error::ShortPacket)? as usize;
    p += 1;
    if sl > 20 || p + sl > d.len() {
        return Err(Error::ShortPacket);
    }
    p += sl;
    let (length, n) = read_quic_varint(&d[p..]).ok_or(Error::ShortPacket)?;
    p += n;
    let length = usize::try_from(length).map_err(|_| Error::ShortPacket)?;
    if length < 20 || length > d.len().saturating_sub(p) {
        return Err(Error::ShortPacket);
    }
    Ok((p, p + length))
}

fn open_handshake_packet<'a>(hp: &Aes128, d: &'a [u8]) -> Result<(u32, &'a [u8])> {
    let (pn_off, end) = parse_handshake_header(d)?;
    if end != d.len() || pn_off + 20 > d.len() {
        return Err(Error::ShortPacket);
    }
    let sample: [u8; 16] = d[pn_off + 4..pn_off + 20].try_into().unwrap();
    let mask = aes128_encrypt_block(hp, &sample);
    if ((d[0] ^ (mask[0] & 0x0f)) & 0x03) != 3 {
        return Err(Error::MalformedHandshake);
    }
    let mut pnb = [0u8; 4];
    for i in 0..4 {
        pnb[i] = d[pn_off + i] ^ mask[1 + i];
    }
    Ok((u32::from_be_bytes(pnb), &d[pn_off + 4..end]))
}

// ---- TLS 1.3 ClientHello / ServerHello Codec (`PROTOCOL.md` §8.2) ----

fn append_ext(exts: &mut Vec<u8>, typ: u16, body: &[u8]) {
    exts.extend_from_slice(&typ.to_be_bytes());
    exts.extend_from_slice(&(body.len() as u16).to_be_bytes());
    exts.extend_from_slice(body);
}

fn build_quic_transport_params() -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    let mut push_int = |id: u64, val: u64| {
        append_quic_varint(&mut out, id);
        let mut tmp = Vec::with_capacity(8);
        append_quic_varint(&mut tmp, val);
        append_quic_varint(&mut out, tmp.len() as u64);
        out.extend_from_slice(&tmp);
    };
    push_int(0x01, 30_000); // max_idle_timeout = 30s
    push_int(0x03, 1472); // max_udp_payload_size
    push_int(0x04, 15_728_640); // initial_max_data
    push_int(0x05, 6_291_456); // initial_max_stream_data_bidi_local
    push_int(0x06, 6_291_456); // initial_max_stream_data_bidi_remote
    push_int(0x07, 6_291_456); // initial_max_stream_data_uni
    push_int(0x08, 100); // initial_max_streams_bidi
    push_int(0x09, 103); // initial_max_streams_uni
    push_int(0x0a, 3); // ack_delay_exponent
    push_int(0x0b, 25); // max_ack_delay
    // initial_source_connection_id (0x0f) = empty
    append_quic_varint(&mut out, 0x0f);
    append_quic_varint(&mut out, 0);
    out
}

fn build_client_hello(
    sni: &str,
    ek: &[u8],
    eph_c: &[u8; 32],
    ech_nonce: &[u8; 12],
    ech_sealed: &[u8],
) -> Result<Vec<u8>> {
    let random = random_bytes::<32>()?;
    let ech_cfg_id = random_bytes::<1>()?[0];
    let ech_enc = random_bytes::<32>()?;

    let mut exts = Vec::with_capacity(1700);

    // 0x0000 server_name
    if !sni.is_empty() {
        let host = sni.as_bytes();
        let mut sni_body = Vec::with_capacity(5 + host.len());
        sni_body.extend_from_slice(&((3 + host.len()) as u16).to_be_bytes());
        sni_body.push(0x00);
        sni_body.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_body.extend_from_slice(host);
        append_ext(&mut exts, 0x0000, &sni_body);
    }
    // 0x0017 extended_master_secret
    append_ext(&mut exts, 0x0017, &[]);
    // 0x0023 session_ticket
    append_ext(&mut exts, 0x0023, &[]);
    // 0x000d signature_algorithms
    let sig_algs: [u16; 8] = [
        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
    ];
    let mut sig_body = Vec::with_capacity(2 + sig_algs.len() * 2);
    sig_body.extend_from_slice(&((sig_algs.len() * 2) as u16).to_be_bytes());
    for s in sig_algs {
        sig_body.extend_from_slice(&s.to_be_bytes());
    }
    append_ext(&mut exts, 0x000d, &sig_body);
    // 0x0010 ALPN = h3
    append_ext(&mut exts, 0x0010, &[0x00, 0x03, 0x02, b'h', b'3']);
    // 0x0005 status_request
    append_ext(&mut exts, 0x0005, &[0x01, 0x00, 0x00, 0x00, 0x00]);
    // 0x0012 signed_certificate_timestamp
    append_ext(&mut exts, 0x0012, &[]);
    // 0x0033 key_share: X25519MLKEM768 (0x11ec) + X25519 (0x001d)
    let mut ks_body = Vec::with_capacity(2 + 4 + HYBRID_CLIENT_SHARE_LEN + 4 + X25519_SHARE_LEN);
    let shares_len = (4 + HYBRID_CLIENT_SHARE_LEN + 4 + X25519_SHARE_LEN) as u16;
    ks_body.extend_from_slice(&shares_len.to_be_bytes());
    ks_body.extend_from_slice(&GROUP_X25519_MLKEM768.to_be_bytes());
    ks_body.extend_from_slice(&(HYBRID_CLIENT_SHARE_LEN as u16).to_be_bytes());
    ks_body.extend_from_slice(ek);
    ks_body.extend_from_slice(eph_c);
    ks_body.extend_from_slice(&GROUP_X25519.to_be_bytes());
    ks_body.extend_from_slice(&(X25519_SHARE_LEN as u16).to_be_bytes());
    ks_body.extend_from_slice(eph_c);
    append_ext(&mut exts, 0x0033, &ks_body);
    // 0x002d psk_key_exchange_modes
    append_ext(&mut exts, 0x002d, &[0x01, 0x01]);
    // 0x002b supported_versions (TLS 1.3)
    append_ext(&mut exts, 0x002b, &[0x02, 0x03, 0x04]);
    // 0x001b compress_certificate (brotli)
    append_ext(&mut exts, 0x001b, &[0x02, 0x00, 0x02]);
    // 0x0039 quic_transport_parameters
    let tp = build_quic_transport_params();
    append_ext(&mut exts, 0x0039, &tp);
    // 0x000a supported_groups
    let groups: [u16; 4] = [GROUP_X25519_MLKEM768, GROUP_X25519, 0x0017, 0x0018];
    let mut grp_body = Vec::with_capacity(2 + groups.len() * 2);
    grp_body.extend_from_slice(&((groups.len() * 2) as u16).to_be_bytes());
    for g in groups {
        grp_body.extend_from_slice(&g.to_be_bytes());
    }
    append_ext(&mut exts, 0x000a, &grp_body);
    // 0xfe0d encrypted_client_hello (outer placeholder carrying nonce || sealed)
    let ech_payload_len = ECH_NONCE_LEN + ech_sealed.len();
    let mut ech_body = Vec::with_capacity(1 + 2 + 2 + 1 + 2 + 32 + 2 + ech_payload_len);
    ech_body.push(0x00); // outer
    ech_body.extend_from_slice(&0x0001u16.to_be_bytes()); // HKDF-SHA256
    ech_body.extend_from_slice(&0x0001u16.to_be_bytes()); // AES-128-GCM
    ech_body.push(ech_cfg_id);
    ech_body.extend_from_slice(&(ech_enc.len() as u16).to_be_bytes());
    ech_body.extend_from_slice(&ech_enc);
    ech_body.extend_from_slice(&(ech_payload_len as u16).to_be_bytes());
    ech_body.extend_from_slice(ech_nonce);
    ech_body.extend_from_slice(ech_sealed);
    append_ext(&mut exts, 0xfe0d, &ech_body);

    let mut body = Vec::with_capacity(64 + exts.len());
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    body.extend_from_slice(&random);
    body.push(0); // empty legacy_session_id for QUIC
    body.extend_from_slice(&((OFFERED_CIPHER_SUITES.len() * 2) as u16).to_be_bytes());
    for cs in OFFERED_CIPHER_SUITES {
        body.extend_from_slice(&cs.to_be_bytes());
    }
    body.extend_from_slice(&[0x01, 0x00]); // legacy_compression_methods
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let body_len = body.len();
    let mut msg = Vec::with_capacity(4 + body_len);
    msg.push(0x01); // ClientHello
    msg.push(((body_len >> 16) & 0xff) as u8);
    msg.push(((body_len >> 8) & 0xff) as u8);
    msg.push((body_len & 0xff) as u8);
    msg.extend_from_slice(&body);
    Ok(msg)
}

struct ParsedClientHello {
    session_id: Vec<u8>,
    cipher_suite: u16,
    init: HybridInit,
}

enum ClientHelloParse {
    Incomplete,
    NotOurs,
    Ok(ParsedClientHello),
}

fn parse_client_hello(buf: &[u8]) -> ClientHelloParse {
    if buf.len() < 4 {
        return ClientHelloParse::Incomplete;
    }
    if buf[0] != 0x01 {
        return ClientHelloParse::NotOurs;
    }
    let msg_len = ((buf[1] as usize) << 16) | ((buf[2] as usize) << 8) | (buf[3] as usize);
    if msg_len > MAX_HELLO {
        return ClientHelloParse::NotOurs;
    }
    if buf.len() < 4 + msg_len {
        return ClientHelloParse::Incomplete;
    }
    let b = &buf[4..4 + msg_len];
    let mut p = 0usize;
    // legacy_version (2) + random (32)
    if b.len() < 35 {
        return ClientHelloParse::NotOurs;
    }
    p += 34;
    let sid_len = b[p] as usize;
    p += 1;
    if p + sid_len + 2 > b.len() {
        return ClientHelloParse::NotOurs;
    }
    let session_id = b[p..p + sid_len].to_vec();
    p += sid_len;

    let cs_len = u16::from_be_bytes([b[p], b[p + 1]]) as usize;
    p += 2;
    if cs_len == 0 || !cs_len.is_multiple_of(2) || p + cs_len + 1 > b.len() {
        return ClientHelloParse::NotOurs;
    }
    let mut chosen_suite = None;
    for chunk in b[p..p + cs_len].as_chunks::<2>().0 {
        let cs = u16::from_be_bytes(*chunk);
        if chosen_suite.is_none() && OFFERED_CIPHER_SUITES.contains(&cs) {
            chosen_suite = Some(cs);
        }
    }
    let Some(cipher_suite) = chosen_suite else {
        return ClientHelloParse::NotOurs;
    };
    p += cs_len;

    let comp_len = b[p] as usize;
    p += 1;
    if p + comp_len + 2 > b.len() {
        return ClientHelloParse::NotOurs;
    }
    p += comp_len;

    let exts_len = u16::from_be_bytes([b[p], b[p + 1]]) as usize;
    p += 2;
    if p + exts_len != b.len() {
        return ClientHelloParse::NotOurs;
    }
    let mut exts = &b[p..p + exts_len];
    let mut hybrid_share: Option<&[u8]> = None;
    let mut x25519_share: Option<&[u8]> = None;
    let mut ech_payload: Option<&[u8]> = None;

    while !exts.is_empty() {
        if exts.len() < 4 {
            return ClientHelloParse::NotOurs;
        }
        let typ = u16::from_be_bytes([exts[0], exts[1]]);
        let len = u16::from_be_bytes([exts[2], exts[3]]) as usize;
        if 4 + len > exts.len() {
            return ClientHelloParse::NotOurs;
        }
        let body = &exts[4..4 + len];
        exts = &exts[4 + len..];

        match typ {
            0x0033 => {
                // key_share
                if body.len() < 2 {
                    return ClientHelloParse::NotOurs;
                }
                let list_len = u16::from_be_bytes([body[0], body[1]]) as usize;
                if 2 + list_len != body.len() {
                    return ClientHelloParse::NotOurs;
                }
                let mut ks = &body[2..];
                while !ks.is_empty() {
                    if ks.len() < 4 {
                        return ClientHelloParse::NotOurs;
                    }
                    let grp = u16::from_be_bytes([ks[0], ks[1]]);
                    let klen = u16::from_be_bytes([ks[2], ks[3]]) as usize;
                    if 4 + klen > ks.len() {
                        return ClientHelloParse::NotOurs;
                    }
                    let key = &ks[4..4 + klen];
                    ks = &ks[4 + klen..];
                    if grp == GROUP_X25519_MLKEM768 && klen == HYBRID_CLIENT_SHARE_LEN {
                        hybrid_share = Some(key);
                    } else if grp == GROUP_X25519 && klen == X25519_SHARE_LEN {
                        x25519_share = Some(key);
                    }
                }
            }
            0xfe0d => {
                // outer encrypted_client_hello
                if body.len() < 1 + 2 + 2 + 1 + 2 {
                    return ClientHelloParse::NotOurs;
                }
                if body[0] != 0 {
                    return ClientHelloParse::NotOurs;
                }
                let enc_len = u16::from_be_bytes([body[6], body[7]]) as usize;
                let off = 8 + enc_len;
                if off + 2 > body.len() {
                    return ClientHelloParse::NotOurs;
                }
                let plen = u16::from_be_bytes([body[off], body[off + 1]]) as usize;
                if off + 2 + plen != body.len() {
                    return ClientHelloParse::NotOurs;
                }
                ech_payload = Some(&body[off + 2..]);
            }
            _ => {}
        }
    }

    let (Some(hs), Some(xs), Some(payload)) = (hybrid_share, x25519_share, ech_payload) else {
        return ClientHelloParse::NotOurs;
    };
    if !ECH_PAYLOAD_LENS.contains(&payload.len()) {
        return ClientHelloParse::NotOurs;
    }
    let ek = &hs[..HYBRID_KEM_KEY_SIZE];
    let eph_c = &hs[HYBRID_KEM_KEY_SIZE..];
    if eph_c != xs {
        return ClientHelloParse::NotOurs;
    }
    let mut x25519 = [0u8; 32];
    x25519.copy_from_slice(eph_c);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&payload[..ECH_NONCE_LEN]);
    let sealed = payload[ECH_NONCE_LEN..].to_vec();

    ClientHelloParse::Ok(ParsedClientHello {
        session_id,
        cipher_suite,
        init: HybridInit {
            x25519,
            kem_key: ek.to_vec(),
            nonce,
            sealed,
        },
    })
}

fn build_server_hello(
    session_id: &[u8],
    cipher_suite: u16,
    ct: &[u8],
    eph_s: &[u8; 32],
) -> Result<Vec<u8>> {
    let mut random = random_bytes::<32>()?;
    if random == HRR_RANDOM || &random[24..31] == b"DOWNGRD" {
        random[0] ^= 0x55;
    }

    let mut exts = Vec::with_capacity(6 + 4 + 4 + HYBRID_SERVER_SHARE_LEN);
    append_ext(&mut exts, 0x002b, &[0x03, 0x04]);
    let mut ks = Vec::with_capacity(4 + HYBRID_SERVER_SHARE_LEN);
    ks.extend_from_slice(&GROUP_X25519_MLKEM768.to_be_bytes());
    ks.extend_from_slice(&(HYBRID_SERVER_SHARE_LEN as u16).to_be_bytes());
    ks.extend_from_slice(ct);
    ks.extend_from_slice(eph_s);
    append_ext(&mut exts, 0x0033, &ks);

    let mut body = Vec::with_capacity(40 + session_id.len() + exts.len());
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    body.extend_from_slice(&random);
    body.push(session_id.len() as u8);
    body.extend_from_slice(session_id);
    body.extend_from_slice(&cipher_suite.to_be_bytes());
    body.push(0x00); // compression = null
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let body_len = body.len();
    let mut msg = Vec::with_capacity(4 + body_len);
    msg.push(0x02); // ServerHello
    msg.push(((body_len >> 16) & 0xff) as u8);
    msg.push(((body_len >> 8) & 0xff) as u8);
    msg.push((body_len & 0xff) as u8);
    msg.extend_from_slice(&body);
    Ok(msg)
}

struct ParsedServerHello {
    suite: u16,
    ct: Vec<u8>,
    eph_s: [u8; 32],
}

fn parse_server_hello(buf: &[u8]) -> Result<ParsedServerHello> {
    if buf.len() < 4 || buf[0] != 0x02 {
        return Err(Error::MalformedHandshake);
    }
    let msg_len = ((buf[1] as usize) << 16) | ((buf[2] as usize) << 8) | (buf[3] as usize);
    if 4 + msg_len != buf.len() {
        return Err(Error::MalformedHandshake);
    }
    let b = &buf[4..];
    if b.len() < 38 {
        return Err(Error::MalformedHandshake);
    }
    if u16::from_be_bytes([b[0], b[1]]) != 0x0303 {
        return Err(Error::MalformedHandshake);
    }
    if b[2..34] == HRR_RANDOM {
        return Err(Error::MalformedHandshake);
    }
    let sid_len = b[34] as usize;
    let mut p = 35 + sid_len;
    if sid_len != 0 || p + 5 > b.len() {
        return Err(Error::MalformedHandshake);
    }
    let cs = u16::from_be_bytes([b[p], b[p + 1]]);
    if !OFFERED_CIPHER_SUITES.contains(&cs) {
        return Err(Error::MalformedHandshake);
    }
    p += 2;
    if b[p] != 0 {
        return Err(Error::MalformedHandshake);
    }
    p += 1;
    let exts_len = u16::from_be_bytes([b[p], b[p + 1]]) as usize;
    p += 2;
    if p + exts_len != b.len() {
        return Err(Error::MalformedHandshake);
    }
    let mut exts = &b[p..];
    let mut tls13 = false;
    let mut share: Option<&[u8]> = None;

    while !exts.is_empty() {
        if exts.len() < 4 {
            return Err(Error::MalformedHandshake);
        }
        let typ = u16::from_be_bytes([exts[0], exts[1]]);
        let len = u16::from_be_bytes([exts[2], exts[3]]) as usize;
        if 4 + len > exts.len() {
            return Err(Error::MalformedHandshake);
        }
        let body = &exts[4..4 + len];
        exts = &exts[4 + len..];
        match typ {
            0x002b => {
                if body == [0x03, 0x04] {
                    tls13 = true;
                }
            }
            0x0033 => {
                if body.len() != 4 + HYBRID_SERVER_SHARE_LEN {
                    return Err(Error::MalformedHandshake);
                }
                let grp = u16::from_be_bytes([body[0], body[1]]);
                let klen = u16::from_be_bytes([body[2], body[3]]) as usize;
                if grp == GROUP_X25519_MLKEM768 && klen == HYBRID_SERVER_SHARE_LEN {
                    share = Some(&body[4..]);
                }
            }
            _ => {}
        }
    }
    if !tls13 {
        return Err(Error::MalformedHandshake);
    }
    let share = share.ok_or(Error::MalformedHandshake)?;
    let ct = share[..HYBRID_KEM_CIPHER_SIZE].to_vec();
    let mut eph_s = [0u8; 32];
    eph_s.copy_from_slice(&share[HYBRID_KEM_CIPHER_SIZE..]);
    Ok(ParsedServerHello {
        suite: cs,
        ct,
        eph_s,
    })
}

// ---- CRYPTO Stream Reassembler ----

#[derive(Default)]
struct CryptoAssembler {
    chunks: BTreeMap<u64, Vec<u8>>,
    assembled: Vec<u8>,
}

impl CryptoAssembler {
    fn push(&mut self, offset: u64, data: Vec<u8>) -> bool {
        let Some(end) = offset.checked_add(data.len() as u64) else {
            return false;
        };
        if end as usize > MAX_HELLO {
            return false;
        }
        if !data.is_empty() {
            self.chunks.entry(offset).or_insert(data);
        }
        while let Some((&off, _)) = self.chunks.first_key_value() {
            let cur = self.assembled.len() as u64;
            if off > cur {
                break;
            }
            let (_, chunk) = self.chunks.pop_first().unwrap();
            let skip = (cur - off) as usize;
            if skip < chunk.len() {
                self.assembled.extend_from_slice(&chunk[skip..]);
            }
        }
        true
    }

    fn data(&self) -> &[u8] {
        &self.assembled
    }
}

// ---- Client QUIC-Look Handshake Driver (`PROTOCOL.md` §8.2-8.3) ----

/// Client-side state for one 1-RTT QUIC-look handshake.
pub struct QuicClientHandshake {
    psk: Zeroizing<[u8; 32]>,
    initiator: HybridInitiator,
    dcid: [u8; CONN_ID_LEN],
    client_keys: InitialKeys,
    server_keys: InitialKeys,
    hello: Vec<u8>,
    next_pn: u32,
    datagram_size: usize,
    inits: Vec<Vec<u8>>,
    hs: Vec<Vec<u8>>,
    server_scid: Vec<u8>,
    server_pn: u64,
    suite: u16,
    reply_hp: Option<Aes128>,
}

fn push_held(list: &mut Vec<Vec<u8>>, pkt: &[u8], max: usize) {
    if list.iter().any(|existing| existing.as_slice() == pkt) {
        return;
    }
    if list.len() >= max {
        list.remove(0);
    }
    list.push(pkt.to_vec());
}

impl QuicClientHandshake {
    pub fn new(psk: [u8; 32], caps: u64, sni: &str, path_join: Option<PathJoin>) -> Result<Self> {
        let mut initiator = HybridInitiator::new(psk, caps)?;
        if let Some(join) = path_join {
            initiator.for_path(join);
        }
        let len_pick = (random_bytes::<1>()?[0] as usize) % ECH_PAYLOAD_LENS.len();
        let ech_payload_len = ECH_PAYLOAD_LENS[len_pick];
        let hi = initiator.init(ech_payload_len - ECH_NONCE_LEN)?;
        let hello = build_client_hello(sni, &hi.kem_key, &hi.x25519, &hi.nonce, &hi.sealed)?;
        let dcid = random_bytes::<CONN_ID_LEN>()?;
        let (client_keys, server_keys) = InitialKeys::derive_pair(&dcid);
        Ok(Self {
            psk: Zeroizing::new(psk),
            initiator,
            dcid,
            client_keys,
            server_keys,
            hello,
            next_pn: 0,
            datagram_size: DEFAULT_HANDSHAKE_DATAGRAM,
            inits: Vec::new(),
            hs: Vec::new(),
            server_scid: Vec::new(),
            server_pn: 0,
            suite: 0,
            reply_hp: None,
        })
    }

    /// Encodes the ClientHello into a fresh flight of 1250-byte QUIC v1 Initial datagrams
    /// with advancing packet numbers (used for both initial flight and retransmissions).
    pub fn next_flight(&mut self) -> Result<Vec<Vec<u8>>> {
        // Initial header overhead with 8B DCID, 0B SCID, 0B token, 2B length, 4B PN, 16B tag:
        // 1 + 4 + 1 + 8 + 1 + 0 + 1 + 2 + 4 + 16 = 38 bytes.
        let hdr_and_tag = 1 + 4 + 1 + self.dcid.len() + 1 + 1 + 2 + 4 + 16;
        let max_plain = self.datagram_size.saturating_sub(hdr_and_tag);
        let mut out = Vec::new();
        let mut off = 0usize;
        while off < self.hello.len() {
            // CRYPTO frame header takes at most 1 + 2 + 2 = 5 bytes.
            let chunk_cap = max_plain.saturating_sub(5);
            let take = (self.hello.len() - off).min(chunk_cap);
            let mut plain = Vec::with_capacity(max_plain);
            append_crypto_frame(&mut plain, off as u64, &self.hello[off..off + take]);
            if plain.len() < max_plain {
                plain.resize(max_plain, 0x00); // PADDING to exact 1250B datagram
            }
            let pn = self.next_pn;
            self.next_pn = self.next_pn.wrapping_add(1);
            let pkt = self.client_keys.seal_initial(&self.dcid, &[], pn, &plain)?;
            debug_assert_eq!(pkt.len(), self.datagram_size);
            out.push(pkt);
            off += take;
        }
        Ok(out)
    }

    /// Feeds one incoming server UDP datagram (Initial and/or Handshake packets, coalesced
    /// or separate, in any order). Returns `Ok(Some(session))` once both ServerHello and an
    /// authentic Handshake reply arrive.
    pub fn feed(&mut self, mut datagram: &[u8]) -> Result<Option<Session>> {
        let mut added = false;
        while !datagram.is_empty() {
            let end = match datagram[0] & 0xf0 {
                0xc0 => match parse_initial_header(datagram) {
                    Ok(hdr) => {
                        push_held(&mut self.inits, &datagram[..hdr.end], MAX_HELD_INITIALS);
                        hdr.end
                    }
                    Err(_) => 0,
                },
                0xe0 => match parse_handshake_header(datagram) {
                    Ok((_, end)) => {
                        push_held(&mut self.hs, &datagram[..end], MAX_HELD_HANDSHAKES);
                        end
                    }
                    Err(_) => 0,
                },
                _ => 0,
            };
            if end == 0 {
                break;
            }
            added = true;
            datagram = &datagram[end..];
        }
        if !added {
            return Ok(None);
        }

        let tail_mask = hello_tail_mask(&self.psk, self.initiator.x25519_pub());
        let mut kept = Vec::with_capacity(self.inits.len());
        let inits = std::mem::take(&mut self.inits);
        for init_pkt in inits {
            match self.try_initial(&init_pkt, &tail_mask) {
                Ok((Some(sess), _)) => {
                    self.inits = kept;
                    return Ok(Some(sess));
                }
                Ok((None, keep)) => {
                    if keep {
                        kept.push(init_pkt);
                    }
                }
                Err(e) => {
                    self.inits = kept;
                    return Err(e);
                }
            }
        }
        self.inits = kept;
        Ok(None)
    }

    fn try_initial(
        &mut self,
        init_pkt: &[u8],
        tail_mask: &[u8; HELLO_TAIL],
    ) -> Result<(Option<Session>, bool)> {
        let Ok(opened) = self.server_keys.open_initial(init_pkt) else {
            return Ok((None, false));
        };
        let Ok(chunks) = extract_crypto_frames(&opened.plaintext) else {
            return Ok((None, false));
        };
        let mut asm = CryptoAssembler::default();
        for (off, data) in chunks {
            if !asm.push(off, data) {
                return Ok((None, false));
            }
        }
        let stream = asm.data();
        if stream.len() < 4 || stream[0] != 0x02 {
            return Ok((None, false));
        }
        let need =
            4 + (((stream[1] as usize) << 16) | ((stream[2] as usize) << 8) | (stream[3] as usize));
        if need < stream.len() || need - stream.len() > HELLO_TAIL {
            return Ok((None, false));
        }
        let missing = need - stream.len();

        for hs_pkt in &self.hs {
            if hs_pkt.len() < HELLO_TAIL {
                continue;
            }
            let mut hello = Vec::with_capacity(need);
            hello.extend_from_slice(stream);
            for i in (HELLO_TAIL - missing)..HELLO_TAIL {
                hello.push(hs_pkt[hs_pkt.len() - HELLO_TAIL + i] ^ tail_mask[i]);
            }
            let Ok(sh) = parse_server_hello(&hello) else {
                continue;
            };
            let hp = handshake_hp(&self.psk, self.initiator.x25519_pub(), &sh.eph_s);
            let Ok((pn, body)) = open_handshake_packet(&hp, hs_pkt) else {
                continue;
            };
            if pn != 0 || body.len() < ECH_NONCE_LEN + HYBRID_REPLY_MIN + HELLO_TAIL {
                continue;
            }
            let reply_body = &body[..body.len() - HELLO_TAIL];
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&reply_body[..ECH_NONCE_LEN]);
            let reply = HybridReply {
                x25519: sh.eph_s,
                kem_cipher: sh.ct,
                nonce,
                sealed: reply_body[ECH_NONCE_LEN..].to_vec(),
            };
            match self.initiator.finish(&reply) {
                Ok(sess) => {
                    self.server_scid = opened.scid.to_vec();
                    self.server_pn = opened.pn;
                    self.suite = sh.suite;
                    self.reply_hp = Some(hp);
                    return Ok((Some(sess), true));
                }
                Err(Error::AuthFailed | Error::ShortPacket) => continue,
                Err(e) => return Err(e),
            }
        }
        Ok((None, true))
    }

    /// Builds the browser-shaped client second flight (Initial ACK + Handshake ACK +
    /// Handshake Finished) sent after the server's answer completes the handshake.
    pub fn second_flight(&mut self) -> Result<Vec<Vec<u8>>> {
        let Some(hp) = &self.reply_hp else {
            return Ok(Vec::new());
        };
        let mut ack = Vec::with_capacity(12);
        append_ack_frame(&mut ack, &[self.server_pn]);

        let hdr = handshake_header_len(&self.server_scid, &[]);
        let ack_body_len = 8 + ((random_bytes::<1>()?[0] as usize) % 12) + 16;
        let mut ack_body = vec![0u8; ack_body_len];
        getrandom::fill(&mut ack_body).map_err(|_| Error::RandomFailed)?;
        let hs_ack =
            build_handshake_packet(hp, &self.server_scid, &[], 0, &ack_body, hdr + ack_body_len)?;

        let init_target = self.datagram_size.saturating_sub(hs_ack.len());
        let init_hdr_and_tag = 1 + 4 + 1 + self.server_scid.len() + 1 + 1 + 2 + 4 + 16;
        let target_plain = init_target.saturating_sub(init_hdr_and_tag).max(ack.len());
        if ack.len() < target_plain {
            ack.resize(target_plain, 0x00);
        }
        let pn = self.next_pn;
        self.next_pn = self.next_pn.wrapping_add(1);
        let mut dg1 = self
            .client_keys
            .seal_initial(&self.server_scid, &[], pn, &ack)?;
        dg1.extend_from_slice(&hs_ack);

        let hash_len = if self.suite == 0x1302 { 48 } else { 32 };
        let fin_body_len = 4 + (4 + hash_len + 16) - 1;
        let mut fin_body = vec![0u8; fin_body_len];
        getrandom::fill(&mut fin_body).map_err(|_| Error::RandomFailed)?;
        let dg2 =
            build_handshake_packet(hp, &self.server_scid, &[], 1, &fin_body, hdr + fin_body_len)?;
        Ok(vec![dg1, dg2])
    }
}

// ---- Server QUIC-Look Acceptor (`PROTOCOL.md` §8.2-8.3) ----

/// Result of feeding a non-short-header datagram into [`QuicAcceptor`].
pub enum AcceptOutcome {
    /// Waiting for more Initial packets to complete the ClientHello.
    Incomplete,
    /// Authenticated Tsubasa session (or additional multipath `PathJoin`) accepted.
    Accepted {
        replies: Vec<Vec<u8>>,
        session: Box<Session>,
        key_idx: usize,
        path_join: Option<PathJoin>,
    },
    /// Retransmitted flight for an already-accepted handshake: resend cached reply (within 3x cap).
    Retransmit(Vec<Vec<u8>>),
    /// Not a Tsubasa handshake: forward all buffered datagrams to the fallback HTTP/3 site.
    NotOurs(Vec<Vec<u8>>),
}

struct PendingFlight {
    created: Instant,
    server_keys: InitialKeys,
    client_keys: InitialKeys,
    assembler: CryptoAssembler,
    recv_pns: Vec<u64>,
    raw_buffered: Vec<Vec<u8>>,
    bytes_in: usize,
    bytes_out: usize,
    cached_reply: Option<Vec<Vec<u8>>>,
}

/// Server-side reassembler & responder for QUIC-look hybrid handshakes.
pub struct QuicAcceptor {
    flights: HashMap<(SocketAddr, Vec<u8>), PendingFlight>,
    rejected: HashMap<(SocketAddr, Vec<u8>), Instant>,
    issued: HashMap<[u8; CONN_ID_LEN], Instant>,
    datagram_size: usize,
}

impl Default for QuicAcceptor {
    fn default() -> Self {
        Self::new()
    }
}

impl QuicAcceptor {
    pub fn new() -> Self {
        Self {
            flights: HashMap::new(),
            rejected: HashMap::new(),
            issued: HashMap::new(),
            datagram_size: DEFAULT_HANDSHAKE_DATAGRAM,
        }
    }

    pub fn prune(&mut self) {
        let now = Instant::now();
        self.flights
            .retain(|_, f| now.saturating_duration_since(f.created) <= ACCEPTOR_TTL);
        self.rejected
            .retain(|_, at| now.saturating_duration_since(*at) <= ACCEPTOR_TTL);
        self.issued
            .retain(|_, at| now.saturating_duration_since(*at) <= ACCEPTOR_TTL);
    }

    fn reject_flight(&mut self, key: (SocketAddr, Vec<u8>)) -> AcceptOutcome {
        let buffered = self
            .flights
            .remove(&key)
            .map(|f| f.raw_buffered)
            .unwrap_or_default();
        let now = Instant::now();
        if self.rejected.len() >= ACCEPTOR_MAX_REJECTED && !self.rejected.contains_key(&key) {
            self.rejected
                .retain(|_, at| now.saturating_duration_since(*at) <= ACCEPTOR_TTL);
            if self.rejected.len() >= ACCEPTOR_MAX_REJECTED
                && let Some(oldest) = self
                    .rejected
                    .iter()
                    .min_by_key(|(_, at)| **at)
                    .map(|(k, _)| k.clone())
            {
                self.rejected.remove(&oldest);
            }
        }
        self.rejected.insert(key, now);
        AcceptOutcome::NotOurs(buffered)
    }

    pub fn feed(
        &mut self,
        peer: SocketAddr,
        datagram: &[u8],
        responder: &Responder,
    ) -> AcceptOutcome {
        if let Some((dcid, _)) = parse_long_header_cids(datagram)
            && dcid.len() == CONN_ID_LEN
        {
            let cid: [u8; CONN_ID_LEN] = dcid.try_into().unwrap();
            if let Some(&at) = self.issued.get(&cid)
                && at.elapsed() <= ACCEPTOR_TTL
            {
                return AcceptOutcome::Incomplete;
            }
        }
        let Ok(hdr) = parse_initial_header(datagram) else {
            return AcceptOutcome::NotOurs(vec![datagram.to_vec()]);
        };
        if hdr.dcid.len() < 8 {
            return AcceptOutcome::NotOurs(vec![datagram.to_vec()]);
        }

        let key = (peer, hdr.dcid.to_vec());
        if let Some(&at) = self.rejected.get(&key) {
            if at.elapsed() <= ACCEPTOR_TTL {
                return AcceptOutcome::NotOurs(vec![datagram.to_vec()]);
            }
            self.rejected.remove(&key);
        }

        if self.flights.len() >= ACCEPTOR_MAX_ENTRIES && !self.flights.contains_key(&key) {
            self.prune();
            if self.flights.len() >= ACCEPTOR_MAX_ENTRIES {
                // Evict the oldest unaccepted pending flight so incomplete-Initial floods
                // cannot lock out genuine clients for ACCEPTOR_TTL.
                let victim = self
                    .flights
                    .iter()
                    .filter(|(_, f)| f.cached_reply.is_none())
                    .min_by_key(|(_, f)| f.created)
                    .map(|(k, _)| k.clone());
                if let Some(victim) = victim {
                    self.flights.remove(&victim);
                } else {
                    return AcceptOutcome::NotOurs(vec![datagram.to_vec()]);
                }
            }
        }

        let entry = self.flights.entry(key.clone()).or_insert_with(|| {
            let (client_keys, server_keys) = InitialKeys::derive_pair(hdr.dcid);
            PendingFlight {
                created: Instant::now(),
                server_keys,
                client_keys,
                assembler: CryptoAssembler::default(),
                recv_pns: Vec::new(),
                raw_buffered: Vec::new(),
                bytes_in: 0,
                bytes_out: 0,
                cached_reply: None,
            }
        });

        entry.bytes_in = entry.bytes_in.saturating_add(datagram.len());
        if let Some(cached) = &entry.cached_reply {
            let need: usize = cached.iter().map(Vec::len).sum();
            if entry.bytes_out + need <= 3 * entry.bytes_in {
                entry.bytes_out += need;
                return AcceptOutcome::Retransmit(cached.clone());
            }
            return AcceptOutcome::Incomplete;
        }
        if entry.raw_buffered.len() < 16 {
            entry.raw_buffered.push(datagram.to_vec());
        }

        let Ok(opened) = entry.client_keys.open_initial(datagram) else {
            return self.reject_flight(key);
        };
        let client_scid = opened.scid.to_vec();
        if !entry.recv_pns.contains(&opened.pn) && entry.recv_pns.len() < 32 {
            entry.recv_pns.push(opened.pn);
        }
        let Ok(chunks) = extract_crypto_frames(&opened.plaintext) else {
            return self.reject_flight(key);
        };
        for (off, data) in chunks {
            if !entry.assembler.push(off, data) {
                return self.reject_flight(key);
            }
        }

        match parse_client_hello(entry.assembler.data()) {
            ClientHelloParse::Incomplete => AcceptOutcome::Incomplete,
            ClientHelloParse::NotOurs => self.reject_flight(key),
            ClientHelloParse::Ok(ch) => {
                let server_scid_len = CONN_ID_LEN;
                let hs_hdr = handshake_header_len(&client_scid, &[0u8; CONN_ID_LEN]);
                let reply_sealed_len = self
                    .datagram_size
                    .saturating_sub(hs_hdr)
                    .saturating_sub(HELLO_TAIL)
                    .saturating_sub(ECH_NONCE_LEN);
                let Ok((reply, sess, key_idx, path_join)) =
                    responder.accept_hybrid_path(&ch.init, None, reply_sealed_len)
                else {
                    return self.reject_flight(key);
                };

                let Some(psk) = responder.psk_at(key_idx) else {
                    return self.reject_flight(key);
                };
                let server_scid = if let Some(pj) = path_join {
                    conn_id(psk, pj.sid, pj.path)
                } else {
                    conn_id(psk, sess.id(), 0)
                };
                debug_assert_eq!(server_scid.len(), server_scid_len);

                let Ok(sh_msg) = build_server_hello(
                    &ch.session_id,
                    ch.cipher_suite,
                    &reply.kem_cipher,
                    &reply.x25519,
                ) else {
                    return self.reject_flight(key);
                };
                if sh_msg.len() < HELLO_TAIL {
                    return self.reject_flight(key);
                }

                // Datagram 1: QUIC v1 Initial carrying ACK + ServerHello.
                let mut init_plain = Vec::with_capacity(sh_msg.len() + 32);
                append_ack_frame(&mut init_plain, &entry.recv_pns);
                append_crypto_frame(&mut init_plain, 0, &sh_msg);
                let init_hdr_and_tag =
                    1 + 4 + 1 + client_scid.len() + 1 + server_scid.len() + 1 + 2 + 4 + 16;
                let target_plain = self.datagram_size.saturating_sub(init_hdr_and_tag);
                if init_plain.len() < target_plain {
                    init_plain.resize(target_plain, 0x00);
                }
                let Ok(dg1) =
                    entry
                        .server_keys
                        .seal_initial(&client_scid, &server_scid, 0, &init_plain)
                else {
                    return self.reject_flight(key);
                };

                // Datagram 2: QUIC v1 Handshake carrying nonce || sealed || masked(ServerHello tail).
                let hp = handshake_hp(psk, &ch.init.x25519, &reply.x25519);
                let tail_mask = hello_tail_mask(psk, &ch.init.x25519);
                let mut hs_payload =
                    Vec::with_capacity(ECH_NONCE_LEN + reply.sealed.len() + HELLO_TAIL);
                hs_payload.extend_from_slice(&reply.nonce);
                hs_payload.extend_from_slice(&reply.sealed);
                let tail_start = sh_msg.len() - HELLO_TAIL;
                for i in 0..HELLO_TAIL {
                    hs_payload.push(sh_msg[tail_start + i] ^ tail_mask[i]);
                }
                let Ok(dg2) = build_handshake_packet(
                    &hp,
                    &client_scid,
                    &server_scid,
                    0,
                    &hs_payload,
                    self.datagram_size,
                ) else {
                    return self.reject_flight(key);
                };

                let replies = vec![dg1, dg2];
                let reply_bytes: usize = replies.iter().map(Vec::len).sum();
                entry.raw_buffered.clear();
                entry.cached_reply = Some(replies.clone());
                let send_now = if entry.bytes_out + reply_bytes <= 3 * entry.bytes_in {
                    entry.bytes_out += reply_bytes;
                    replies
                } else {
                    Vec::new()
                };
                self.issued.insert(server_scid, Instant::now());
                AcceptOutcome::Accepted {
                    replies: send_now,
                    session: Box::new(sess),
                    key_idx,
                    path_join,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::CAPABILITIES_DEFAULT;

    #[test]
    fn rfc9001_initial_keys_match_appendix_a1() {
        // RFC 9001 Appendix A.1 test vector DCID = 0x8394c8f03e515708.
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let (prk, _) = Hkdf::<Sha256>::extract(Some(&QUIC_V1_SALT), &dcid);
        let prk_arr: [u8; 32] = prk.into();
        let mut client_in = [0u8; 32];
        hkdf_expand_label(&prk_arr, b"client in", &mut client_in);
        assert_eq!(
            client_in,
            [
                0xc0, 0x0c, 0xf1, 0x51, 0xca, 0x5b, 0xe0, 0x75, 0xed, 0x0e, 0xbf, 0xb5, 0xc8, 0x03,
                0x23, 0xc4, 0x2d, 0x6b, 0x7d, 0xb6, 0x78, 0x81, 0x28, 0x9a, 0xf4, 0x00, 0x8f, 0x1f,
                0x6c, 0x35, 0x7a, 0xea,
            ]
        );
        let mut key = [0u8; 16];
        let mut iv = [0u8; 12];
        let mut hp = [0u8; 16];
        hkdf_expand_label(&client_in, b"quic key", &mut key);
        hkdf_expand_label(&client_in, b"quic iv", &mut iv);
        hkdf_expand_label(&client_in, b"quic hp", &mut hp);
        assert_eq!(
            key,
            [
                0x1f, 0x36, 0x96, 0x13, 0xdd, 0x76, 0xd5, 0x46, 0x77, 0x30, 0xef, 0xcb, 0xe3, 0xb1,
                0xa2, 0x2d,
            ]
        );
        assert_eq!(
            iv,
            [
                0xfa, 0x04, 0x4b, 0x2f, 0x42, 0xa3, 0xfd, 0x3b, 0x46, 0xfb, 0x25, 0x5c
            ]
        );
        assert_eq!(
            hp,
            [
                0x9f, 0x50, 0x44, 0x9e, 0x04, 0xa0, 0xe8, 0x10, 0x28, 0x3a, 0x1e, 0x99, 0x33, 0xad,
                0xed, 0xd2,
            ]
        );
    }

    #[test]
    fn quic_look_handshake_and_short_header_roundtrip() {
        let psk = [0x33u8; 32];
        let resp = Responder::new(vec![psk], CAPABILITIES_DEFAULT);
        let mut acceptor = QuicAcceptor::new();
        let mut cli =
            QuicClientHandshake::new(psk, CAPABILITIES_DEFAULT, "www.cloudflare.com", None)
                .unwrap();

        let flight = cli.next_flight().unwrap();
        assert_eq!(flight.len(), 2);
        assert!(flight.iter().all(|d| d.len() == DEFAULT_HANDSHAKE_DATAGRAM));

        let peer: SocketAddr = "127.0.0.1:44444".parse().unwrap();
        // Deliver out of order to verify CRYPTO reassembly.
        assert!(matches!(
            acceptor.feed(peer, &flight[1], &resp),
            AcceptOutcome::Incomplete
        ));
        let (replies, srv_sess) = match acceptor.feed(peer, &flight[0], &resp) {
            AcceptOutcome::Accepted {
                replies,
                session,
                key_idx,
                path_join,
            } => {
                assert_eq!(key_idx, 0);
                assert!(path_join.is_none());
                (replies, session)
            }
            _ => panic!("expected Accepted"),
        };
        assert_eq!(replies.len(), 2);

        // Retransmission returns cached reply without re-accepting.
        let retry = cli.next_flight().unwrap();
        assert!(matches!(
            acceptor.feed(peer, &retry[0], &resp),
            AcceptOutcome::Retransmit(_)
        ));

        // Deliver server replies in reverse order (Handshake before Initial).
        assert!(cli.feed(&replies[1]).unwrap().is_none());
        let cli_sess = cli.feed(&replies[0]).unwrap().expect("completed session");
        assert_eq!(cli_sess.id(), srv_sess.id());
        assert!(cli_sess.upgraded());
        assert!(srv_sess.upgraded());

        // Short-header data packets both ways.
        let c_shaper = QuicDataShaper::new(&psk, true);
        let s_shaper = QuicDataShaper::new(&psk, false);

        let c_inner = cli_sess.seal(b"ping-from-client");
        let c_wire = c_shaper.wrap(&c_inner).unwrap();
        assert_eq!(c_wire.len(), c_inner.len() + DATA_OVERHEAD_CLIENT);
        assert_eq!(s_shaper.peek_sid(&c_wire), Some(cli_sess.id()));
        let c_unwrapped = s_shaper.unwrap(&c_wire).unwrap();
        assert_eq!(
            srv_sess.open_packet(&c_unwrapped).unwrap().0,
            b"ping-from-client"
        );

        let s_inner = srv_sess.seal(b"pong-from-server");
        let s_wire = s_shaper.wrap(&s_inner).unwrap();
        assert_eq!(s_wire.len(), s_inner.len() + DATA_OVERHEAD_SERVER);
        assert_eq!(c_shaper.peek_sid(&s_wire), Some(srv_sess.id()));
        let s_unwrapped = c_shaper.unwrap(&s_wire).unwrap();
        assert_eq!(
            cli_sess.open_packet(&s_unwrapped).unwrap().0,
            b"pong-from-server"
        );
    }

    #[test]
    fn quic_acceptor_reject_flood_does_not_starve_genuine_clients() {
        let psk = [0x44u8; 32];
        let resp = Responder::new(vec![psk], CAPABILITIES_DEFAULT);
        let mut acceptor = QuicAcceptor::new();

        // 1. Flood > ACCEPTOR_MAX_ENTRIES bogus QUIC Initials carrying non-ClientHello CRYPTO
        //    frames (rejected immediately as NotOurs).
        let attacker: SocketAddr = "198.51.100.9:50000".parse().unwrap();
        let mut bogus_crypto = Vec::new();
        append_crypto_frame(&mut bogus_crypto, 0, &[0x99, 0x00, 0x00, 0x04, 1, 2, 3, 4]);
        for i in 0..(ACCEPTOR_MAX_ENTRIES + 200) {
            let dcid = (i as u64).to_be_bytes();
            let (client_keys, _) = InitialKeys::derive_pair(&dcid);
            let bogus = client_keys
                .seal_initial(&dcid, &[], 0, &bogus_crypto)
                .unwrap();
            assert!(matches!(
                acceptor.feed(attacker, &bogus, &resp),
                AcceptOutcome::NotOurs(_)
            ));
        }

        // 2. Flood > ACCEPTOR_MAX_ENTRIES incomplete QUIC Initials (valid PADDING only).
        for i in 0..(ACCEPTOR_MAX_ENTRIES + 200) {
            let dcid = (0x8000_0000_0000_0000u64 | i as u64).to_be_bytes();
            let (client_keys, _) = InitialKeys::derive_pair(&dcid);
            let incomplete = client_keys
                .seal_initial(&dcid, &[], 0, &[0x00; 32])
                .unwrap();
            assert!(matches!(
                acceptor.feed(attacker, &incomplete, &resp),
                AcceptOutcome::Incomplete
            ));
        }

        // Genuine client must still complete handshake immediately.
        let mut cli =
            QuicClientHandshake::new(psk, CAPABILITIES_DEFAULT, "www.cloudflare.com", None)
                .unwrap();
        let flight = cli.next_flight().unwrap();
        let peer: SocketAddr = "127.0.0.1:45555".parse().unwrap();
        assert!(matches!(
            acceptor.feed(peer, &flight[0], &resp),
            AcceptOutcome::Incomplete
        ));
        assert!(matches!(
            acceptor.feed(peer, &flight[1], &resp),
            AcceptOutcome::Accepted { .. }
        ));
    }
}
