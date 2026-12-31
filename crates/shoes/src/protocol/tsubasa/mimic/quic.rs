//! QUIC v1 Initial/Handshake packet protection, short-header + 0-RTT data shaper, and frame codecs.

use aes::Aes128;
use aes::cipher::KeyInit as BlockKeyInit;
use aes_gcm::{
    Aes128Gcm,
    aead::{AeadInPlace, Nonce, Tag},
};
use hkdf::Hkdf;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::protocol::tsubasa::crypto::{HEADER_SIZE, SHORT_HEADER};
use crate::protocol::tsubasa::{Error, Result};

use super::{
    CONN_ID_LEN, DATA_OVERHEAD_CLIENT, DATA_OVERHEAD_SERVER, EARLY_HEADER, HELLO_TAIL,
    QUIC_V1_SALT, SHORT_HDR_INNER, SHORT_SAMPLE, aes128_encrypt_block, hkdf_expand_label,
};

// ---- QUIC Short-Header & 0-RTT Data Shaper (`PROTOCOL.md` §8.4, §8.7) ----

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

/// Computes the 4-byte flow discriminator derived from `(psk, ephC)` (`CapBack`).
pub(super) fn flow_id(psk: &[u8; 32], x25519: &[u8; 32]) -> [u8; 4] {
    let hk = Hkdf::<Sha256>::from_prk(psk).expect("32-byte PRK");
    let mut info = Vec::with_capacity(18 + 32);
    info.extend_from_slice(b"tsubasa quic flow|");
    info.extend_from_slice(x25519);
    let mut out = [0u8; 4];
    hk.expand(&info, &mut out).expect("4-byte HKDF expand");
    out
}

/// Computes the 8-byte QUIC connection ID for a `Back` flow (`CapBack`).
pub(super) fn path_conn_id(
    psk: &[u8; 32],
    x25519: &[u8; 32],
    sid: u32,
    path: u8,
) -> [u8; CONN_ID_LEN] {
    let shaper = QuicDataShaper::new(psk, false);
    let hdr = [
        (sid >> 24) as u8,
        (sid >> 16) as u8,
        (sid >> 8) as u8,
        sid as u8,
        path & 0x7f,
    ];
    let fid = flow_id(psk, x25519);
    shaper.flow_conn_id(&fid, &hdr)
}

/// Reports whether `b` is a QUIC v1 0-RTT early data packet carried behind a `Back` hello.
#[inline]
pub fn is_early(b: &[u8]) -> bool {
    b.len() > EARLY_HEADER
        && (b[0] & 0xf0) == 0xd0
        && u32::from_be_bytes([b[1], b[2], b[3], b[4]]) == 1
        && b[5] == CONN_ID_LEN as u8
        && b[6 + CONN_ID_LEN] == 0
        && (u16::from_be_bytes([b[EARLY_HEADER - 2], b[EARLY_HEADER - 1]]) as usize)
            == (0x4000 | (b.len() - EARLY_HEADER))
}

/// Wraps and unwraps Tsubasa data packets in QUIC short-header (and 0-RTT early) form.
#[derive(Clone)]
pub struct QuicDataShaper {
    hp: Aes128,
    cid: Aes128,
    client: bool,
    flow: Option<[u8; 4]>,
    inner: usize,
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
            flow: None,
            inner: SHORT_HDR_INNER,
        }
    }

    /// Returns a copy configured for `Cap312` 8-byte short data packet headers.
    pub fn with_short(&self) -> Self {
        let mut s = self.clone();
        s.inner = SHORT_HEADER;
        s
    }

    /// Returns a copy configured with a per-flow CID discriminator (`CapBack`).
    pub(super) fn with_flow(&self, flow: [u8; 4]) -> Self {
        let mut s = self.clone();
        s.flow = Some(flow);
        s
    }

    pub fn overhead(&self) -> usize {
        if self.client {
            DATA_OVERHEAD_CLIENT
        } else {
            DATA_OVERHEAD_SERVER
        }
    }

    fn id_block(&self, hdr: &[u8], flow: Option<&[u8; 4]>) -> [u8; 16] {
        let mut blk = [0u8; 16];
        blk[..4].copy_from_slice(&hdr[..4]);
        blk[4] = hdr[4] & 0x7f;
        if let Some(f) = flow {
            blk[5] = 1;
            blk[6..10].copy_from_slice(f);
        }
        aes128_encrypt_block(&self.cid, &blk)
    }

    fn conn_id_from_hdr(&self, hdr: &[u8]) -> [u8; CONN_ID_LEN] {
        let enc = self.id_block(hdr, None);
        let mut id = [0u8; CONN_ID_LEN];
        id.copy_from_slice(&enc[..CONN_ID_LEN]);
        id
    }

    fn flow_conn_id(&self, flow: &[u8; 4], hdr: &[u8]) -> [u8; CONN_ID_LEN] {
        let enc = self.id_block(hdr, Some(flow));
        let mut id = [0u8; CONN_ID_LEN];
        id[..4].copy_from_slice(flow);
        id[4..8].copy_from_slice(&enc[..4]);
        id
    }

    fn known(&self, id: &[u8], hdr: &[u8]) -> bool {
        let a = self.conn_id_from_hdr(hdr);
        let flow: [u8; 4] = id[..4].try_into().unwrap();
        let b = self.flow_conn_id(&flow, hdr);
        (a.ct_eq(id).unwrap_u8() | b.ct_eq(id).unwrap_u8()) == 1
    }

    fn mask(&self, sample: &[u8]) -> [u8; 16] {
        let blk: [u8; 16] = sample[..SHORT_SAMPLE].try_into().unwrap();
        aes128_encrypt_block(&self.hp, &blk)
    }

    /// Wraps a sealed Tsubasa data packet (`header[inner] | sealed[>=16]`).
    pub fn wrap(&self, pkt: &[u8]) -> Result<Vec<u8>> {
        if pkt.len() < self.inner + SHORT_SAMPLE {
            return Err(Error::ShortPacket);
        }
        let m = self.mask(&pkt[self.inner..self.inner + SHORT_SAMPLE]);
        let mut out = Vec::with_capacity(self.overhead() + pkt.len());
        out.push(0x40 | (m[self.inner] & 0x1f));
        if self.client {
            let id = match &self.flow {
                Some(f) => self.flow_conn_id(f, pkt),
                None => self.conn_id_from_hdr(pkt),
            };
            out.extend_from_slice(&id);
        }
        let at = out.len();
        out.extend_from_slice(pkt);
        for i in 0..self.inner {
            out[at + i] ^= m[i];
        }
        Ok(out)
    }

    /// Wraps a sealed Tsubasa data packet as a 0-RTT early packet behind a `Back` ClientHello.
    pub fn wrap_early(&self, dcid: &[u8; CONN_ID_LEN], pkt: &[u8]) -> Result<Vec<u8>> {
        if pkt.len() < self.inner + SHORT_SAMPLE || pkt.len() > 0x3fff {
            return Err(Error::ShortPacket);
        }
        let m = self.mask(&pkt[self.inner..self.inner + SHORT_SAMPLE]);
        let mut out = Vec::with_capacity(EARLY_HEADER + pkt.len());
        out.push(0xd0 | (m[self.inner] & 0x0f));
        out.extend_from_slice(&1u32.to_be_bytes());
        out.push(CONN_ID_LEN as u8);
        out.extend_from_slice(dcid);
        out.push(0);
        out.extend_from_slice(&(0x4000u16 | pkt.len() as u16).to_be_bytes());
        let at = out.len();
        out.extend_from_slice(pkt);
        for i in 0..self.inner {
            out[at + i] ^= m[i];
        }
        Ok(out)
    }

    fn header_at(&self, wire: &[u8]) -> Option<usize> {
        let at = if !self.client && is_early(wire) {
            EARLY_HEADER
        } else if wire.is_empty() || (wire[0] & 0xc0) != 0x40 {
            return None;
        } else if self.client {
            1
        } else {
            DATA_OVERHEAD_CLIENT
        };
        (wire.len() >= at + self.inner + SHORT_SAMPLE).then_some(at)
    }

    fn unmasked_header(&self, wire: &[u8]) -> Option<([u8; HEADER_SIZE], usize)> {
        let at = self.header_at(wire)?;
        let m = self.mask(&wire[at + self.inner..at + self.inner + SHORT_SAMPLE]);
        let mut hdr = [0u8; HEADER_SIZE];
        for i in 0..self.inner {
            hdr[i] = wire[at + i] ^ m[i];
        }
        if at == DATA_OVERHEAD_CLIENT && !self.known(&wire[1..at], &hdr) {
            return None;
        }
        Some((hdr, at))
    }

    /// Unwraps a QUIC short-header (or server-side 0-RTT early) data packet.
    pub fn unwrap(&self, wire: &[u8]) -> Result<Vec<u8>> {
        let Some((hdr, at)) = self.unmasked_header(wire) else {
            return Err(Error::AuthFailed);
        };
        let mut out = wire[at..].to_vec();
        out[..self.inner].copy_from_slice(&hdr[..self.inner]);
        Ok(out)
    }

    /// Peeks the 32-bit session ID of a short-header (or 0-RTT early) data packet.
    pub fn peek_sid(&self, wire: &[u8]) -> Option<u32> {
        let (hdr, _) = self.unmasked_header(wire)?;
        Some(u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]))
    }
}

// ---- RFC 9001 QUIC v1 Initial Packet Protection ----

pub(super) struct InitialKeys {
    aead: Aes128Gcm,
    iv: [u8; 12],
    hp: Aes128,
}

impl InitialKeys {
    pub(super) fn derive_pair(dcid: &[u8]) -> (Self, Self) {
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

    pub(super) fn seal_initial(
        &self,
        dcid: &[u8],
        scid: &[u8],
        token: &[u8],
        pn: u32,
        payload: &[u8],
    ) -> Result<Vec<u8>> {
        // Always use a 4-byte packet number so the HP sample starts right after pn.
        let mut pkt = Vec::with_capacity(64 + token.len() + payload.len());
        pkt.push(0xc3);
        pkt.extend_from_slice(&1u32.to_be_bytes());
        pkt.push(dcid.len() as u8);
        pkt.extend_from_slice(dcid);
        pkt.push(scid.len() as u8);
        pkt.extend_from_slice(scid);
        append_quic_varint(&mut pkt, token.len() as u64);
        pkt.extend_from_slice(token);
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

    pub(super) fn open_initial<'a>(&self, pkt: &'a [u8]) -> Result<OpenedInitial<'a>> {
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

pub(super) struct InitialHeader<'a> {
    pub(super) dcid: &'a [u8],
    pub(super) scid: &'a [u8],
    pub(super) pn_off: usize,
    pub(super) end: usize,
}

pub(super) struct OpenedInitial<'a> {
    pub(super) scid: &'a [u8],
    pub(super) pn: u64,
    pub(super) plaintext: Vec<u8>,
}

/// Parses a QUIC v1 Initial long header without decrypting it.
pub(super) fn parse_initial_header(b: &[u8]) -> Result<InitialHeader<'_>> {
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

/// Reports whether a datagram begins with a valid QUIC v1 long header.
pub fn is_quic_long_header(b: &[u8]) -> bool {
    parse_long_header_cids(b).is_some()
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

pub(super) fn read_quic_varint(b: &[u8]) -> Option<(u64, usize)> {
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

pub(super) fn append_quic_varint(out: &mut Vec<u8>, v: u64) {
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

pub(super) fn append_quic_varint_2(out: &mut Vec<u8>, v: u64) {
    debug_assert!(v < (1 << 14));
    out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
}

pub(super) fn append_crypto_frame(out: &mut Vec<u8>, offset: u64, data: &[u8]) {
    out.push(0x06);
    append_quic_varint(out, offset);
    append_quic_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

pub(super) fn append_ack_frame(out: &mut Vec<u8>, pns: &[u64]) {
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

pub(super) fn extract_crypto_frames(mut b: &[u8]) -> Result<Vec<(u64, Vec<u8>)>> {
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

pub(super) fn handshake_hp(psk: &[u8; 32], eph_c: &[u8; 32], eph_s: &[u8; 32]) -> Aes128 {
    let hk = Hkdf::<Sha256>::from_prk(psk).expect("32-byte PRK");
    let mut info = Vec::with_capacity(21 + 64);
    info.extend_from_slice(b"tsubasa handshake hp|");
    info.extend_from_slice(eph_c);
    info.extend_from_slice(eph_s);
    let mut key = Zeroizing::new([0u8; 16]);
    hk.expand(&info, key.as_mut()).expect("16-byte HKDF expand");
    Aes128::new_from_slice(key.as_ref()).expect("AES-128 key")
}

pub(super) fn hello_tail_mask(psk: &[u8; 32], eph_c: &[u8; 32]) -> [u8; HELLO_TAIL] {
    let hk = Hkdf::<Sha256>::from_prk(psk).expect("32-byte PRK");
    let mut info = Vec::with_capacity(19 + 32);
    info.extend_from_slice(b"tsubasa hello tail|");
    info.extend_from_slice(eph_c);
    let mut mask = [0u8; HELLO_TAIL];
    hk.expand(&info, &mut mask).expect("64-byte HKDF expand");
    mask
}

pub(super) fn handshake_header_len(dcid: &[u8], scid: &[u8]) -> usize {
    1 + 4 + 1 + dcid.len() + 1 + scid.len() + 2 + 4
}

pub(super) fn build_handshake_packet(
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

pub(super) fn parse_handshake_header(d: &[u8]) -> Result<(usize, usize)> {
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

pub(super) fn open_handshake_packet<'a>(hp: &Aes128, d: &'a [u8]) -> Result<(u32, &'a [u8])> {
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
