//! QUIC v1 Initial/Handshake packet protection, short-header data shaper, and frame codecs.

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

use crate::{Error, Result};

use super::{
    CONN_ID_LEN, DATA_OVERHEAD_CLIENT, DATA_OVERHEAD_SERVER, HELLO_TAIL, QUIC_V1_SALT,
    SHORT_HDR_INNER, SHORT_SAMPLE, aes128_encrypt_block, hkdf_expand_label, random_bytes,
};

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
        pn: u32,
        payload: &[u8],
    ) -> Result<Vec<u8>> {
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
