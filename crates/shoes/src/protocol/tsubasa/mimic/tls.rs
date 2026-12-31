//! Chrome-shaped TLS 1.3 ClientHello/ServerHello codec and CRYPTO stream reassembler.

use std::collections::BTreeMap;

use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::protocol::tsubasa::crypto::{HYBRID_KEM_CIPHER_SIZE, HYBRID_KEM_KEY_SIZE, HybridInit};
use crate::protocol::tsubasa::{Error, Result};

use super::quic::append_quic_varint;
use super::{
    ECH_NONCE_LEN, ECH_PAYLOAD_LENS, EXT_EARLY_DATA, EXT_PRE_SHARED_KEY, GROUP_X25519,
    GROUP_X25519_MLKEM768, HRR_RANDOM, HYBRID_CLIENT_SHARE_LEN, HYBRID_SERVER_SHARE_LEN, MAX_HELLO,
    OFFERED_CIPHER_SUITES, X25519_SHARE_LEN, random_bytes,
};

// ---- TLS 1.3 ClientHello / ServerHello Codec (`PROTOCOL.md` §8.2) ----

pub(super) fn given_before(name: &str) -> (usize, usize) {
    const GOOGLE_NAMES: [&str; 5] = [
        "google.com",
        "googleapis.com",
        "gstatic.com",
        "youtube.com",
        "ytimg.com",
    ];
    for suffix in GOOGLE_NAMES {
        if name == suffix
            || (name.len() > suffix.len()
                && name.ends_with(suffix)
                && name.as_bytes()[name.len() - suffix.len() - 1] == b'.')
        {
            return (416 + name.len(), 70);
        }
    }
    (192, 0)
}

fn offer_ticket(ticket: &[u8]) -> Result<Vec<u8>> {
    let age = random_bytes::<4>()?;
    let binder = random_bytes::<32>()?;
    let mut b = Vec::with_capacity(2 + 2 + ticket.len() + 4 + 2 + 1 + 32);
    b.extend_from_slice(&((2 + ticket.len() + age.len()) as u16).to_be_bytes());
    b.extend_from_slice(&(ticket.len() as u16).to_be_bytes());
    b.extend_from_slice(ticket);
    b.extend_from_slice(&age);
    b.extend_from_slice(&((1 + binder.len()) as u16).to_be_bytes());
    b.push(binder.len() as u8);
    b.extend_from_slice(&binder);
    Ok(b)
}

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

pub(super) fn build_client_hello(
    sni: &str,
    ek: &[u8],
    eph_c: &[u8; 32],
    ech_nonce: &[u8; 12],
    ech_sealed: &[u8],
    returns: bool,
) -> Result<Vec<u8>> {
    let random = random_bytes::<32>()?;
    let ech_cfg_id = random_bytes::<1>()?[0];
    let mut alone_raw = Zeroizing::new(random_bytes::<32>()?);
    let alone_x25519 = PublicKey::from(&StaticSecret::from(*alone_raw)).to_bytes();
    alone_raw.zeroize();
    let mut enc_raw = Zeroizing::new(random_bytes::<32>()?);
    let ech_enc = PublicKey::from(&StaticSecret::from(*enc_raw)).to_bytes();
    enc_raw.zeroize();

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
    ks_body.extend_from_slice(&alone_x25519);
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
    if returns {
        append_ext(&mut exts, EXT_EARLY_DATA, &[]);
        let (ticket_len, _) = given_before(sni);
        let mut ticket = vec![0u8; ticket_len];
        getrandom::fill(&mut ticket).map_err(|_| Error::RandomFailed)?;
        let psk_body = offer_ticket(&ticket)?;
        append_ext(&mut exts, EXT_PRE_SHARED_KEY, &psk_body);
    }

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

pub(super) struct ParsedClientHello {
    pub(super) session_id: Vec<u8>,
    pub(super) cipher_suite: u16,
    pub(super) server_name: String,
    pub(super) returns: bool,
    pub(super) init: HybridInit,
}

pub(super) enum ClientHelloParse {
    Incomplete,
    NotOurs,
    Ok(ParsedClientHello),
}

pub(super) fn parse_client_hello(buf: &[u8]) -> ClientHelloParse {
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
    let mut server_name = String::new();
    let mut returns = false;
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
            0x0000 => {
                if body.len() >= 5 {
                    let list_len = u16::from_be_bytes([body[0], body[1]]) as usize;
                    if 2 + list_len <= body.len() && body[2] == 0x00 {
                        let name_len = u16::from_be_bytes([body[3], body[4]]) as usize;
                        if 5 + name_len <= body.len()
                            && let Ok(name) = std::str::from_utf8(&body[5..5 + name_len])
                        {
                            server_name = name.to_string();
                        }
                    }
                }
            }
            EXT_PRE_SHARED_KEY => {
                returns = true;
            }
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

    let (Some(hs), Some(_xs), Some(payload)) = (hybrid_share, x25519_share, ech_payload) else {
        return ClientHelloParse::NotOurs;
    };
    if !ECH_PAYLOAD_LENS.contains(&payload.len()) {
        return ClientHelloParse::NotOurs;
    }
    let ek = &hs[..HYBRID_KEM_KEY_SIZE];
    let eph_c = &hs[HYBRID_KEM_KEY_SIZE..];
    let mut x25519 = [0u8; 32];
    x25519.copy_from_slice(eph_c);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&payload[..ECH_NONCE_LEN]);
    let sealed = payload[ECH_NONCE_LEN..].to_vec();

    ClientHelloParse::Ok(ParsedClientHello {
        session_id,
        cipher_suite,
        server_name,
        returns,
        init: HybridInit {
            x25519,
            kem_key: ek.to_vec(),
            nonce,
            sealed,
        },
    })
}

pub(super) fn build_server_hello(
    session_id: &[u8],
    cipher_suite: u16,
    ct: &[u8],
    eph_s: &[u8; 32],
    ticket: bool,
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
    if ticket {
        append_ext(&mut exts, EXT_PRE_SHARED_KEY, &[0x00, 0x00]);
    }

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

pub(super) struct ParsedServerHello {
    pub(super) suite: u16,
    pub(super) ct: Vec<u8>,
    pub(super) eph_s: [u8; 32],
}

pub(super) fn parse_server_hello(buf: &[u8]) -> Result<ParsedServerHello> {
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
pub(super) struct CryptoAssembler {
    chunks: BTreeMap<u64, Vec<u8>>,
    assembled: Vec<u8>,
}

impl CryptoAssembler {
    pub(super) fn push(&mut self, offset: u64, data: Vec<u8>) -> bool {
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

    pub(super) fn data(&self) -> &[u8] {
        &self.assembled
    }
}
