//! Client and server 1-RTT QUIC-look handshake state machines (`PROTOCOL.md` §8.2-8.3).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Instant;

use aes::Aes128;
#[cfg(test)]
use hkdf::Hkdf;
#[cfg(test)]
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::protocol::tsubasa::crypto::{
    HYBRID_REPLY_MIN, HybridInitiator, HybridReply, PathJoin, Responder, Session,
};
use crate::protocol::tsubasa::{Error, Result};

use super::quic::{
    InitialKeys, QuicDataShaper, append_ack_frame, append_crypto_frame, build_handshake_packet,
    conn_id, extract_crypto_frames, flow_id, handshake_header_len, handshake_hp, hello_tail_mask,
    open_handshake_packet, parse_handshake_header, parse_initial_header, parse_long_header_cids,
    path_conn_id,
};
use super::tls::{
    ClientHelloParse, CryptoAssembler, build_client_hello, build_server_hello, given_before,
    parse_client_hello, parse_server_hello,
};
use super::{
    ACCEPTOR_MAX_BYTES, ACCEPTOR_MAX_DATAGRAM, ACCEPTOR_MAX_ENTRIES, ACCEPTOR_MAX_REJECTED,
    ACCEPTOR_RESEND_GAP, ACCEPTOR_TTL, CONN_ID_LEN, DEFAULT_HANDSHAKE_DATAGRAM, ECH_NONCE_LEN,
    ECH_PAYLOAD_LENS, HELLO_TAIL, MAX_HELD_HANDSHAKES, MAX_HELD_INITIALS, random_bytes,
};
#[cfg(test)]
use super::{DATA_OVERHEAD_CLIENT, DATA_OVERHEAD_SERVER, QUIC_V1_SALT, hkdf_expand_label};

// ---- Client QUIC-Look Handshake Driver (`PROTOCOL.md` §8.2-8.3) ----

/// Client-side state for one 1-RTT QUIC-look handshake.
pub struct QuicClientHandshake {
    psk: Zeroizing<[u8; 32]>,
    initiator: HybridInitiator,
    dcid: [u8; CONN_ID_LEN],
    token: Vec<u8>,
    returns: bool,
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
    pub fn new(
        psk: [u8; 32],
        caps: u64,
        sni: &str,
        path_join: Option<PathJoin>,
        returns: bool,
    ) -> Result<Self> {
        let mut initiator = HybridInitiator::new(psk, caps)?;
        if let Some(join) = path_join {
            initiator.for_path(join);
        }
        let len_pick = (random_bytes::<1>()?[0] as usize) % ECH_PAYLOAD_LENS.len();
        let ech_payload_len = ECH_PAYLOAD_LENS[len_pick];
        let hi = initiator.init(ech_payload_len - ECH_NONCE_LEN)?;
        let hello =
            build_client_hello(sni, &hi.kem_key, &hi.x25519, &hi.nonce, &hi.sealed, returns)?;
        let mut token = Vec::new();
        if returns {
            let (_, token_len) = given_before(sni);
            if token_len > 0 {
                token.resize(token_len, 0);
                getrandom::fill(&mut token).map_err(|_| Error::RandomFailed)?;
            }
        }
        let dcid = random_bytes::<CONN_ID_LEN>()?;
        let (client_keys, server_keys) = InitialKeys::derive_pair(&dcid);
        Ok(Self {
            psk: Zeroizing::new(psk),
            initiator,
            dcid,
            token,
            returns,
            client_keys,
            server_keys,
            hello,
            next_pn: 1,
            datagram_size: DEFAULT_HANDSHAKE_DATAGRAM,
            inits: Vec::new(),
            hs: Vec::new(),
            server_scid: Vec::new(),
            server_pn: 0,
            suite: 0x1301,
            reply_hp: None,
        })
    }

    pub fn early(&self, shaper: &QuicDataShaper, pkt: &[u8]) -> Result<Vec<u8>> {
        shaper.wrap_early(&self.dcid, pkt)
    }

    pub fn flow_shaper(&self, short: bool) -> QuicDataShaper {
        let mut d = QuicDataShaper::new(&self.psk, true);
        if short {
            d = d.with_short();
        }
        d.with_flow(flow_id(&self.psk, self.initiator.x25519_pub()))
    }

    pub fn gone(&self) -> bool {
        self.initiator.gone()
    }

    /// Encodes the ClientHello into a fresh flight of 1250-byte QUIC v1 Initial datagrams
    /// with advancing packet numbers (used for both initial flight and retransmissions).
    pub fn next_flight(&mut self) -> Result<Vec<Vec<u8>>> {
        // Initial header overhead with 8B DCID, 0B SCID, 0B token, 2B length, 4B PN, 16B tag:
        // 1 + 4 + 1 + 8 + 1 + 0 + 1 + 2 + 4 + 16 = 38 bytes.
        let tok_varint = if self.token.len() < 64 { 1 } else { 2 };
        let hdr_and_tag =
            1 + 4 + 1 + self.dcid.len() + 1 + tok_varint + self.token.len() + 2 + 4 + 16;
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
            let pkt = self
                .client_keys
                .seal_initial(&self.dcid, &[], &self.token, pn, &plain)?;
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

    /// Builds the browser-shaped client second flight (Chrome 159: Initial ACK + Handshake ACK
    /// + Handshake Finished, or single coalesced datagram when returning).
    pub fn second_flight(&mut self) -> Result<Vec<Vec<u8>>> {
        let Some(hp) = &self.reply_hp else {
            return Ok(Vec::new());
        };
        let mut ack = Vec::with_capacity(12);
        append_ack_frame(&mut ack, &[self.server_pn]);

        let hdr = handshake_header_len(&self.server_scid, &[]);
        let build_hs = |pn: u32, frames: usize| -> Result<Vec<u8>> {
            let body_len = frames + 16 - 3;
            let mut body = vec![0u8; body_len];
            getrandom::fill(&mut body).map_err(|_| Error::RandomFailed)?;
            build_handshake_packet(hp, &self.server_scid, &[], pn, &body, hdr + body_len)
        };
        let init_hdr_and_tag =
            1 + 4 + 1 + self.server_scid.len() + 1 + 1 + self.token.len() + 2 + 4 + 16;
        let pn = self.next_pn;
        self.next_pn = self.next_pn.wrapping_add(1);

        const HS_ACK_FRAMES: usize = 5;
        let finished_frames = 3 + 4 + if self.suite == 0x1302 { 48 } else { 32 };

        if self.returns {
            let fin = build_hs(0, HS_ACK_FRAMES + finished_frames)?;
            let init_target = self.datagram_size.saturating_sub(fin.len());
            let target_plain = init_target.saturating_sub(init_hdr_and_tag).max(ack.len());
            if ack.len() < target_plain {
                ack.resize(target_plain, 0x00);
            }
            let mut dg =
                self.client_keys
                    .seal_initial(&self.server_scid, &[], &self.token, pn, &ack)?;
            dg.extend_from_slice(&fin);
            return Ok(vec![dg]);
        }

        let target_plain = self
            .datagram_size
            .saturating_sub(init_hdr_and_tag)
            .max(ack.len());
        if ack.len() < target_plain {
            ack.resize(target_plain, 0x00);
        }
        let first = self
            .client_keys
            .seal_initial(&self.server_scid, &[], &self.token, pn, &ack)?;
        let second = build_hs(0, HS_ACK_FRAMES)?;
        let fin = build_hs(1, finished_frames)?;
        Ok(vec![first, second, fin])
    }
}

// ---- Server QUIC-Look Acceptor (`PROTOCOL.md` §8.2-8.3) ----

/// Result of feeding a non-short-header datagram into [`QuicAcceptor`].
pub enum AcceptOutcome {
    /// Waiting for more Initial packets to complete the ClientHello.
    Incomplete,
    /// Authenticated Tsubasa session (or additional multipath / `Back` `PathJoin`) accepted.
    Accepted {
        replies: Vec<Vec<u8>>,
        session: Box<Session>,
        key_idx: usize,
        path_join: Option<PathJoin>,
        server_name: String,
    },
    /// Retransmitted flight for an already-accepted handshake: resend cached reply (within 3x cap).
    Retransmit(Vec<Vec<u8>>),
    /// Not a Tsubasa handshake: forward buffered datagrams to the fallback HTTP/3 site.
    NotOurs {
        buffered: Vec<Vec<u8>>,
        server_name: String,
    },
}

struct PendingFlight {
    created: Instant,
    last_sent_at: Option<Instant>,
    server_keys: InitialKeys,
    client_keys: InitialKeys,
    assembler: CryptoAssembler,
    recv_pns: Vec<u64>,
    raw_buffered: Vec<Vec<u8>>,
    held_bytes: usize,
    bytes_in: usize,
    bytes_out: usize,
    cached_reply: Option<Vec<Vec<u8>>>,
}

/// Server-side reassembler & responder for QUIC-look hybrid handshakes.
pub struct QuicAcceptor {
    flights: HashMap<(SocketAddr, Vec<u8>), PendingFlight>,
    held_bytes: usize,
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
            held_bytes: 0,
            rejected: HashMap::new(),
            issued: HashMap::new(),
            datagram_size: DEFAULT_HANDSHAKE_DATAGRAM,
        }
    }

    pub fn prune(&mut self) {
        let now = Instant::now();
        let mut freed = 0usize;
        self.flights.retain(|_, f| {
            let keep = now.saturating_duration_since(f.created) <= ACCEPTOR_TTL;
            if !keep {
                freed = freed.saturating_add(f.held_bytes);
            }
            keep
        });
        self.held_bytes = self.held_bytes.saturating_sub(freed);
        self.rejected
            .retain(|_, at| now.saturating_duration_since(*at) <= ACCEPTOR_TTL);
        self.issued
            .retain(|_, at| now.saturating_duration_since(*at) <= ACCEPTOR_TTL);
    }

    fn evict_one(&mut self) -> bool {
        // Evict oldest unanswered flight before any answered flight (upstream `goesBefore`).
        let victim = self
            .flights
            .iter()
            .min_by_key(|(_, f)| (f.cached_reply.is_some(), f.created))
            .map(|(k, _)| k.clone());
        if let Some(victim) = victim
            && let Some(removed) = self.flights.remove(&victim)
        {
            self.held_bytes = self.held_bytes.saturating_sub(removed.held_bytes);
            return true;
        }
        false
    }

    fn reject_flight(&mut self, key: (SocketAddr, Vec<u8>), server_name: String) -> AcceptOutcome {
        let buffered = self
            .flights
            .remove(&key)
            .map(|f| {
                self.held_bytes = self.held_bytes.saturating_sub(f.held_bytes);
                f.raw_buffered
            })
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
        AcceptOutcome::NotOurs {
            buffered,
            server_name,
        }
    }

    #[cfg(test)]
    pub fn feed(
        &mut self,
        peer: SocketAddr,
        datagram: &[u8],
        responder: &Responder,
    ) -> AcceptOutcome {
        self.feed_with_here(peer, datagram, responder, None)
    }

    pub fn feed_with_here(
        &mut self,
        peer: SocketAddr,
        datagram: &[u8],
        responder: &Responder,
        here: Option<&dyn Fn(usize, u32) -> bool>,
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
            return AcceptOutcome::NotOurs {
                buffered: vec![datagram.to_vec()],
                server_name: String::new(),
            };
        };
        if hdr.dcid.len() < 8 {
            return AcceptOutcome::NotOurs {
                buffered: vec![datagram.to_vec()],
                server_name: String::new(),
            };
        }

        let key = (peer, hdr.dcid.to_vec());
        if let Some(&at) = self.rejected.get(&key) {
            if at.elapsed() <= ACCEPTOR_TTL {
                return AcceptOutcome::NotOurs {
                    buffered: vec![datagram.to_vec()],
                    server_name: String::new(),
                };
            }
            self.rejected.remove(&key);
        }

        if datagram.len() > ACCEPTOR_MAX_DATAGRAM {
            return AcceptOutcome::NotOurs {
                buffered: vec![datagram.to_vec()],
                server_name: String::new(),
            };
        }

        let need_slot = !self.flights.contains_key(&key);
        if (need_slot && self.flights.len() >= ACCEPTOR_MAX_ENTRIES)
            || self.held_bytes.saturating_add(datagram.len()) > ACCEPTOR_MAX_BYTES
        {
            self.prune();
            while (need_slot && self.flights.len() >= ACCEPTOR_MAX_ENTRIES)
                || self.held_bytes.saturating_add(datagram.len()) > ACCEPTOR_MAX_BYTES
            {
                if !self.evict_one() {
                    break;
                }
            }
            if need_slot && self.flights.len() >= ACCEPTOR_MAX_ENTRIES {
                return AcceptOutcome::NotOurs {
                    buffered: vec![datagram.to_vec()],
                    server_name: String::new(),
                };
            }
        }

        let entry = self.flights.entry(key.clone()).or_insert_with(|| {
            let (client_keys, server_keys) = InitialKeys::derive_pair(hdr.dcid);
            PendingFlight {
                created: Instant::now(),
                last_sent_at: None,
                server_keys,
                client_keys,
                assembler: CryptoAssembler::default(),
                recv_pns: Vec::new(),
                raw_buffered: Vec::new(),
                held_bytes: 0,
                bytes_in: 0,
                bytes_out: 0,
                cached_reply: None,
            }
        });

        entry.bytes_in = entry.bytes_in.saturating_add(datagram.len());
        if let Some(cached) = &entry.cached_reply {
            let now = Instant::now();
            if entry
                .last_sent_at
                .is_some_and(|at| now.saturating_duration_since(at) < ACCEPTOR_RESEND_GAP)
            {
                return AcceptOutcome::Retransmit(Vec::new());
            }
            let need: usize = cached.iter().map(Vec::len).sum();
            if entry.bytes_out + need <= 3 * entry.bytes_in {
                entry.bytes_out += need;
                entry.last_sent_at = Some(now);
                return AcceptOutcome::Retransmit(cached.clone());
            }
            return AcceptOutcome::Retransmit(Vec::new());
        }
        if entry.raw_buffered.len() >= MAX_HELD_INITIALS {
            let mut held = self
                .flights
                .remove(&key)
                .map(|f| {
                    self.held_bytes = self.held_bytes.saturating_sub(f.held_bytes);
                    f.raw_buffered
                })
                .unwrap_or_default();
            held.push(datagram.to_vec());
            let mut rejected = self.reject_flight(key, String::new());
            if let AcceptOutcome::NotOurs { buffered, .. } = &mut rejected {
                *buffered = held;
            }
            return rejected;
        }
        entry.raw_buffered.push(datagram.to_vec());
        entry.held_bytes = entry.held_bytes.saturating_add(datagram.len());
        self.held_bytes = self.held_bytes.saturating_add(datagram.len());

        let Ok(opened) = entry.client_keys.open_initial(datagram) else {
            return self.reject_flight(key, String::new());
        };
        let client_scid = opened.scid.to_vec();
        if !entry.recv_pns.contains(&opened.pn) && entry.recv_pns.len() < 32 {
            entry.recv_pns.push(opened.pn);
        }
        let Ok(chunks) = extract_crypto_frames(&opened.plaintext) else {
            return self.reject_flight(key, String::new());
        };
        for (off, data) in chunks {
            if !entry.assembler.push(off, data) {
                return self.reject_flight(key, String::new());
            }
        }

        match parse_client_hello(entry.assembler.data()) {
            ClientHelloParse::Incomplete => AcceptOutcome::Incomplete,
            ClientHelloParse::NotOurs => self.reject_flight(key, String::new()),
            ClientHelloParse::Ok(ch) => {
                let server_name = ch.server_name.clone();
                let server_scid_len = CONN_ID_LEN;
                let hs_hdr = handshake_header_len(&client_scid, &[0u8; CONN_ID_LEN]);
                let reply_sealed_len = self
                    .datagram_size
                    .saturating_sub(hs_hdr)
                    .saturating_sub(HELLO_TAIL)
                    .saturating_sub(ECH_NONCE_LEN);
                let Ok((reply, sess, key_idx, path_join)) =
                    responder.accept_hybrid_path_with_here(&ch.init, None, reply_sealed_len, here)
                else {
                    return self.reject_flight(key, server_name);
                };

                let Some(psk) = responder.psk_at(key_idx) else {
                    return self.reject_flight(key, server_name);
                };
                let server_scid = if let Some(pj) = path_join {
                    if pj.back {
                        path_conn_id(psk, &ch.init.x25519, pj.sid, pj.path)
                    } else {
                        conn_id(psk, pj.sid, pj.path)
                    }
                } else {
                    conn_id(psk, sess.id(), 0)
                };
                debug_assert_eq!(server_scid.len(), server_scid_len);

                let Ok(sh_msg) = build_server_hello(
                    &ch.session_id,
                    ch.cipher_suite,
                    &reply.kem_cipher,
                    &reply.x25519,
                    ch.returns,
                ) else {
                    return self.reject_flight(key, String::new());
                };
                if sh_msg.len() < HELLO_TAIL {
                    return self.reject_flight(key, String::new());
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
                        .seal_initial(&client_scid, &server_scid, &[], 0, &init_plain)
                else {
                    return self.reject_flight(key, String::new());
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
                    return self.reject_flight(key, String::new());
                };

                let replies = vec![dg1, dg2];
                let reply_bytes: usize = replies.iter().map(Vec::len).sum();
                self.held_bytes = self.held_bytes.saturating_sub(entry.held_bytes);
                entry.raw_buffered.clear();
                entry.held_bytes = reply_bytes;
                self.held_bytes = self.held_bytes.saturating_add(reply_bytes);
                entry.cached_reply = Some(replies.clone());
                let send_now = if entry.bytes_out + reply_bytes <= 3 * entry.bytes_in {
                    entry.bytes_out += reply_bytes;
                    entry.last_sent_at = Some(Instant::now());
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
                    server_name,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::tsubasa::crypto::CAPABILITIES_ALL;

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
        let resp = Responder::new(vec![psk], CAPABILITIES_ALL);
        let mut acceptor = QuicAcceptor::new();
        let mut cli =
            QuicClientHandshake::new(psk, CAPABILITIES_ALL, "www.cloudflare.com", None, false)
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
                server_name,
            } => {
                assert_eq!(server_name, "www.cloudflare.com");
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
        let c_shaper = QuicDataShaper::new(&psk, true).with_short();
        let s_shaper = QuicDataShaper::new(&psk, false).with_short();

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
        let resp = Responder::new(vec![psk], CAPABILITIES_ALL);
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
                .seal_initial(&dcid, &[], &[], 0, &bogus_crypto)
                .unwrap();
            assert!(matches!(
                acceptor.feed(attacker, &bogus, &resp),
                AcceptOutcome::NotOurs { .. }
            ));
        }

        // 2. Flood > ACCEPTOR_MAX_ENTRIES incomplete QUIC Initials (valid PADDING only).
        for i in 0..(ACCEPTOR_MAX_ENTRIES + 200) {
            let dcid = (0x8000_0000_0000_0000u64 | i as u64).to_be_bytes();
            let (client_keys, _) = InitialKeys::derive_pair(&dcid);
            let incomplete = client_keys
                .seal_initial(&dcid, &[], &[], 0, &[0x00; 32])
                .unwrap();
            assert!(matches!(
                acceptor.feed(attacker, &incomplete, &resp),
                AcceptOutcome::Incomplete
            ));
        }

        // Genuine client must still complete handshake immediately.
        let mut cli =
            QuicClientHandshake::new(psk, CAPABILITIES_ALL, "www.cloudflare.com", None, false)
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
