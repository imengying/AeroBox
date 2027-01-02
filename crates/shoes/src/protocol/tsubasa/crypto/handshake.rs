//! Classic 1-RTT X25519 + PSK Tsubasa handshake (`Initiator` and `Responder`),
//! including v313 `FIELD_PIECE` 1-RTT post-quantum handshake in pieces.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use ml_kem::{KeyExport, MlKem768, kem::Decapsulate};
use parking_lot::Mutex;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::protocol::tsubasa::{Error, Result};

use super::hybrid::{
    HybridInit, HybridReply, PathJoin, hybrid_init_key, hybrid_reply_key, hybrid_session,
    parse_path_join,
};
use super::pieces::{ANSWERED_FOR, Began, Cut, Pieces, piece_in};
use super::{
    CAP_312, CAP_PQ, FIELD_HERE, HS_INIT_HEAD, HS_INIT_MIN, HS_RESP_HEAD, HS_RESP_MIN,
    HYBRID_INIT_MIN, HYBRID_KEM_CIPHER_SIZE, HYBRID_KEM_KEY_SIZE, HYBRID_REPLY_MIN, MAX_SKEW_SECS,
    MIN_VERSION, NONCE_SIZE, PUB_SIZE, Session, TAG_SIZE, VERSION, fields_len, gcm_open,
    gcm_seal_append, handshake_key, handshake_size_at_least, is_init, parse_fields, put_fields,
    random_bytes, random_sid, unix_now,
};

/// Client-side handshake state.
pub struct Initiator {
    psk: Zeroizing<[u8; 32]>,
    secret: StaticSecret,
    pub_key: [u8; 32],
    pub(super) min_version: u8,
    pub(super) max_version: u8,
    caps: u64,

    // Optional v313 handshake-in-pieces PQ state (`in_pieces()`).
    dk: Option<ml_kem::DecapsulationKey<MlKem768>>,
    ek_bytes: Vec<u8>,
    out_cut: Option<Cut>,
    resp_eph_s: Option<[u8; 32]>,
    in_pieces: Pieces,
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
            dk: None,
            ek_bytes: Vec::new(),
            out_cut: None,
            resp_eph_s: None,
            in_pieces: Pieces::new(HYBRID_KEM_CIPHER_SIZE),
        })
    }

    /// Enables 1-RTT post-quantum handshake in pieces (`v313+`). Call before `hello()`.
    pub fn in_pieces(&mut self) -> Result<()> {
        self.enable_pieces(false)
    }

    /// Enables 3-piece (`CapThirds`, `v313.70+`) 1-RTT PQ handshake. Call before `hello()`.
    pub fn in_thirds(&mut self) -> Result<()> {
        self.enable_pieces(true)
    }

    fn enable_pieces(&mut self, thirds: bool) -> Result<()> {
        let mut kem_seed = Zeroizing::new([0u8; 64]);
        getrandom::fill(kem_seed.as_mut()).map_err(|_| Error::RandomFailed)?;
        let dk = ml_kem::DecapsulationKey::<MlKem768>::from_seed((*kem_seed).into());
        let ek_bytes = dk.encapsulation_key().to_bytes().to_vec();
        debug_assert_eq!(ek_bytes.len(), HYBRID_KEM_KEY_SIZE);
        self.out_cut = Some(if thirds {
            Cut::in_thirds(&ek_bytes)
        } else {
            Cut::random_cut(&ek_bytes)
        });
        self.ek_bytes = ek_bytes;
        self.dk = Some(dk);
        self.caps |= CAP_PQ;
        Ok(())
    }

    /// Number of initial `hello()` datagrams needed for the responder to reconstruct the key.
    pub fn pieces(&self) -> usize {
        self.out_cut.as_ref().map_or(1, Cut::k)
    }

    pub fn hello(&mut self) -> Result<Vec<u8>> {
        let k_init = handshake_key(&self.psk, &self.pub_key);
        let nonce = random_bytes::<NONCE_SIZE>()?;
        let piece_room = self.out_cut.as_ref().map_or(0, Cut::room);
        let size = handshake_size_at_least(HS_INIT_MIN + fields_len(2) + piece_room);
        let pt_len = size - HS_INIT_HEAD - TAG_SIZE;
        let mut pt = vec![0u8; pt_len];
        pt[..8].copy_from_slice(&(unix_now() as u64).to_be_bytes());
        put_fields(
            &mut pt[8..],
            &[self.min_version, self.max_version],
            self.caps,
        );
        if let Some(cut) = self.out_cut.as_mut() {
            cut.put(&mut pt[8 + fields_len(2)..]);
        }

        let mut out = Vec::with_capacity(size);
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&self.pub_key);
        out.extend_from_slice(&nonce);
        gcm_seal_append(&k_init, &nonce, &self.pub_key, &pt, &mut out)?;
        Ok(out)
    }

    pub fn finish(&mut self, resp: &[u8]) -> Result<Session> {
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

        let mut kem_cipher: Option<Vec<u8>> = None;
        if let Some(p) = piece_in(&pt[12..], HYBRID_KEM_CIPHER_SIZE)
            && self.dk.is_some()
        {
            if self.resp_eph_s != Some(eph_s) {
                self.resp_eph_s = Some(eph_s);
                self.in_pieces = Pieces::new(HYBRID_KEM_CIPHER_SIZE);
            }
            self.in_pieces.add(&p);
            let Some(whole) = self.in_pieces.whole() else {
                return Err(Error::More);
            };
            kem_cipher = Some(whole);
        }

        let dh = Zeroizing::new(
            self.secret
                .diffie_hellman(&PublicKey::from(eph_s))
                .to_bytes(),
        );
        if let Some(ct_bytes) = kem_cipher {
            let dk = self.dk.as_ref().ok_or(Error::MalformedHandshake)?;
            let ct_arr: [u8; HYBRID_KEM_CIPHER_SIZE] = ct_bytes
                .as_slice()
                .try_into()
                .map_err(|_| Error::MalformedHandshake)?;
            let shared = dk.decapsulate(&ct_arr.into());
            let shared_bytes: Zeroizing<[u8; 32]> = Zeroizing::new(shared.into());
            return hybrid_session(
                &self.psk,
                &dh,
                &self.pub_key,
                &eph_s,
                sid,
                true,
                versions[0],
                self.caps,
                peer_caps,
                shared_bytes.as_ref(),
                &self.ek_bytes,
                &ct_bytes,
            );
        }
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

const SEEN_MOST: usize = 1 << 17;
const PARTS_MOST: usize = 1 << 12;

/// O(1) ping-pong bounded bank matching upstream `crypto.banks`: forgets whole banks by age or capacity.
struct Banks<V> {
    now: HashMap<[u8; 32], V>,
    before: HashMap<[u8; 32], V>,
    since: i64,
}

impl<V> Default for Banks<V> {
    fn default() -> Self {
        Self {
            now: HashMap::new(),
            before: HashMap::new(),
            since: 0,
        }
    }
}

impl<V> Banks<V> {
    fn get(&self, k: &[u8; 32]) -> Option<&V> {
        self.now.get(k).or_else(|| self.before.get(k))
    }

    fn put(&mut self, k: [u8; 32], v: V, at: i64, keep: i64, most: usize) {
        if self.since == 0 {
            self.since = at;
        } else if at - self.since >= keep || self.now.len() >= most {
            self.before = std::mem::take(&mut self.now);
            self.since = at;
        }
        self.now.insert(k, v);
    }
}

#[derive(Default)]
struct ReplayBanks {
    seen: Banks<()>,
    parts: Banks<Arc<Mutex<Began>>>,
}

/// Server-side multi-PSK handshake responder with bounded O(1) `ephC` replay protection.
pub struct Responder {
    psks: Vec<Zeroizing<[u8; 32]>>,
    min_version: u8,
    max_version: u8,
    caps: u64,
    replay: Mutex<ReplayBanks>,
}

impl Responder {
    pub fn new(psks: Vec<[u8; 32]>, caps: u64) -> Self {
        Self {
            psks: psks.into_iter().map(Zeroizing::new).collect(),
            min_version: MIN_VERSION,
            max_version: VERSION,
            caps,
            replay: Mutex::new(ReplayBanks::default()),
        }
    }

    pub fn psk_at(&self, idx: usize) -> Option<&[u8; 32]> {
        self.psks.get(idx).map(|z| &**z)
    }

    #[cfg(test)]
    pub fn accept_key(
        &self,
        pkt: &[u8],
        only_key: Option<usize>,
    ) -> Result<(Vec<u8>, Session, usize)> {
        let (resps, sess, key_idx) =
            self.accept_key_from(pkt, only_key, IpAddr::from([127, 0, 0, 1]))?;
        let resp = resps.into_iter().next().ok_or(Error::More)?;
        let sess = sess.ok_or(Error::More)?;
        Ok((resp, sess, key_idx))
    }

    /// Accepts a classic or in-pieces Handshake-Init from `from`.
    ///
    /// Returns `(replies, maybe_session, key_idx)`:
    /// - Single-packet init: `(vec![resp], Some(sess), key_idx)`
    /// - In-pieces init waiting for more pieces: `(vec![], None, key_idx)`
    /// - In-pieces init that completed the key: `(resps[..n], Some(sess), key_idx)`
    /// - Extra piece after completion: `(vec![repair_resp], None, key_idx)`
    pub fn accept_key_from(
        &self,
        pkt: &[u8],
        only_key: Option<usize>,
        from: IpAddr,
    ) -> Result<(Vec<Vec<u8>>, Option<Session>, usize)> {
        if pkt.len() < HS_INIT_MIN {
            return Err(Error::ShortPacket);
        }
        if !is_init(pkt) {
            return Err(Error::NotInit);
        }
        let eph_c: [u8; 32] = pkt[4..4 + PUB_SIZE].try_into().unwrap();
        let nonce: [u8; 12] = pkt[4 + PUB_SIZE..HS_INIT_HEAD].try_into().unwrap();
        let ct = &pkt[HS_INIT_HEAD..];

        let hint_key = only_key.or_else(|| {
            let replay = self.replay.lock();
            replay.parts.get(&eph_c).map(|b| b.lock().key)
        });

        let mut matched: Option<(usize, Vec<u8>)> = None;
        for (idx, psk) in self.psks.iter().enumerate() {
            if let Some(only) = hint_key
                && idx != only
            {
                continue;
            }
            let k_init = handshake_key(psk, &eph_c);
            if let Ok(pt) = gcm_open(&k_init, &nonce, &eph_c, ct) {
                matched = Some((idx, pt));
                break;
            }
        }
        let Some((key_idx, pt)) = matched else {
            return Err(Error::AuthFailed);
        };
        let psk = &self.psks[key_idx];
        let (versions, peer_caps, now) = read_init(&pt)?;

        let version = versions[1].min(self.max_version);
        if version < versions[0] || version < self.min_version {
            return Err(Error::VersionMismatch {
                peer_min: versions[0],
                peer_max: versions[1],
                local_min: self.min_version,
                local_max: self.max_version,
            });
        }

        const PIECES_CAPS: u64 = CAP_PQ | CAP_312;
        if let Some(piece) = piece_in(&pt[8..], HYBRID_KEM_KEY_SIZE)
            && (self.caps & PIECES_CAPS) == PIECES_CAPS
        {
            let (resps, sess) =
                self.take_piece(key_idx, psk, &eph_c, &piece, peer_caps, version, now, from)?;
            return Ok((resps, sess, key_idx));
        }

        self.once(&eph_c, now, None)?;

        let mut raw = Zeroizing::new(random_bytes::<32>()?);
        let secret = StaticSecret::from(*raw);
        let eph_s = PublicKey::from(&secret).to_bytes();
        raw.zeroize();

        let dh = Zeroizing::new(secret.diffie_hellman(&PublicKey::from(eph_c)).to_bytes());
        let sid = random_sid()?;
        let sess = Session::new(
            psk, &dh, &eph_c, &eph_s, sid, false, version, self.caps, peer_caps,
        )?;
        let resp = self.respond(psk, &eph_c, &eph_s, now, sid, &[version], None)?;
        Ok((vec![resp], Some(sess), key_idx))
    }

    #[allow(clippy::too_many_arguments)]
    fn take_piece(
        &self,
        key_idx: usize,
        psk: &[u8; 32],
        eph_c: &[u8; 32],
        piece: &[u8],
        peer_caps: u64,
        version: u8,
        now: i64,
        from: IpAddr,
    ) -> Result<(Vec<Vec<u8>>, Option<Session>)> {
        let fresh = Arc::new(Mutex::new(Began {
            from,
            key: key_idx,
            in_pieces: Pieces::new(HYBRID_KEM_KEY_SIZE),
            out: None,
            eph_s: [0u8; 32],
            sid: 0,
            version: 0,
        }));
        let entry = self.once(eph_c, now, Some(fresh))?.expect("began present");
        let mut b = entry.lock();
        if b.from != from || b.key != key_idx || !b.in_pieces.add(piece) {
            return Err(Error::Replay);
        }
        let mut created_sess: Option<Session> = None;
        let say: usize;
        if b.out.is_none() {
            let Some(kem_key) = b.in_pieces.whole() else {
                return Ok((Vec::new(), None));
            };
            let (eph_s, ct_bytes, sess) =
                self.hybrid_respond(psk, eph_c, &kem_key, version, peer_caps)?;
            let n = b.in_pieces.n();
            b.out = Some(Cut::new(&ct_bytes, n));
            b.eph_s = eph_s;
            b.sid = sess.id();
            b.version = version;
            b.in_pieces.clear_buffers();
            created_sess = Some(sess);
            say = n;
        } else {
            say = 1;
        }
        let eph_s = b.eph_s;
        let sid = b.sid;
        let ver = b.version;
        let mut resps = Vec::with_capacity(say);
        for _ in 0..say {
            let one = self.respond(psk, eph_c, &eph_s, now, sid, &[ver], b.out.as_mut())?;
            resps.push(one);
        }
        Ok((resps, created_sess))
    }

    fn hybrid_respond(
        &self,
        psk: &[u8; 32],
        eph_c: &[u8; 32],
        kem_key: &[u8],
        version: u8,
        peer_caps: u64,
    ) -> Result<([u8; 32], Vec<u8>, Session)> {
        let ek_arr: [u8; HYBRID_KEM_KEY_SIZE] =
            kem_key.try_into().map_err(|_| Error::MalformedHandshake)?;
        let ek = ml_kem::EncapsulationKey::<MlKem768>::new(&ek_arr.into())
            .map_err(|_| Error::MalformedHandshake)?;
        let mut raw = Zeroizing::new(random_bytes::<32>()?);
        let secret = StaticSecret::from(*raw);
        let eph_s = PublicKey::from(&secret).to_bytes();
        raw.zeroize();

        let dh = Zeroizing::new(secret.diffie_hellman(&PublicKey::from(*eph_c)).to_bytes());
        let mut kem_rnd = Zeroizing::new([0u8; 32]);
        getrandom::fill(kem_rnd.as_mut()).map_err(|_| Error::RandomFailed)?;
        let (ct, shared) = ek.encapsulate_deterministic(&(*kem_rnd).into());
        let ct_bytes: Vec<u8> = ct.as_slice().to_vec();
        let shared_bytes: Zeroizing<[u8; 32]> = Zeroizing::new(shared.into());

        let sid = random_sid()?;
        let sess = hybrid_session(
            psk,
            &dh,
            eph_c,
            &eph_s,
            sid,
            false,
            version,
            self.caps,
            peer_caps,
            shared_bytes.as_ref(),
            kem_key,
            &ct_bytes,
        )?;
        Ok((eph_s, ct_bytes, sess))
    }

    /// Accepts a 1-RTT hybrid handshake, evaluating `here(key_idx, sid)` for `Back` flows
    /// to populate `FIELD_HERE` in the encrypted reply.
    pub fn accept_hybrid_path_with_here(
        &self,
        init: &HybridInit,
        only_key: Option<usize>,
        reply_len: usize,
        here: Option<&dyn Fn(usize, u32) -> bool>,
    ) -> Result<(HybridReply, Session, usize, Option<PathJoin>)> {
        if init.kem_key.len() != HYBRID_KEM_KEY_SIZE || init.sealed.len() < HYBRID_INIT_MIN {
            return Err(Error::ShortPacket);
        }
        if reply_len < HYBRID_REPLY_MIN {
            return Err(Error::InvalidConfig(
                "hybrid reply length shorter than minimum fields".into(),
            ));
        }

        let mut aad = Vec::with_capacity(PUB_SIZE + init.kem_key.len());
        aad.extend_from_slice(&init.x25519);
        aad.extend_from_slice(&init.kem_key);

        let mut matched: Option<(usize, Vec<u8>)> = None;
        for (idx, psk) in self.psks.iter().enumerate() {
            if let Some(only) = only_key
                && idx != only
            {
                continue;
            }
            let k_init = hybrid_init_key(psk, &init.x25519);
            if let Ok(pt) = gcm_open(&k_init, &init.nonce, &aad, &init.sealed) {
                matched = Some((idx, pt));
                break;
            }
        }
        let Some((key_idx, pt)) = matched else {
            return Err(Error::AuthFailed);
        };
        let psk = &self.psks[key_idx];
        let (versions, peer_caps, now) = read_init(&pt)?;
        self.once(&init.x25519, now, None)?;
        let path_join = parse_path_join(&pt[8..]);

        let version = versions[1].min(self.max_version);
        if version < versions[0] || version < self.min_version {
            return Err(Error::VersionMismatch {
                peer_min: versions[0],
                peer_max: versions[1],
                local_min: self.min_version,
                local_max: self.max_version,
            });
        }

        let (eph_s, ct_bytes, sess) =
            self.hybrid_respond(psk, &init.x25519, &init.kem_key, version, peer_caps)?;
        let here_flag = path_join.and_then(|pj| {
            pj.back
                .then(|| here.is_none_or(|check| check(key_idx, pj.sid)))
        });
        let reply = self.build_hybrid_reply(
            psk,
            &init.x25519,
            &eph_s,
            &ct_bytes,
            now,
            sess.id(),
            &[version],
            here_flag,
            reply_len,
        )?;
        Ok((reply, sess, key_idx, path_join))
    }

    fn once(
        &self,
        eph_c: &[u8; 32],
        now: i64,
        began: Option<Arc<Mutex<Began>>>,
    ) -> Result<Option<Arc<Mutex<Began>>>> {
        let mut replay = self.replay.lock();
        if replay.seen.get(eph_c).is_some() {
            if began.is_some()
                && let Some(prev) = replay.parts.get(eph_c)
            {
                return Ok(Some(Arc::clone(prev)));
            }
            return Err(Error::Replay);
        }
        replay
            .seen
            .put(*eph_c, (), now, 2 * MAX_SKEW_SECS, SEEN_MOST);
        if let Some(b) = &began {
            replay
                .parts
                .put(*eph_c, Arc::clone(b), now, ANSWERED_FOR, PARTS_MOST);
        }
        Ok(began)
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
        here_flag: Option<bool>,
        reply_len: usize,
    ) -> Result<HybridReply> {
        let nonce = random_bytes::<NONCE_SIZE>()?;
        let mut pt = vec![0u8; reply_len - TAG_SIZE];
        pt[..8].copy_from_slice(&(now as u64).to_be_bytes());
        pt[8..12].copy_from_slice(&sid.to_be_bytes());
        put_fields(&mut pt[12..], versions, self.caps);
        if let Some(here) = here_flag {
            let at = 12 + fields_len(versions.len());
            if pt.len() >= at + 3 {
                pt[at] = FIELD_HERE;
                pt[at + 1] = 1;
                pt[at + 2] = u8::from(here);
            }
        }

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

    #[allow(clippy::too_many_arguments)]
    fn respond(
        &self,
        psk: &[u8; 32],
        eph_c: &[u8; 32],
        eph_s: &[u8; 32],
        now: i64,
        sid: u32,
        versions: &[u8],
        out_cut: Option<&mut Cut>,
    ) -> Result<Vec<u8>> {
        let nonce = random_bytes::<NONCE_SIZE>()?;
        let piece_room = out_cut.as_ref().map_or(0, |c| c.room());
        let size = handshake_size_at_least(HS_RESP_MIN + fields_len(versions.len()) + piece_room);
        let pt_len = size - HS_RESP_HEAD - TAG_SIZE;
        let mut pt = vec![0u8; pt_len];
        pt[..8].copy_from_slice(&(now as u64).to_be_bytes());
        pt[8..12].copy_from_slice(&sid.to_be_bytes());
        put_fields(&mut pt[12..], versions, self.caps);
        if let Some(cut) = out_cut {
            cut.put(&mut pt[12 + fields_len(versions.len())..]);
        }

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

fn read_init(pt: &[u8]) -> Result<(Vec<u8>, u64, i64)> {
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
    Ok((versions, peer_caps, now))
}
