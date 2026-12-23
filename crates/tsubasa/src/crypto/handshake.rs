//! Classic 1-RTT X25519 + PSK Tsubasa handshake (`Initiator` and `Responder`).

use std::collections::HashMap;

use ml_kem::{MlKem768, kem::TryKeyInit};
use parking_lot::Mutex;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::{Error, Result};

use super::hybrid::{
    HybridInit, HybridReply, PathJoin, hybrid_init_key, hybrid_reply_key, hybrid_session,
    parse_path_join,
};
use super::{
    HS_INIT_HEAD, HS_INIT_MIN, HS_RESP_HEAD, HS_RESP_MIN, HYBRID_INIT_MIN, HYBRID_KEM_KEY_SIZE,
    HYBRID_REPLY_MIN, MAX_SKEW_SECS, MIN_VERSION, NONCE_SIZE, PUB_SIZE, Session, TAG_SIZE, VERSION,
    gcm_open, gcm_seal_append, handshake_key, is_init, parse_fields, put_fields, random_bytes,
    random_handshake_size, random_sid, unix_now,
};

/// Client-side handshake state.
pub struct Initiator {
    psk: Zeroizing<[u8; 32]>,
    secret: StaticSecret,
    pub_key: [u8; 32],
    pub(super) min_version: u8,
    pub(super) max_version: u8,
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

    /// Returns the PSK at `idx`.
    pub fn psk_at(&self, idx: usize) -> Option<&[u8; 32]> {
        self.psks.get(idx).map(|p| &**p)
    }

    /// Validates a 1-RTT hybrid handshake (QUIC look, Section 8.1), sharing the `ephC`
    /// replay cache with plain handshakes and returning any [`PathJoin`] field.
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

    pub(super) fn vet(&self, eph_c: &[u8; 32], pt: &[u8]) -> Result<(Vec<u8>, u64, i64)> {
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
