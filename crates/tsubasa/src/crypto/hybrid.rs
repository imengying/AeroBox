//! 1-RTT hybrid ML-KEM-768 + X25519 handshake (`PROTOCOL.md` §8.1).

use ml_kem::{
    MlKem768,
    kem::{Decapsulate, KeyExport},
};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::{Error, Result};

use super::{
    CAP_PQ, FIELD_END, FIELD_PATH, HYBRID_INIT_MIN, HYBRID_KEM_CIPHER_SIZE, HYBRID_KEM_KEY_SIZE,
    HYBRID_LABEL, HYBRID_REPLY_MIN, MAX_SKEW_SECS, MIN_VERSION, NONCE_SIZE, PUB_SIZE, Session,
    TAG_SIZE, VERSION, gcm_open, gcm_seal_append, handshake_key, parse_fields, put_fields,
    random_bytes, unix_now,
};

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

pub(super) fn hybrid_init_key(psk: &[u8; 32], eph_c: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut bind = Vec::with_capacity(HYBRID_LABEL.len() + 5 + PUB_SIZE);
    bind.extend_from_slice(HYBRID_LABEL);
    bind.extend_from_slice(b"init|");
    bind.extend_from_slice(eph_c);
    handshake_key(psk, &bind)
}

pub(super) fn hybrid_reply_key(
    psk: &[u8; 32],
    eph_c: &[u8; 32],
    eph_s: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    let mut bind = Vec::with_capacity(HYBRID_LABEL.len() + 6 + 2 * PUB_SIZE);
    bind.extend_from_slice(HYBRID_LABEL);
    bind.extend_from_slice(b"reply|");
    bind.extend_from_slice(eph_c);
    bind.extend_from_slice(eph_s);
    handshake_key(psk, &bind)
}

pub(super) fn parse_path_join(mut fields: &[u8]) -> Option<PathJoin> {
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
pub(super) fn hybrid_session(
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
    sess.drop_phase0_keys();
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
