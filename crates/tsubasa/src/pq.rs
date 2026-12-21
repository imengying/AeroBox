//! In-session ML-KEM-768 post-quantum upgrade (`CAP_PQ`).
//!
//! Splits the 1184-byte encapsulation key into 14 source chunks (`89` bytes each, `E = 91`)
//! and the 1088-byte ciphertext into 13 source chunks, sending sources + GF(256) xorshift64
//! repairs padded to `[100, 252]` (wire `[128, 280]`) under phase-0 keys.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};

use ml_kem::{
    MlKem768,
    kem::{Decapsulate, KeyExport, TryKeyInit},
};
use parking_lot::Mutex;
use zeroize::Zeroizing;

use crate::crypto::{CRYPTO_OVERHEAD, HS_MAX, HS_PAD_TO, Session};
use crate::frame::{
    self, KEM_CIPHER_REPAIR, KEM_CIPHER_SOURCE, KEM_HAVE, KEM_HDR, KEM_KEY_REPAIR, KEM_KEY_SOURCE,
};
use crate::gf256::{FecDecoder, FecEncoder, RepairMeta};
use crate::{Error, Result};

const PQ_FRAME: usize = HS_PAD_TO - CRYPTO_OVERHEAD; // 100
const PQ_FRAME_MAX: usize = HS_MAX - CRYPTO_OVERHEAD; // 252
const PQ_SYMBOL: usize = PQ_FRAME - KEM_HDR - 2; // 89
const PQ_EXTRA: usize = 8;

const MLKEM768_EK_SIZE: usize = 1184;
const MLKEM768_CT_SIZE: usize = 1088;

fn pq_pad() -> usize {
    let mut b = [0u8; 2];
    let _ = getrandom::fill(&mut b);
    let span = (PQ_FRAME_MAX - PQ_FRAME + 1) as u16;
    PQ_FRAME + (u16::from_le_bytes(b) % span) as usize
}

fn rand_extra_flight() -> usize {
    let mut b = [0u8; 1];
    let _ = getrandom::fill(&mut b);
    (b[0] as usize) % (PQ_EXTRA / 2 + 1)
}

struct PqSender {
    frames: Vec<Vec<u8>>,
    n: usize,
    next: usize,
}

impl PqSender {
    fn new(blob: &[u8], source_kind: u8, repair_kind: u8) -> Self {
        let n = blob.len().div_ceil(PQ_SYMBOL);
        let mut padded = vec![0u8; n * PQ_SYMBOL];
        padded[..blob.len()].copy_from_slice(blob);

        let mut enc = FecEncoder::new();
        let mut frames = Vec::with_capacity(2 * n + PQ_EXTRA);
        for i in 0..n {
            let src = &padded[i * PQ_SYMBOL..(i + 1) * PQ_SYMBOL];
            enc.add_source(src);
            frames.push(
                frame::build_kem(source_kind, n as u8, i as u8, 0, src, pq_pad())
                    .expect("pq source frame"),
            );
        }
        let (metas, coded) = enc.seal(n + PQ_EXTRA);
        for (m, c) in metas.into_iter().zip(coded) {
            frames.push(
                frame::build_kem(repair_kind, n as u8, 0, m.seed, &c, pq_pad())
                    .expect("pq repair frame"),
            );
        }
        Self { frames, n, next: 0 }
    }

    fn take(&mut self, m: usize) -> Vec<Vec<u8>> {
        let mut out = Vec::with_capacity(m);
        for _ in 0..m {
            out.push(self.frames[self.next % self.frames.len()].clone());
            self.next += 1;
        }
        out
    }

    fn flight_count(&self) -> usize {
        2 * self.n + rand_extra_flight()
    }
}

struct PqReceiver {
    n: usize,
    size: usize,
    source_kind: u8,
    repair_kind: u8,
    dec: FecDecoder,
    got: HashMap<usize, Vec<u8>>,
    seen_repairs: HashSet<u32>,
}

impl PqReceiver {
    fn new(size: usize, source_kind: u8, repair_kind: u8) -> Self {
        Self {
            n: size.div_ceil(PQ_SYMBOL),
            size,
            source_kind,
            repair_kind,
            dec: FecDecoder::new(1),
            got: HashMap::new(),
            seen_repairs: HashSet::new(),
        }
    }

    fn add(&mut self, kind: u8, n: u8, idx: u8, seed: u32, data: &[u8]) -> bool {
        if n as usize != self.n || self.got.len() == self.n {
            return self.got.len() == self.n;
        }
        let recovered = if kind == self.source_kind {
            if data.len() != PQ_SYMBOL || (idx as usize) >= self.n {
                return false;
            }
            if self.got.contains_key(&(idx as usize)) {
                return false;
            }
            self.dec.add_source(0, idx as usize, data)
        } else if kind == self.repair_kind {
            if data.len() != PQ_SYMBOL + 2 {
                return false;
            }
            self.seen_repairs.insert(seed);
            self.dec.add_repair(
                RepairMeta {
                    gen_id: 0,
                    k: self.n as u16,
                    e: data.len() as u16,
                    seed,
                    mixed: false,
                },
                data,
            )
        } else {
            return false;
        };

        for rec in recovered {
            if rec.idx < self.n && rec.payload.len() == PQ_SYMBOL {
                self.got.insert(rec.idx, rec.payload);
            }
        }
        self.got.len() == self.n
    }

    fn held(&self) -> usize {
        if self.got.len() == self.n {
            self.n
        } else {
            (self.got.len() + self.seen_repairs.len()).min(self.n - 1)
        }
    }

    fn blob(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(self.n * PQ_SYMBOL);
        for i in 0..self.n {
            if let Some(chunk) = self.got.get(&i) {
                b.extend_from_slice(chunk);
            }
        }
        b.truncate(self.size);
        b
    }
}

struct PqInner {
    initiator: bool,
    dk: Option<ml_kem::DecapsulationKey<MlKem768>>,
    ek_bytes: Vec<u8>,
    try_num: u8,
    out: Option<PqSender>,
    incoming: Option<PqReceiver>,
    answered: HashSet<u8>,
    failed: Option<String>,
}

/// Manages the in-session ML-KEM-768 key exchange for a single [`Session`].
pub struct PqState {
    inner: Mutex<PqInner>,
    done: AtomicBool,
    confirmed: AtomicBool,
}

impl Default for PqState {
    fn default() -> Self {
        Self::new()
    }
}

impl PqState {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(PqInner {
                initiator: false,
                dk: None,
                ek_bytes: Vec::new(),
                try_num: 0,
                out: None,
                incoming: None,
                answered: HashSet::new(),
                failed: None,
            }),
            done: AtomicBool::new(false),
            confirmed: AtomicBool::new(false),
        }
    }

    pub fn is_done(&self) -> bool {
        self.done.load(Ordering::Acquire)
    }

    pub fn failed_reason(&self) -> Option<String> {
        self.inner.lock().failed.clone()
    }

    /// Initiator: generates an ML-KEM-768 keypair and returns phase-0 sealed wire packets
    /// for the initial encapsulation-key flight.
    pub fn initiate(&self, sess: &Session) -> Result<Vec<Vec<u8>>> {
        let mut st = self.inner.lock();
        if st.initiator {
            return Err(Error::InvalidConfig("PQ exchange already started".into()));
        }
        let mut seed = Zeroizing::new([0u8; 64]);
        getrandom::fill(seed.as_mut()).map_err(|_| Error::RandomFailed)?;
        let dk = ml_kem::DecapsulationKey::<MlKem768>::from_seed((*seed).into());
        let ek_bytes = dk.encapsulation_key().to_bytes().to_vec();
        debug_assert_eq!(ek_bytes.len(), MLKEM768_EK_SIZE);

        let mut sender = PqSender::new(&ek_bytes, KEM_KEY_SOURCE, KEM_KEY_REPAIR);
        let flight = sender.flight_count();
        let frames = sender.take(flight);

        st.initiator = true;
        st.dk = Some(dk);
        st.ek_bytes = ek_bytes;
        st.out = Some(sender);
        st.incoming = Some(PqReceiver::new(
            MLKEM768_CT_SIZE,
            KEM_CIPHER_SOURCE,
            KEM_CIPHER_REPAIR,
        ));
        drop(st);

        Ok(frames.into_iter().map(|f| sess.seal_initial(&f)).collect())
    }

    /// Initiator timer tick: sends additional EK frames (if no CT chunks received yet)
    /// plus a `KEM_HAVE` frame reporting how many CT symbols are held.
    pub fn tick(&self, sess: &Session) -> Vec<Vec<u8>> {
        if self.done.load(Ordering::Acquire) {
            return Vec::new();
        }
        let mut st = self.inner.lock();
        if !st.initiator || self.done.load(Ordering::Acquire) {
            return Vec::new();
        }
        let held = st.incoming.as_ref().map_or(0, PqReceiver::held);
        let mut frames = Vec::new();
        if held == 0
            && let Some(sender) = st.out.as_mut()
        {
            let count = sender.n.div_ceil(2);
            frames = sender.take(count);
        }
        st.try_num = st.try_num.wrapping_add(1);
        let have = frame::build_kem(KEM_HAVE, held as u8, st.try_num, 0, &[], pq_pad())
            .expect("kem have frame");
        frames.push(have);
        drop(st);

        frames.into_iter().map(|f| sess.seal_initial(&f)).collect()
    }

    /// Processes an incoming `TYPE_KEM` frame and returns sealed wire packets to transmit.
    pub fn handle(
        &self,
        sess: &Session,
        kind: u8,
        n: u8,
        idx: u8,
        seed: u32,
        data: &[u8],
    ) -> Vec<Vec<u8>> {
        let mut st = self.inner.lock();
        if st.failed.is_some() {
            return Vec::new();
        }
        match kind {
            KEM_KEY_SOURCE | KEM_KEY_REPAIR => {
                if st.initiator || self.done.load(Ordering::Acquire) {
                    return Vec::new();
                }
                let rx = st.incoming.get_or_insert_with(|| {
                    PqReceiver::new(MLKEM768_EK_SIZE, KEM_KEY_SOURCE, KEM_KEY_REPAIR)
                });
                if !rx.add(kind, n, idx, seed, data) {
                    return Vec::new();
                }
                let ek_bytes = rx.blob();
                let ek = match ml_kem::EncapsulationKey::<MlKem768>::new_from_slice(&ek_bytes) {
                    Ok(ek) => ek,
                    Err(_) => {
                        st.failed = Some("invalid ML-KEM-768 encapsulation key".into());
                        return Vec::new();
                    }
                };
                let mut rnd = Zeroizing::new([0u8; 32]);
                if getrandom::fill(rnd.as_mut()).is_err() {
                    st.failed = Some("OS randomness failed".into());
                    return Vec::new();
                }
                let (ct, shared) = ek.encapsulate_deterministic(&(*rnd).into());
                let ct_bytes: Vec<u8> = ct.as_slice().to_vec();
                debug_assert_eq!(ct_bytes.len(), MLKEM768_CT_SIZE);
                let mut transcript = Vec::with_capacity(ek_bytes.len() + ct_bytes.len());
                transcript.extend_from_slice(&ek_bytes);
                transcript.extend_from_slice(&ct_bytes);

                let shared_bytes: [u8; 32] = shared.into();
                if let Err(err) = sess.upgrade(&shared_bytes, &transcript) {
                    st.failed = Some(err.to_string());
                    return Vec::new();
                }

                let mut sender = PqSender::new(&ct_bytes, KEM_CIPHER_SOURCE, KEM_CIPHER_REPAIR);
                let flight = sender.flight_count();
                let frames = sender.take(flight);
                st.out = Some(sender);
                st.incoming = None;
                st.answered.clear();
                self.done.store(true, Ordering::Release);
                drop(st);

                frames.into_iter().map(|f| sess.seal_initial(&f)).collect()
            }
            KEM_HAVE => {
                if st.initiator || !self.done.load(Ordering::Acquire) {
                    return Vec::new();
                }
                if !st.answered.insert(idx) {
                    return Vec::new();
                }
                let Some(sender) = st.out.as_mut() else {
                    return Vec::new();
                };
                let missing = sender.n.saturating_sub(n as usize);
                if missing == 0 {
                    return Vec::new();
                }
                let frames = sender.take(missing + 2);
                drop(st);

                frames.into_iter().map(|f| sess.seal_initial(&f)).collect()
            }
            KEM_CIPHER_SOURCE | KEM_CIPHER_REPAIR => {
                if !st.initiator || self.done.load(Ordering::Acquire) {
                    return Vec::new();
                }
                let Some(rx) = st.incoming.as_mut() else {
                    return Vec::new();
                };
                if !rx.add(kind, n, idx, seed, data) {
                    return Vec::new();
                }
                let ct_bytes = rx.blob();
                let Ok(ct_arr) = ct_bytes.as_slice().try_into() else {
                    st.failed = Some("invalid ML-KEM-768 ciphertext size".into());
                    return Vec::new();
                };
                let Some(dk) = st.dk.take() else {
                    return Vec::new();
                };
                let shared: [u8; 32] = dk.decapsulate(&ct_arr).into();
                let mut transcript = Vec::with_capacity(st.ek_bytes.len() + ct_bytes.len());
                transcript.extend_from_slice(&st.ek_bytes);
                transcript.extend_from_slice(&ct_bytes);

                if let Err(err) = sess.upgrade(&shared, &transcript) {
                    st.failed = Some(err.to_string());
                    return Vec::new();
                }
                st.out = None;
                st.incoming = None;
                st.ek_bytes.clear();
                self.done.store(true, Ordering::Release);
                drop(st);

                // Immediately send a KEEPALIVE under phase-1 keys to confirm upgrade.
                vec![sess.seal(&frame::build_keepalive(1))]
            }
            _ => Vec::new(),
        }
    }

    /// Releases responder ciphertext cache once the peer proves it holds phase-1 keys.
    pub fn confirm(&self) {
        if self.confirmed.load(Ordering::Acquire) {
            return;
        }
        let mut st = self.inner.lock();
        if self.done.load(Ordering::Acquire) {
            st.out = None;
            st.answered.clear();
            self.confirmed.store(true, Ordering::Release);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{CAPABILITIES_DEFAULT, Initiator, Responder};

    #[test]
    fn pq_exchange_succeeds_under_30_percent_loss() {
        let psk = [0x33u8; 32];
        let init = Initiator::new(psk, CAPABILITIES_DEFAULT).unwrap();
        let resp = Responder::new(vec![psk], CAPABILITIES_DEFAULT);
        let hello = init.hello().unwrap();
        let (resp_pkt, srv, _) = resp.accept_key(&hello, None).unwrap();
        let cli = init.finish(&resp_pkt).unwrap();

        let cli_pq = PqState::new();
        let srv_pq = PqState::new();

        let ek_flight = cli_pq.initiate(&cli).unwrap();
        let mut ct_flight = Vec::new();
        // Drop every 3rd packet (~33% loss).
        for (i, wire) in ek_flight.into_iter().enumerate() {
            if i % 3 == 0 {
                continue;
            }
            let (pt, hdr) = srv.open_packet(&wire).unwrap();
            assert!(!hdr.upgraded);
            let frame::Frame::Kem {
                kind,
                n,
                idx,
                seed,
                data,
            } = frame::parse(&pt).unwrap()
            else {
                panic!("expected KEM");
            };
            ct_flight.extend(srv_pq.handle(&srv, kind, n, idx, seed, data));
        }
        assert!(srv_pq.is_done());
        assert!(srv.upgraded());
        assert!(!ct_flight.is_empty());

        let mut confirm_pkts = Vec::new();
        for (i, wire) in ct_flight.into_iter().enumerate() {
            if i % 3 == 1 {
                continue;
            }
            let (pt, hdr) = cli.open_packet(&wire).unwrap();
            assert!(!hdr.upgraded);
            let frame::Frame::Kem {
                kind,
                n,
                idx,
                seed,
                data,
            } = frame::parse(&pt).unwrap()
            else {
                panic!("expected KEM");
            };
            confirm_pkts.extend(cli_pq.handle(&cli, kind, n, idx, seed, data));
        }
        assert!(cli_pq.is_done());
        assert!(cli.upgraded());
        assert_eq!(confirm_pkts.len(), 1);

        // Confirm packet must decrypt under phase-1 keys on server.
        let (pt, hdr) = srv.open_packet(&confirm_pkts[0]).unwrap();
        assert!(hdr.upgraded);
        assert!(matches!(
            frame::parse(&pt).unwrap(),
            frame::Frame::Keepalive(_)
        ));
    }
}
