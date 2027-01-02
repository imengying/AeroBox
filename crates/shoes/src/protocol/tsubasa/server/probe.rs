//! Non-blocking active-probe HTTP/3 fallback relay (`PROTOCOL.md` §8.5)
//! with RFC 9000 §8.1 3x anti-amplification budget and Handshake/CID address validation.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use tokio::task::JoinSet;

use super::OutboundDialer;
use super::ports::PortSet;
use crate::protocol::tsubasa::mimic::parse_long_header_cids;

const PROBE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const PROBE_MAX_PEERS: usize = 256;
const PROBE_QUEUE_DEPTH: usize = 32;
const MIN_VALIDATING_CID: usize = 8;
const PROBE_MAX_CIDS: usize = 4;

struct ProbeEntry {
    tx: mpsc::Sender<Vec<u8>>,
    last_active: Instant,
}

pub(super) struct ProbeRelay {
    ports: Weak<PortSet>,
    dialer: Arc<dyn OutboundDialer>,
    peers: HashMap<SocketAddr, ProbeEntry>,
}

impl ProbeRelay {
    pub(super) fn new(ports: Weak<PortSet>, dialer: Arc<dyn OutboundDialer>) -> Self {
        Self {
            ports,
            dialer,
            peers: HashMap::new(),
        }
    }

    pub(super) fn has_peer(&self, peer: SocketAddr) -> bool {
        self.peers.get(&peer).is_some_and(|e| !e.tx.is_closed())
    }

    /// Non-blocking handoff of probe datagrams to a per-peer background relay task targeting `site`.
    pub(super) fn forward(
        &mut self,
        peer: SocketAddr,
        site: String,
        datagrams: Vec<Vec<u8>>,
        tasks: &mut JoinSet<()>,
    ) {
        if datagrams.is_empty() {
            return;
        }
        let now = Instant::now();
        if let Some(entry) = self.peers.get_mut(&peer)
            && !entry.tx.is_closed()
        {
            entry.last_active = now;
            for dg in datagrams {
                let _ = entry.tx.try_send(dg);
            }
            return;
        }
        self.peers.remove(&peer);

        if self.peers.len() >= PROBE_MAX_PEERS {
            self.prune();
            if self.peers.len() >= PROBE_MAX_PEERS {
                return;
            }
        }

        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(PROBE_QUEUE_DEPTH);
        for dg in datagrams {
            let _ = tx.try_send(dg);
        }
        self.peers.insert(
            peer,
            ProbeEntry {
                tx,
                last_active: now,
            },
        );

        let ports = Weak::clone(&self.ports);
        let dialer = Arc::clone(&self.dialer);
        crate::runtime::network_tasks::spawn_in(tasks, async move {
            let Ok(Ok(sock)) =
                tokio::time::timeout(Duration::from_secs(3), dialer.dial_udp(&site)).await
            else {
                return;
            };

            let mut state = ProbeFlowState::default();
            let mut buf = vec![0u8; 4096];

            while let Ok(dg) = rx.try_recv() {
                state.on_prober(&dg);
                let _ = sock.send(&dg).await;
            }

            let idle_sleep = tokio::time::sleep(PROBE_IDLE_TIMEOUT);
            tokio::pin!(idle_sleep);

            loop {
                tokio::select! {
                    maybe = rx.recv() => {
                        let Some(dg) = maybe else { break };
                        idle_sleep.as_mut().reset(tokio::time::Instant::now() + PROBE_IDLE_TIMEOUT);
                        state.on_prober(&dg);
                        let _ = sock.send(&dg).await;
                    }
                    res = sock.recv(&mut buf) => {
                        let Ok(n) = res else { break };
                        if n == 0 {
                            continue;
                        }
                        idle_sleep.as_mut().reset(tokio::time::Instant::now() + PROBE_IDLE_TIMEOUT);
                        let pkt = &buf[..n];
                        if !state.allow_site_packet(pkt) {
                            continue;
                        }
                        let Some(ports) = ports.upgrade() else {
                            break;
                        };
                        let _ = ports.send_to(pkt, peer).await;
                    }
                    _ = &mut idle_sleep => break,
                }
            }
        });
    }

    pub(super) fn prune(&mut self) {
        let now = Instant::now();
        self.peers.retain(|_, e| {
            !e.tx.is_closed() && now.saturating_duration_since(e.last_active) < PROBE_IDLE_TIMEOUT
        });
    }
}

#[derive(Default)]
struct ProbeFlowState {
    bytes_in: usize,
    bytes_out: usize,
    validated: bool,
    over: bool,
    too_many: bool,
    site_scids: Vec<Vec<u8>>,
    own_cids: Vec<Vec<u8>>,
}

impl ProbeFlowState {
    fn on_prober(&mut self, dg: &[u8]) {
        self.bytes_in = self.bytes_in.saturating_add(dg.len());
        if self.validated || dg.is_empty() {
            return;
        }
        // RFC 9000 §8.1: a Handshake packet after the site stayed within its 3x budget
        // validates the peer even when the site uses short (<8 byte) CIDs (e.g. quic-go).
        if self.bytes_out > 0 && !self.over && has_quic_handshake(dg) {
            self.validated = true;
            return;
        }
        if (dg[0] & 0x80) == 0 {
            if self
                .site_scids
                .iter()
                .any(|c| dg.len() > 1 + c.len() && &dg[1..1 + c.len()] == c.as_slice())
            {
                self.validated = true;
            }
            return;
        }
        let Some((dcid, _)) = parse_long_header_cids(dg) else {
            return;
        };
        if self.site_scids.iter().any(|c| c.as_slice() == dcid) {
            self.validated = true;
            return;
        }
        if !self.own_cids.iter().any(|c| c.as_slice() == dcid) {
            if self.own_cids.len() >= PROBE_MAX_CIDS {
                self.too_many = true;
            } else {
                self.own_cids.push(dcid.to_vec());
            }
        }
    }

    fn allow_site_packet(&mut self, pkt: &[u8]) -> bool {
        if self.validated {
            return true;
        }
        if let Some((_, scid)) = parse_long_header_cids(pkt)
            && scid.len() >= MIN_VALIDATING_CID
            && !self.too_many
            && !self.own_cids.iter().any(|c| c.as_slice() == scid)
            && self.site_scids.len() < PROBE_MAX_CIDS
            && !self.site_scids.iter().any(|c| c.as_slice() == scid)
        {
            self.site_scids.push(scid.to_vec());
        }
        let budget = self.bytes_in.saturating_mul(3);
        if self.bytes_out.saturating_add(pkt.len()) > budget {
            self.over = true;
            return false;
        }
        self.bytes_out = self.bytes_out.saturating_add(pkt.len());
        true
    }
}

fn read_quic_varint(b: &[u8]) -> Option<(usize, usize)> {
    let first = *b.first()?;
    let width = 1usize << (first >> 6);
    if b.len() < width {
        return None;
    }
    let mut v = (first & 0x3f) as u64;
    for &byte in &b[1..width] {
        v = (v << 8) | byte as u64;
    }
    usize::try_from(v).ok().map(|n| (n, width))
}

/// Reports whether a QUIC v1 or v2 Handshake packet appears among the coalesced packets in `b`.
fn has_quic_handshake(mut b: &[u8]) -> bool {
    loop {
        let Some((dcid, scid)) = parse_long_header_cids(b) else {
            return false;
        };
        let mut kind = (b[0] >> 4) & 0x03;
        let version = u32::from_be_bytes([b[1], b[2], b[3], b[4]]);
        match version {
            1 => {}
            0x6b33_43cf => kind = (kind + 3) & 0x03, // RFC 9369 QUIC v2
            _ => return false,
        }
        let hdr_len = 7 + dcid.len() + scid.len();
        b = &b[hdr_len..];
        match kind {
            2 => return true,  // Handshake
            3 => return false, // Retry has no length field
            0 => {
                // Initial carries a token length + token before payload length.
                let Some((tok_len, w)) = read_quic_varint(b) else {
                    return false;
                };
                if tok_len > b.len() - w {
                    return false;
                }
                b = &b[w + tok_len..];
            }
            _ => {}
        }
        let Some((pkt_len, w)) = read_quic_varint(b) else {
            return false;
        };
        if pkt_len > b.len() - w {
            return false;
        }
        b = &b[w + pkt_len..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_quic_long(
        version: u32,
        kind_bits: u8,
        dcid: &[u8],
        scid: &[u8],
        payload: &[u8],
    ) -> Vec<u8> {
        let mut b = Vec::new();
        b.push(0xc0 | ((kind_bits & 0x03) << 4));
        b.extend_from_slice(&version.to_be_bytes());
        b.push(dcid.len() as u8);
        b.extend_from_slice(dcid);
        b.push(scid.len() as u8);
        b.extend_from_slice(scid);
        if (version == 1 && kind_bits == 0) || (version == 0x6b33_43cf && kind_bits == 1) {
            b.push(0); // empty token
        }
        b.push(payload.len() as u8);
        b.extend_from_slice(payload);
        b
    }

    #[test]
    fn short_cid_site_validates_on_handshake_packet() {
        let mut state = ProbeFlowState::default();
        let init = fake_quic_long(1, 0, &[1, 2, 3, 4, 5, 6, 7, 8], &[9, 9, 9, 9], &[0; 1200]);
        state.on_prober(&init);
        assert!(!state.validated);

        // Site answers with a 4-byte SCID (like quic-go) within 3x budget.
        let site_reply = fake_quic_long(1, 0, &[9, 9, 9, 9], &[0xaa, 0xbb, 0xcc, 0xdd], &[0; 100]);
        assert!(state.allow_site_packet(&site_reply));
        assert!(state.site_scids.is_empty());

        // Prober sends a coalesced Initial + Handshake packet -> validates immediately.
        let mut flight = fake_quic_long(1, 0, &[0xaa, 0xbb, 0xcc, 0xdd], &[9, 9, 9, 9], &[0; 16]);
        flight.extend_from_slice(&fake_quic_long(
            1,
            2,
            &[0xaa, 0xbb, 0xcc, 0xdd],
            &[9, 9, 9, 9],
            &[0; 24],
        ));
        assert!(has_quic_handshake(&flight));
        state.on_prober(&flight);
        assert!(state.validated);
    }
}
