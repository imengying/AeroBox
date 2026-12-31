//! Non-blocking active-probe HTTP/3 fallback relay (`PROTOCOL.md` §8.5)
//! with RFC 9000 §8.1 3x anti-amplification budget prior to address validation.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use super::OutboundDialer;
use super::ports::PortSet;
use crate::protocol::tsubasa::mimic::parse_long_header_cids;

const PROBE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const PROBE_MAX_PEERS: usize = 256;
const PROBE_QUEUE_DEPTH: usize = 32;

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

            let mut bytes_in: usize = 0;
            let mut bytes_out: usize = 0;
            let mut validated = false;
            let mut site_scids: Vec<Vec<u8>> = Vec::new();
            let mut client_cids: Vec<Vec<u8>> = Vec::new();
            let mut buf = vec![0u8; 4096];

            // Drain any datagrams queued while dial_udp was in flight.
            while let Ok(dg) = rx.try_recv() {
                probe_forward_client(
                    &sock,
                    &dg,
                    &mut bytes_in,
                    &mut validated,
                    &site_scids,
                    &mut client_cids,
                )
                .await;
            }

            let idle_sleep = tokio::time::sleep(PROBE_IDLE_TIMEOUT);
            tokio::pin!(idle_sleep);

            loop {
                tokio::select! {
                    maybe = rx.recv() => {
                        let Some(dg) = maybe else { break };
                        idle_sleep.as_mut().reset(tokio::time::Instant::now() + PROBE_IDLE_TIMEOUT);
                        probe_forward_client(
                            &sock,
                            &dg,
                            &mut bytes_in,
                            &mut validated,
                            &site_scids,
                            &mut client_cids,
                        )
                        .await;
                    }
                    res = sock.recv(&mut buf) => {
                        let Ok(n) = res else { break };
                        if n == 0 {
                            continue;
                        }
                        idle_sleep.as_mut().reset(tokio::time::Instant::now() + PROBE_IDLE_TIMEOUT);
                        let pkt = &buf[..n];
                        if !validated {
                            if let Some((_, scid)) = parse_long_header_cids(pkt)
                                && scid.len() >= 8
                                && !client_cids.iter().any(|c| c.as_slice() == scid)
                                && site_scids.len() < 8
                                && !site_scids.iter().any(|c| c.as_slice() == scid)
                            {
                                site_scids.push(scid.to_vec());
                            }
                            let budget = bytes_in.saturating_mul(3);
                            if bytes_out.saturating_add(n) > budget {
                                continue;
                            }
                            bytes_out = bytes_out.saturating_add(n);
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

async fn probe_forward_client(
    sock: &UdpSocket,
    dg: &[u8],
    bytes_in: &mut usize,
    validated: &mut bool,
    site_scids: &[Vec<u8>],
    client_cids: &mut Vec<Vec<u8>>,
) {
    *bytes_in = bytes_in.saturating_add(dg.len());
    if !*validated {
        let matched_site_cid = if let Some((dcid, _)) = parse_long_header_cids(dg) {
            site_scids.iter().any(|c| c.as_slice() == dcid)
        } else if (dg.first().copied().unwrap_or(0) & 0xc0) == 0x40 {
            site_scids
                .iter()
                .any(|c| dg.len() > 1 + c.len() && &dg[1..1 + c.len()] == c.as_slice())
        } else {
            false
        };
        if matched_site_cid {
            *validated = true;
        } else if let Some((dcid, _)) = parse_long_header_cids(dg)
            && dcid.len() >= 8
            && client_cids.len() < 8
            && !client_cids.iter().any(|x| x.as_slice() == dcid)
        {
            client_cids.push(dcid.to_vec());
        }
    }
    let _ = sock.send(dg).await;
}
