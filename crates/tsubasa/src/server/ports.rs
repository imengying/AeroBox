//! Multi-port UDP socket affinity (`PortSet`), per-user wire framing (`ServerWire`),
//! and active server session / stream transport handles.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use parking_lot::{Mutex, RwLock};
use tokio::net::UdpSocket;

use crate::crypto::MAX_PATHS;
use crate::frame::MAX_PORTS;
use crate::link::Link;
use crate::mimic::QuicDataShaper;
use crate::obfs::Obfuscator;
use crate::stream::{StreamConn, StreamTransport};
use crate::{Error, Result};

const MAX_PORT_VIA: usize = 8192;

#[derive(Clone)]
pub(super) enum ServerWire {
    Bare,
    Obfs(Arc<Obfuscator>),
    Quic(Arc<QuicDataShaper>),
}

impl ServerWire {
    pub(super) fn wrap(&self, inner: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Bare => Ok(inner.to_vec()),
            Self::Obfs(o) => o.wrap(inner),
            Self::Quic(q) => q.wrap(inner),
        }
    }

    pub(super) fn unwrap(&self, raw: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Bare => Ok(raw.to_vec()),
            Self::Obfs(o) => o.unwrap(raw),
            Self::Quic(q) => q.unwrap(raw),
        }
    }

    pub(super) fn peek_sid(&self, raw: &[u8]) -> Option<u32> {
        match self {
            Self::Bare => {
                (raw.len() >= 4).then(|| u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]))
            }
            Self::Obfs(o) => o.peek_sid(raw),
            Self::Quic(q) => q.peek_sid(raw),
        }
    }
}

struct PortVia {
    sock_idx: usize,
    sure: bool,
    at: Instant,
}

/// Bounded multi-port UDP listener with authenticated flow-to-socket affinity.
pub(super) struct PortSet {
    pub(super) socks: Vec<Arc<UdpSocket>>,
    pub(super) ports: Vec<u16>,
    via: RwLock<HashMap<SocketAddr, PortVia>>,
}

impl PortSet {
    pub(super) async fn bind(addrs: &[SocketAddr]) -> Result<Self> {
        if addrs.is_empty() || addrs.len() > MAX_PORTS {
            return Err(Error::InvalidConfig(format!(
                "tsubasa server requires 1..={MAX_PORTS} listen addresses"
            )));
        }
        let mut socks = Vec::with_capacity(addrs.len());
        let mut ports = Vec::with_capacity(addrs.len());
        for &addr in addrs {
            let s = UdpSocket::bind(addr).await?;
            ports.push(s.local_addr()?.port());
            socks.push(Arc::new(s));
        }
        Ok(Self {
            socks,
            ports,
            via: RwLock::new(HashMap::new()),
        })
    }

    pub(super) fn note(&self, addr: SocketAddr, sock_idx: usize, sure: bool) {
        if self.socks.len() <= 1 {
            return;
        }
        let now = Instant::now();
        {
            let v = self.via.read();
            if let Some(cur) = v.get(&addr) {
                if cur.sock_idx == sock_idx
                    && (cur.sure || !sure)
                    && now.saturating_duration_since(cur.at) < Duration::from_secs(30)
                {
                    return;
                }
                if cur.sure && !sure && cur.sock_idx != sock_idx {
                    return;
                }
            }
        }
        let mut v = self.via.write();
        if v.len() >= MAX_PORT_VIA && !v.contains_key(&addr) {
            let cut = now.checked_sub(Duration::from_secs(600)).unwrap_or(now);
            v.retain(|_, pv| pv.at >= cut);
            if v.len() >= MAX_PORT_VIA {
                if !sure {
                    return;
                }
                // Authenticated peer: evict oldest unverified entry (or oldest entry overall).
                let victim = v
                    .iter()
                    .filter(|(_, pv)| !pv.sure)
                    .min_by_key(|(_, pv)| pv.at)
                    .or_else(|| v.iter().min_by_key(|(_, pv)| pv.at))
                    .map(|(k, _)| *k);
                if let Some(victim) = victim {
                    v.remove(&victim);
                }
            }
        }
        let keep_sure = v
            .get(&addr)
            .is_some_and(|cur| cur.sure && cur.sock_idx == sock_idx);
        v.insert(
            addr,
            PortVia {
                sock_idx,
                sure: sure || keep_sure,
                at: now,
            },
        );
    }

    pub(super) async fn send_to(&self, data: &[u8], addr: SocketAddr) -> io::Result<()> {
        let idx = if self.socks.len() <= 1 {
            0
        } else {
            self.via
                .read()
                .get(&addr)
                .map_or(0, |v| v.sock_idx)
                .min(self.socks.len() - 1)
        };
        self.socks[idx].send_to(data, addr).await?;
        Ok(())
    }

    pub(super) fn prune(&self) {
        if self.socks.len() <= 1 {
            return;
        }
        let cut = Instant::now()
            .checked_sub(Duration::from_secs(600))
            .unwrap_or_else(Instant::now);
        self.via.write().retain(|_, v| v.at >= cut);
    }
}

pub(super) struct ServerSession {
    pub(super) key_idx: usize,
    pub(super) link: Arc<Link>,
    path_peers: Mutex<[Option<SocketAddr>; MAX_PATHS]>,
    primary_peer: Mutex<SocketAddr>,
    pub(super) last_rx: Mutex<Instant>,
}

impl ServerSession {
    pub(super) fn new(key_idx: usize, link: Arc<Link>, peer: SocketAddr) -> Self {
        let mut path_peers = [None; MAX_PATHS];
        path_peers[0] = Some(peer);
        Self {
            key_idx,
            link,
            path_peers: Mutex::new(path_peers),
            primary_peer: Mutex::new(peer),
            last_rx: Mutex::new(Instant::now()),
        }
    }

    pub(super) fn update_peer(&self, path: u8, peer: SocketAddr, newest: bool) {
        *self.last_rx.lock() = Instant::now();
        if newest {
            let mut pp = self.path_peers.lock();
            pp[path as usize] = Some(peer);
            if path == 0 {
                *self.primary_peer.lock() = peer;
            }
        }
    }

    pub(super) fn peer_for(&self, path: u8) -> SocketAddr {
        let pp = self.path_peers.lock();
        pp[path as usize].unwrap_or_else(|| *self.primary_peer.lock())
    }
}

pub(super) struct ServerStreamEntry {
    pub(super) conn: StreamConn,
    pub(super) cur_sess: Arc<RwLock<Arc<ServerSession>>>,
}

pub(super) struct ServerStreamTransport {
    pub(super) cur_sess: Arc<RwLock<Arc<ServerSession>>>,
    pub(super) token: u32,
    pub(super) ports: Weak<PortSet>,
    pub(super) wire: ServerWire,
}

impl StreamTransport for ServerStreamTransport {
    fn send_packet<'a>(
        &'a self,
        pkt: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(async move {
            let Some(ports) = self.ports.upgrade() else {
                return Err(Error::Closed);
            };
            let sess = Arc::clone(&self.cur_sess.read());
            let (path, wire) = sess.link.encode_stream(self.token, &pkt)?;
            let peer = sess.peer_for(path);
            let out = self.wire.wrap(&wire)?;
            ports.send_to(&out, peer).await?;
            Ok(())
        })
    }

    fn max_packet(&self) -> usize {
        self.cur_sess.read().link.max_stream_payload()
    }
}
