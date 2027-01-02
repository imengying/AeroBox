//! Multi-port UDP socket affinity (`PortSet`), per-session auto-detected wire dress
//! (`Dress`, `Worn`, `ServerWire`), and active server session / stream transport handles.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use parking_lot::{Mutex, RwLock};
use tokio::net::UdpSocket;

use crate::protocol::tsubasa::crypto::{CAP_BACK, CAP_WAITS, MAX_PATHS};
use crate::protocol::tsubasa::frame::{Knock, MAX_PORTS};
use crate::protocol::tsubasa::link::Link;
use crate::protocol::tsubasa::mimic::{DATA_OVERHEAD_SERVER, QuicDataShaper};
use crate::protocol::tsubasa::obfs::{OBFS_OVERHEAD, Obfuscator};
use crate::protocol::tsubasa::stream::{StreamConn, StreamTransport};
use crate::protocol::tsubasa::{Error, ObfsMode, Result};

const MAX_PORT_VIA: usize = 8192;
const KNOCK_COPIES: usize = 3;
const KNOCK_LEN: usize = 32;
const KNOCK_BURST: u32 = 64;
const KNOCK_WINDOW: Duration = Duration::from_secs(10);

pub(super) enum KnockErr {
    NoPort,
    Io,
}

pub(super) struct KnockState {
    pub(super) sent: Vec<Knock>,
    since: Instant,
    count: u32,
}

impl KnockState {
    fn new(now: Instant) -> Self {
        Self {
            sent: Vec::new(),
            since: now,
            count: 0,
        }
    }

    pub(super) fn allow(&mut self, now: Instant) -> bool {
        if now.saturating_duration_since(self.since) >= KNOCK_WINDOW {
            self.since = now;
            self.count = 0;
        }
        if self.count >= KNOCK_BURST {
            return false;
        }
        self.count += 1;
        true
    }
}

/// Outer wire dress automatically detected per client session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Dress {
    Bare,
    ObfsTls,
    ObfsPlain,
    Quic,
}

/// Hint key identifying `(user_key, dress, short_header)` for fast per-peer unwrap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct Worn {
    pub(super) key_idx: Option<usize>,
    pub(super) dress: Dress,
    pub(super) short: bool,
}

#[derive(Clone)]
pub(super) enum ServerWire {
    Bare,
    ObfsFull(Arc<Obfuscator>),
    ObfsShort(Arc<Obfuscator>),
    Quic(Arc<QuicDataShaper>),
}

impl ServerWire {
    pub(super) fn overhead(&self) -> usize {
        match self {
            Self::Bare => 0,
            Self::ObfsFull(_) => OBFS_OVERHEAD,
            Self::ObfsShort(o) => o.short_overhead(),
            Self::Quic(_) => DATA_OVERHEAD_SERVER,
        }
    }

    pub(super) fn wrap(&self, inner: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Bare => Ok(inner.to_vec()),
            Self::ObfsFull(o) => o.wrap(inner),
            Self::ObfsShort(o) => o.wrap_short(inner),
            Self::Quic(q) => q.wrap(inner),
        }
    }
}

/// Precomputed per-user wire codecs for auto-detecting bare / obfs / QUIC-look clients.
pub(super) struct UserCodecs {
    pub(super) obfs_tls: Arc<Obfuscator>,
    pub(super) obfs_plain: Arc<Obfuscator>,
    pub(super) quic_full: Arc<QuicDataShaper>,
    pub(super) quic_short: Arc<QuicDataShaper>,
}

impl UserCodecs {
    pub(super) fn new(psk: &[u8; 32]) -> Self {
        let obfs_tls = Arc::new(Obfuscator::new(psk, ObfsMode::Tls));
        let obfs_plain = Arc::new(obfs_tls.with_mode(ObfsMode::Plain));
        let quic_full = Arc::new(QuicDataShaper::new(psk, false));
        let quic_short = Arc::new(quic_full.with_short());
        Self {
            obfs_tls,
            obfs_plain,
            quic_full,
            quic_short,
        }
    }

    pub(super) fn wire_for(&self, dress: Dress, short: bool) -> ServerWire {
        match (dress, short) {
            (Dress::Bare, _) => ServerWire::Bare,
            (Dress::ObfsTls, false) => ServerWire::ObfsFull(Arc::clone(&self.obfs_tls)),
            (Dress::ObfsTls, true) => ServerWire::ObfsShort(Arc::clone(&self.obfs_tls)),
            (Dress::ObfsPlain, false) => ServerWire::ObfsFull(Arc::clone(&self.obfs_plain)),
            (Dress::ObfsPlain, true) => ServerWire::ObfsShort(Arc::clone(&self.obfs_plain)),
            (Dress::Quic, false) => ServerWire::Quic(Arc::clone(&self.quic_full)),
            (Dress::Quic, true) => ServerWire::Quic(Arc::clone(&self.quic_short)),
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

    /// Sends `KNOCK_COPIES` random 32-byte UDP knock datagrams (`b[0] = 0x20 | (b[0] & 0x0f)`)
    /// from the listener socket matching `server_port` to `to`.
    pub(super) async fn send_knock(
        &self,
        server_port: u16,
        to: SocketAddr,
    ) -> std::result::Result<(), KnockErr> {
        let Some(idx) = self.ports.iter().position(|&p| p == server_port) else {
            return Err(KnockErr::NoPort);
        };
        for _ in 0..KNOCK_COPIES {
            let mut pkt = [0u8; KNOCK_LEN];
            if getrandom::fill(&mut pkt).is_err() {
                return Err(KnockErr::Io);
            }
            pkt[0] = 0x20 | (pkt[0] & 0x0f);
            self.socks[idx]
                .send_to(&pkt, to)
                .await
                .map_err(|_| KnockErr::Io)?;
        }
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
    pub(super) dress: Dress,
    pub(super) short: bool,
    pub(super) wire: ServerWire,
    pub(super) comes_back: bool,
    pub(super) site: String,
    pub(super) born: Instant,
    pub(super) link: Arc<Link>,
    path_peers: Mutex<[Option<SocketAddr>; MAX_PATHS]>,
    primary_peer: Mutex<SocketAddr>,
    pub(super) last_rx: Mutex<Instant>,
    pub(super) knock: Mutex<KnockState>,
}

impl ServerSession {
    pub(super) fn new(
        key_idx: usize,
        dress: Dress,
        wire: ServerWire,
        site: String,
        link: Arc<Link>,
        peer: SocketAddr,
    ) -> Self {
        let mut path_peers = [None; MAX_PATHS];
        path_peers[0] = Some(peer);
        let short = link.short();
        let comes_back = (dress == Dress::Quic && link.has(CAP_BACK)) || link.has(CAP_WAITS);
        let now = Instant::now();
        Self {
            key_idx,
            dress,
            short,
            wire,
            comes_back,
            site,
            born: now,
            link,
            path_peers: Mutex::new(path_peers),
            primary_peer: Mutex::new(peer),
            last_rx: Mutex::new(now),
            knock: Mutex::new(KnockState::new(now)),
        }
    }

    pub(super) fn update_peer(&self, path: u8, peer: SocketAddr, newest: bool) {
        *self.last_rx.lock() = Instant::now();
        if newest && (path as usize) < MAX_PATHS {
            let mut pp = self.path_peers.lock();
            pp[path as usize] = Some(peer);
            if path == 0 {
                *self.primary_peer.lock() = peer;
            }
        }
    }

    pub(super) fn peer_for(&self, path: u8) -> SocketAddr {
        let pp = self.path_peers.lock();
        pp.get(path as usize)
            .copied()
            .flatten()
            .unwrap_or_else(|| *self.primary_peer.lock())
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
            let out = sess.wire.wrap(&wire)?;
            ports.send_to(&out, peer).await?;
            Ok(())
        })
    }

    fn max_packet(&self) -> usize {
        self.cur_sess.read().link.max_stream_payload()
    }
}
