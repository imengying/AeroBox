//! Multi-user, multi-port Tsubasa UDP server engine (`TsubasaServer`).
//!
//! Accepts Tsubasa sessions on 1..=64 UDP ports (preserving port flow affinity via `PortSet`),
//! supports both Section 7 AES-256-CTR obfuscation and Section 8 QUIC look (with optional
//! HTTP/3 active-probe fallback and RFC 9000 §8.1 3x anti-amplification), in-session or 1-RTT
//! hybrid ML-KEM-768 PQ upgrade, `PORTS` discovery, `ACK` reports, `PROBEREQ`, `FEC`/`HARQ`,
//! `KeepInPlace` migration, optional `max_rate` stream pacing, and delegates outbound TCP/UDP
//! connections through a host-supplied [`OutboundDialer`].

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use parking_lot::{Mutex, RwLock};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use crate::argon2id::derive_psk;
use crate::crypto::{CAP_DATAGRAM, CAP_PQ, CAP_STREAM, MAX_PATHS, Responder, is_init};
use crate::frame::MAX_PORTS;
use crate::link::{Link, LinkEvent};
use crate::mimic::{
    AcceptOutcome, DATA_OVERHEAD_SERVER, LookMode, QuicAcceptor, QuicDataShaper,
    parse_long_header_cids,
};
use crate::obfs::{OBFS_OVERHEAD, ObfsMode, Obfuscator};
use crate::sizing::{DEFAULT_MAX_WIRE, Window};
use crate::stream::{
    RESET_DIAL_FAILED, RESET_TARGET, StreamConfig, StreamConn, StreamTransport, TsubasaStream,
    UDP_PREFIX,
};
use crate::{Error, Result};

const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(180);
const UDP_FLOW_IDLE: Duration = Duration::from_secs(120);
const PROBE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const PROBE_MAX_PEERS: usize = 256;
const ACK_INTERVAL: Duration = Duration::from_millis(50);
const PRUNE_INTERVAL: Duration = Duration::from_secs(30);

pub type DialTcpFuture<'a> =
    Pin<Box<dyn Future<Output = io::Result<Box<dyn AsyncStream>>> + Send + 'a>>;
pub type DialUdpFuture<'a> = Pin<Box<dyn Future<Output = io::Result<Arc<UdpSocket>>> + Send + 'a>>;
type StreamConnMap = Arc<Mutex<HashMap<(usize, u32), Arc<ServerStreamEntry>>>>;

/// Host-provided TCP + UDP outbound dialer (enforces SSRF/loopback policy in `aerobox-server`).
pub trait OutboundDialer: Send + Sync + 'static {
    fn dial_tcp<'a>(&'a self, target: &'a str) -> DialTcpFuture<'a>;

    fn dial_udp<'a>(&'a self, target: &'a str) -> DialUdpFuture<'a>;
}

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

/// Default unrestricted dialer (for unit/interop tests).
pub struct DefaultOutboundDialer;

impl OutboundDialer for DefaultOutboundDialer {
    fn dial_tcp<'a>(
        &'a self,
        target: &'a str,
    ) -> Pin<Box<dyn Future<Output = io::Result<Box<dyn AsyncStream>>> + Send + 'a>> {
        Box::pin(async move {
            let stream = TcpStream::connect(target).await?;
            let _ = stream.set_nodelay(true);
            let boxed: Box<dyn AsyncStream> = Box::new(stream);
            Ok(boxed)
        })
    }

    fn dial_udp<'a>(
        &'a self,
        target: &'a str,
    ) -> Pin<Box<dyn Future<Output = io::Result<Arc<UdpSocket>>> + Send + 'a>> {
        Box::pin(async move {
            let mut addrs = tokio::net::lookup_host(target).await?;
            let dst = addrs
                .next()
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no addresses resolved"))?;
            let bind_addr: SocketAddr = if dst.is_ipv6() {
                "[::]:0".parse().unwrap()
            } else {
                "0.0.0.0:0".parse().unwrap()
            };
            let sock = UdpSocket::bind(bind_addr).await?;
            sock.connect(dst).await?;
            Ok(Arc::new(sock))
        })
    }
}

#[derive(Debug, Clone)]
pub struct ServerUser {
    pub name: String,
    pub password: String,
    pub psk: Option<[u8; 32]>,
}

impl ServerUser {
    pub fn resolved_psk(&self) -> [u8; 32] {
        self.psk
            .unwrap_or_else(|| derive_psk(self.password.as_bytes()))
    }
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub listen_addrs: Vec<SocketAddr>,
    pub users: Vec<ServerUser>,
    pub obfs: bool,
    pub obfs_mode: ObfsMode,
    pub look: LookMode,
    pub look_site: Option<String>,
    pub fec: bool,
    pub pq: bool,
    pub max_rate: u64,
    pub max_wire: usize,
}

impl ServerConfig {
    pub fn capabilities(&self) -> u64 {
        let mut caps = CAP_STREAM | CAP_DATAGRAM;
        if self.pq || self.look == LookMode::Quic {
            caps |= CAP_PQ;
        }
        caps
    }

    pub fn effective_max_wire(&self) -> usize {
        if self.max_wire == 0 {
            DEFAULT_MAX_WIRE
        } else {
            self.max_wire
        }
    }
}

#[derive(Clone)]
enum ServerWire {
    Bare,
    Obfs(Arc<Obfuscator>),
    Quic(Arc<QuicDataShaper>),
}

impl ServerWire {
    fn wrap(&self, inner: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Bare => Ok(inner.to_vec()),
            Self::Obfs(o) => o.wrap(inner),
            Self::Quic(q) => q.wrap(inner),
        }
    }

    fn unwrap(&self, raw: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Bare => Ok(raw.to_vec()),
            Self::Obfs(o) => o.unwrap(raw),
            Self::Quic(q) => q.unwrap(raw),
        }
    }

    fn peek_sid(&self, raw: &[u8]) -> Option<u32> {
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

/// Multi-port UDP listener with authenticated flow-to-socket affinity.
struct PortSet {
    socks: Vec<Arc<UdpSocket>>,
    ports: Vec<u16>,
    via: RwLock<HashMap<SocketAddr, PortVia>>,
}

impl PortSet {
    async fn bind(addrs: &[SocketAddr]) -> Result<Self> {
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

    fn note(&self, addr: SocketAddr, sock_idx: usize, sure: bool) {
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

    async fn send_to(&self, data: &[u8], addr: SocketAddr) -> io::Result<()> {
        let idx = self
            .via
            .read()
            .get(&addr)
            .map_or(0, |v| v.sock_idx)
            .min(self.socks.len() - 1);
        self.socks[idx].send_to(data, addr).await?;
        Ok(())
    }

    fn prune(&self) {
        let cut = Instant::now()
            .checked_sub(Duration::from_secs(600))
            .unwrap_or_else(Instant::now);
        self.via.write().retain(|_, v| v.at >= cut);
    }
}

struct ServerSession {
    key_idx: usize,
    link: Arc<Link>,
    path_peers: Mutex<[Option<SocketAddr>; MAX_PATHS]>,
    primary_peer: Mutex<SocketAddr>,
    last_rx: Mutex<Instant>,
}

impl ServerSession {
    fn new(key_idx: usize, link: Arc<Link>, peer: SocketAddr) -> Self {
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

    fn update_peer(&self, path: u8, peer: SocketAddr, newest: bool) {
        *self.last_rx.lock() = Instant::now();
        if newest {
            let mut pp = self.path_peers.lock();
            pp[path as usize] = Some(peer);
            if path == 0 {
                *self.primary_peer.lock() = peer;
            }
        }
    }

    fn peer_for(&self, path: u8) -> SocketAddr {
        let pp = self.path_peers.lock();
        pp[path as usize].unwrap_or_else(|| *self.primary_peer.lock())
    }
}

struct ServerStreamEntry {
    conn: StreamConn,
    cur_sess: Arc<RwLock<Arc<ServerSession>>>,
}

struct ServerStreamTransport {
    cur_sess: Arc<RwLock<Arc<ServerSession>>>,
    token: u32,
    ports: Arc<PortSet>,
    wire: ServerWire,
}

impl StreamTransport for ServerStreamTransport {
    fn send_packet<'a>(
        &'a self,
        pkt: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(async move {
            let sess = Arc::clone(&self.cur_sess.read());
            let (path, wire) = sess.link.encode_stream(self.token, &pkt)?;
            let peer = sess.peer_for(path);
            let out = self.wire.wrap(&wire)?;
            self.ports.send_to(&out, peer).await?;
            Ok(())
        })
    }

    fn max_packet(&self) -> usize {
        self.cur_sess.read().link.max_stream_payload()
    }

    fn arrived(&self) -> (u64, u64) {
        self.cur_sess.read().link.arrived()
    }
}

// ---- Active-Probe HTTP/3 Fallback Relay (`PROTOCOL.md` §8.5) ----

struct ProbeEntry {
    sock: Arc<UdpSocket>,
    bytes_in: Arc<AtomicUsize>,
    validated: Arc<AtomicBool>,
    site_scids: Arc<Mutex<Vec<Vec<u8>>>>,
    client_cids: Arc<Mutex<Vec<Vec<u8>>>>,
    last_active: Arc<Mutex<Instant>>,
}

struct ProbeRelay {
    site: String,
    ports: Arc<PortSet>,
    dialer: Arc<dyn OutboundDialer>,
    peers: HashMap<SocketAddr, ProbeEntry>,
}

impl ProbeRelay {
    fn new(site: String, ports: Arc<PortSet>, dialer: Arc<dyn OutboundDialer>) -> Self {
        Self {
            site,
            ports,
            dialer,
            peers: HashMap::new(),
        }
    }

    async fn forward(
        &mut self,
        peer: SocketAddr,
        datagrams: Vec<Vec<u8>>,
        tasks: &mut JoinSet<()>,
    ) {
        if !self.peers.contains_key(&peer) {
            if self.peers.len() >= PROBE_MAX_PEERS {
                self.prune();
                if self.peers.len() >= PROBE_MAX_PEERS {
                    return;
                }
            }
            let Ok(Ok(sock)) =
                tokio::time::timeout(Duration::from_secs(3), self.dialer.dial_udp(&self.site))
                    .await
            else {
                return;
            };
            let bytes_in = Arc::new(AtomicUsize::new(0));
            let bytes_out = Arc::new(AtomicUsize::new(0));
            let validated = Arc::new(AtomicBool::new(false));
            let site_scids = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
            let client_cids = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
            let last_active = Arc::new(Mutex::new(Instant::now()));

            let entry = ProbeEntry {
                sock: Arc::clone(&sock),
                bytes_in: Arc::clone(&bytes_in),
                validated: Arc::clone(&validated),
                site_scids: Arc::clone(&site_scids),
                client_cids: Arc::clone(&client_cids),
                last_active: Arc::clone(&last_active),
            };
            self.peers.insert(peer, entry);

            let ports = Arc::clone(&self.ports);
            tasks.spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    match tokio::time::timeout(PROBE_IDLE_TIMEOUT, sock.recv(&mut buf)).await {
                        Ok(Ok(n)) if n > 0 => {
                            *last_active.lock() = Instant::now();
                            let pkt = &buf[..n];
                            if !validated.load(Ordering::Acquire) {
                                // Record any >=8-byte SCID chosen by the site that the peer never sent.
                                if let Some((_, scid)) = parse_long_header_cids(pkt)
                                    && scid.len() >= 8
                                {
                                    let known_by_client =
                                        client_cids.lock().iter().any(|c| c.as_slice() == scid);
                                    if !known_by_client {
                                        let mut s = site_scids.lock();
                                        if s.len() < 8 && !s.iter().any(|c| c.as_slice() == scid) {
                                            s.push(scid.to_vec());
                                        }
                                    }
                                }
                                let budget = bytes_in.load(Ordering::Acquire).saturating_mul(3);
                                let prev = bytes_out.load(Ordering::Acquire);
                                if prev.saturating_add(n) > budget {
                                    continue;
                                }
                                bytes_out.fetch_add(n, Ordering::AcqRel);
                            }
                            let _ = ports.send_to(pkt, peer).await;
                        }
                        _ => break,
                    }
                }
            });
        }

        let Some(entry) = self.peers.get(&peer) else {
            return;
        };
        *entry.last_active.lock() = Instant::now();
        for dg in datagrams {
            entry.bytes_in.fetch_add(dg.len(), Ordering::AcqRel);
            if !entry.validated.load(Ordering::Acquire) {
                // Validate peer once it sends a packet addressed to a site-chosen SCID.
                let matched_site_cid = {
                    let s = entry.site_scids.lock();
                    if let Some((dcid, _)) = parse_long_header_cids(&dg) {
                        s.iter().any(|c| c.as_slice() == dcid)
                    } else if (dg.first().copied().unwrap_or(0) & 0xc0) == 0x40 {
                        s.iter()
                            .any(|c| dg.len() > 1 + c.len() && &dg[1..1 + c.len()] == c.as_slice())
                    } else {
                        false
                    }
                };
                if matched_site_cid {
                    entry.validated.store(true, Ordering::Release);
                } else if let Some((dcid, _)) = parse_long_header_cids(&dg)
                    && dcid.len() >= 8
                {
                    let mut c = entry.client_cids.lock();
                    if c.len() < 8 && !c.iter().any(|x| x.as_slice() == dcid) {
                        c.push(dcid.to_vec());
                    }
                }
            }
            let _ = entry.sock.send(&dg).await;
        }
    }

    fn prune(&mut self) {
        let now = Instant::now();
        self.peers.retain(|_, e| {
            now.saturating_duration_since(*e.last_active.lock()) < PROBE_IDLE_TIMEOUT
        });
    }
}

/// Multi-user, multi-port Tsubasa UDP server.
pub struct TsubasaServer {
    cfg: ServerConfig,
    ports: Arc<PortSet>,
    responder: Responder,
    wire_per_user: Vec<ServerWire>,
    dialer: Arc<dyn OutboundDialer>,
}

impl TsubasaServer {
    pub async fn bind(cfg: ServerConfig, dialer: Arc<dyn OutboundDialer>) -> Result<Self> {
        if cfg.users.is_empty() {
            return Err(Error::InvalidConfig(
                "tsubasa server requires at least one user".into(),
            ));
        }
        let psks: Vec<[u8; 32]> = cfg.users.iter().map(ServerUser::resolved_psk).collect();
        let wire_per_user: Vec<ServerWire> = psks
            .iter()
            .map(|psk| match cfg.look {
                LookMode::Quic => ServerWire::Quic(Arc::new(QuicDataShaper::new(psk, false))),
                LookMode::None if cfg.obfs => {
                    ServerWire::Obfs(Arc::new(Obfuscator::new(psk, cfg.obfs_mode)))
                }
                LookMode::None => ServerWire::Bare,
            })
            .collect();
        let ports = Arc::new(PortSet::bind(&cfg.listen_addrs).await?);
        let responder = Responder::new(psks, cfg.capabilities());
        Ok(Self {
            cfg,
            ports,
            responder,
            wire_per_user,
            dialer,
        })
    }

    /// Returns the actual bound UDP socket addresses (useful when binding port `0` in tests).
    pub fn local_addrs(&self) -> Vec<SocketAddr> {
        self.ports
            .socks
            .iter()
            .filter_map(|s| s.local_addr().ok())
            .collect()
    }

    /// Runs the server until the future is dropped/cancelled.
    pub async fn run(self) -> Result<()> {
        let (rx_tx, mut rx_rx) = mpsc::channel::<(usize, SocketAddr, Vec<u8>)>(4096);
        let mut tasks = JoinSet::new();

        for (sock_idx, sock) in self.ports.socks.iter().enumerate() {
            let sock = Arc::clone(sock);
            let tx = rx_tx.clone();
            tasks.spawn(async move {
                let mut buf = vec![0u8; 65536];
                while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                    if n == 0 {
                        continue;
                    }
                    let _ = tx.try_send((sock_idx, peer, buf[..n].to_vec()));
                }
            });
        }
        drop(rx_tx);

        let mut sessions: HashMap<u32, Arc<ServerSession>> = HashMap::new();
        let stream_conns: StreamConnMap = Arc::new(Mutex::new(HashMap::new()));
        let mut quic_acceptor = QuicAcceptor::new();
        let mut probe_relay = if self.cfg.look == LookMode::Quic {
            self.cfg
                .look_site
                .as_ref()
                .filter(|s| !s.trim().is_empty())
                .map(|site| {
                    ProbeRelay::new(
                        site.clone(),
                        Arc::clone(&self.ports),
                        Arc::clone(&self.dialer),
                    )
                })
        } else {
            None
        };

        let mut ack_tick = tokio::time::interval(ACK_INTERVAL);
        ack_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut prune_tick = tokio::time::interval(PRUNE_INTERVAL);
        prune_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        let wire_overhead = match self.cfg.look {
            LookMode::Quic => DATA_OVERHEAD_SERVER,
            LookMode::None if self.cfg.obfs => OBFS_OVERHEAD,
            LookMode::None => 0,
        };
        let max_wire = self.cfg.effective_max_wire();

        loop {
            tokio::select! {
                maybe = rx_rx.recv() => {
                    let Some((sock_idx, peer, raw)) = maybe else { break };
                    self.ports.note(peer, sock_idx, false);

                    if self.cfg.look == LookMode::Quic {
                        // Fast path: QUIC short-header data packet for an active session.
                        if let Some((wire, _key_idx)) = self.unwrap_multi(&raw, &sessions) {
                            self.handle_data_packet(
                                sock_idx,
                                peer,
                                &wire,
                                &mut sessions,
                                &stream_conns,
                                &mut tasks,
                            )
                            .await;
                            continue;
                        }
                        // Otherwise: QUIC Initial handshake or probe traffic.
                        match quic_acceptor.feed(peer, &raw, &self.responder) {
                            AcceptOutcome::Incomplete => {}
                            AcceptOutcome::Retransmit(replies) => {
                                for r in replies {
                                    let _ = self.ports.send_to(&r, peer).await;
                                }
                            }
                            AcceptOutcome::Accepted {
                                replies,
                                session,
                                key_idx,
                                path_join,
                            } => {
                                self.ports.note(peer, sock_idx, true);
                                if path_join.is_none() {
                                    let sid = session.id();
                                    if let Ok(link) = Link::new(
                                        *session,
                                        Window::default(),
                                        max_wire,
                                        wire_overhead,
                                    ) {
                                        if self.cfg.fec {
                                            link.enable_fec(8, 1, true);
                                        }
                                        sessions.insert(
                                            sid,
                                            Arc::new(ServerSession::new(
                                                key_idx,
                                                Arc::new(link),
                                                peer,
                                            )),
                                        );
                                    }
                                }
                                for r in replies {
                                    let _ = self.ports.send_to(&r, peer).await;
                                }
                            }
                            AcceptOutcome::NotOurs(buffered) => {
                                if let Some(relay) = probe_relay.as_mut() {
                                    relay.forward(peer, buffered, &mut tasks).await;
                                }
                            }
                        }
                        continue;
                    }

                    // Standard (bare or Section 7 obfs) mode.
                    let (wire, hinted_key) = if self.cfg.obfs {
                        match self.unwrap_multi(&raw, &sessions) {
                            Some(v) => v,
                            None => continue,
                        }
                    } else {
                        (raw, None)
                    };

                    if is_init(&wire) {
                        if let Ok((resp_wire, sess, key_idx)) =
                            self.responder.accept_key(&wire, hinted_key)
                        {
                            let sid = sess.id();
                            let Ok(link) = Link::new(sess, Window::default(), max_wire, wire_overhead)
                            else {
                                continue;
                            };
                            if self.cfg.fec {
                                link.enable_fec(8, 1, true);
                            }
                            let ss = Arc::new(ServerSession::new(
                                key_idx,
                                Arc::new(link),
                                peer,
                            ));
                            sessions.insert(sid, ss);
                            self.ports.note(peer, sock_idx, true);
                            if let Ok(out) = self.wire_per_user[key_idx].wrap(&resp_wire) {
                                let _ = self.ports.send_to(&out, peer).await;
                            }
                        }
                        continue;
                    }

                    self.handle_data_packet(
                        sock_idx,
                        peer,
                        &wire,
                        &mut sessions,
                        &stream_conns,
                        &mut tasks,
                    )
                    .await;
                }
                _ = ack_tick.tick() => {
                    for ss in sessions.values() {
                        let w = &self.wire_per_user[ss.key_idx];
                        for (path, ack) in ss.link.encode_acks() {
                            let dst = ss.peer_for(path);
                            if let Ok(out) = w.wrap(&ack) {
                                let _ = self.ports.send_to(&out, dst).await;
                            }
                        }
                    }
                }
                _ = prune_tick.tick() => {
                    let now = Instant::now();
                    sessions.retain(|_, ss| {
                        now.saturating_duration_since(*ss.last_rx.lock()) < SESSION_IDLE_TIMEOUT
                    });
                    self.ports.prune();
                    quic_acceptor.prune();
                    if let Some(relay) = probe_relay.as_mut() {
                        relay.prune();
                    }
                    while tasks.try_join_next().is_some() {}
                }
            }
        }
        Ok(())
    }

    async fn handle_data_packet(
        &self,
        sock_idx: usize,
        peer: SocketAddr,
        wire: &[u8],
        sessions: &mut HashMap<u32, Arc<ServerSession>>,
        stream_conns: &StreamConnMap,
        tasks: &mut JoinSet<()>,
    ) {
        if wire.len() < 4 {
            return;
        }
        let sid = u32::from_be_bytes([wire[0], wire[1], wire[2], wire[3]]);
        let Some(ss) = sessions.get(&sid).cloned() else {
            return;
        };
        let Ok((events, path, newest)) = ss.link.decode_on(wire) else {
            return;
        };
        self.ports.note(peer, sock_idx, true);
        ss.update_peer(path, peer, newest);
        let user_wire = &self.wire_per_user[ss.key_idx];

        for ev in events {
            match ev {
                LinkEvent::Reply(pkts) => {
                    for p in pkts {
                        if let Ok(out) = user_wire.wrap(&p) {
                            let _ = self.ports.send_to(&out, peer).await;
                        }
                    }
                }
                LinkEvent::Keepalive { in_place_of, .. } => {
                    if let Some(old_dgram) = in_place_of
                        && old_dgram.len() >= 4
                    {
                        let old_sid = u32::from_be_bytes([
                            old_dgram[0],
                            old_dgram[1],
                            old_dgram[2],
                            old_dgram[3],
                        ]);
                        if let Some(old_ss) = sessions.get(&old_sid)
                            && old_ss.key_idx == ss.key_idx
                            && old_ss.link.moved_to(&old_dgram, sid)
                        {
                            sessions.remove(&old_sid);
                        }
                    }
                    let ka = ss.link.keepalive_on(path);
                    if let Ok(out) = user_wire.wrap(&ka) {
                        let _ = self.ports.send_to(&out, peer).await;
                    }
                }
                LinkEvent::PortsAsk { carry } => {
                    if carry > 1 {
                        ss.link.enable_acks();
                    }
                    let resp = ss.link.encode_ports_on(path, &self.ports.ports);
                    if let Ok(out) = user_wire.wrap(&resp) {
                        let _ = self.ports.send_to(&out, peer).await;
                    }
                }
                LinkEvent::ProbeReq { gen_id, specs } => {
                    for s in specs {
                        for _ in 0..s.count {
                            if let Ok(p) = ss.link.encode_probe(gen_id, s.size as usize)
                                && let Ok(out) = user_wire.wrap(&p)
                            {
                                let _ = self.ports.send_to(&out, peer).await;
                            }
                        }
                    }
                }
                LinkEvent::ShapeCfg { win, max_wire } => {
                    let _ = ss.link.set_window(win, max_wire);
                }
                LinkEvent::FecCfg { redundancy, .. } => {
                    ss.link.set_redundancy(redundancy);
                }
                LinkEvent::Nack(entries) => {
                    for (p, w) in ss.link.answer_nack(&entries) {
                        let dst = ss.peer_for(p);
                        if let Ok(out) = user_wire.wrap(&w) {
                            let _ = self.ports.send_to(&out, dst).await;
                        }
                    }
                }
                LinkEvent::Stream { token, data } => {
                    let key = (ss.key_idx, token);
                    let entry = {
                        let mut map = stream_conns.lock();
                        if let Some(existing) = map.get(&key)
                            && !existing.conn.is_closed()
                        {
                            Arc::clone(existing)
                        } else {
                            let cur_sess = Arc::new(RwLock::new(Arc::clone(&ss)));
                            let transport = Arc::new(ServerStreamTransport {
                                cur_sess: Arc::clone(&cur_sess),
                                token,
                                ports: Arc::clone(&self.ports),
                                wire: user_wire.clone(),
                            });
                            let mut scfg = StreamConfig::server(ss.link.min_rtt(), true);
                            scfg.max_rate = self.cfg.max_rate;
                            let (conn, driver, mut accept_rx) = StreamConn::new(scfg, transport);
                            let entry = Arc::new(ServerStreamEntry {
                                conn: conn.clone(),
                                cur_sess,
                            });
                            map.insert(key, Arc::clone(&entry));

                            let sc_map = Arc::clone(stream_conns);
                            let dialer = Arc::clone(&self.dialer);
                            tasks.spawn(async move {
                                let mut stream_tasks = JoinSet::new();
                                let accept_loop = async {
                                    while let Some(s) = accept_rx.recv().await {
                                        let d = Arc::clone(&dialer);
                                        stream_tasks.spawn(async move {
                                            serve_stream(s, d).await;
                                        });
                                        while stream_tasks.try_join_next().is_some() {}
                                    }
                                };
                                tokio::select! {
                                    _ = driver.run() => {}
                                    _ = accept_loop => {}
                                }
                                conn.close();
                                let mut map = sc_map.lock();
                                if map.get(&key).is_some_and(|e| e.conn.is_closed()) {
                                    map.remove(&key);
                                }
                            });

                            entry
                        }
                    };
                    *entry.cur_sess.write() = Arc::clone(&ss);
                    entry.conn.receive(data);
                }
                LinkEvent::Probe { .. } | LinkEvent::Data { .. } | LinkEvent::Ports(_) => {}
            }
        }
    }

    fn unwrap_multi(
        &self,
        raw: &[u8],
        sessions: &HashMap<u32, Arc<ServerSession>>,
    ) -> Option<(Vec<u8>, Option<usize>)> {
        // Fast path: match an existing session via peek_sid.
        for (idx, wire) in self.wire_per_user.iter().enumerate() {
            let Some(sid) = wire.peek_sid(raw) else {
                continue;
            };
            if sid != 0 && sessions.get(&sid).is_some_and(|s| s.key_idx == idx) {
                return wire.unwrap(raw).ok().map(|w| (w, Some(idx)));
            }
        }
        // Standard obfs Handshake-Init path (`sid == 0`). Never accepted under QUIC look.
        if self.cfg.look == LookMode::None {
            for (idx, wire) in self.wire_per_user.iter().enumerate() {
                if wire.peek_sid(raw) == Some(0) {
                    return wire.unwrap(raw).ok().map(|w| (w, Some(idx)));
                }
            }
        }
        None
    }
}

async fn serve_stream(stream: TsubasaStream, dialer: Arc<dyn OutboundDialer>) {
    let addr = stream.addr();
    if let Some(target) = addr.strip_prefix(UDP_PREFIX) {
        serve_udp(stream, target.to_string(), dialer).await;
        return;
    }
    let target_conn =
        match tokio::time::timeout(Duration::from_secs(10), dialer.dial_tcp(&addr)).await {
            Ok(Ok(c)) => c,
            _ => {
                stream.reset(RESET_DIAL_FAILED);
                return;
            }
        };
    let (mut sr, mut sw) = tokio::io::split(stream);
    let (mut tr, mut tw) = tokio::io::split(target_conn);

    let c2t = async {
        let res = tokio::io::copy(&mut sr, &mut tw).await;
        let _ = tw.shutdown().await;
        res
    };
    let t2c = async {
        let res = tokio::io::copy(&mut tr, &mut sw).await;
        let _ = sw.shutdown().await;
        res
    };
    let (r1, r2) = tokio::join!(c2t, t2c);
    if r1.is_err() || r2.is_err() {
        let stream = sr.unsplit(sw);
        stream.reset(RESET_TARGET);
    }
}

async fn serve_udp(stream: TsubasaStream, target: String, dialer: Arc<dyn OutboundDialer>) {
    let sock = match tokio::time::timeout(Duration::from_secs(10), dialer.dial_udp(&target)).await {
        Ok(Ok(s)) => s,
        _ => {
            stream.reset(RESET_DIAL_FAILED);
            return;
        }
    };
    let mut buf = vec![0u8; 65535];
    let mut last_active = Instant::now();
    let tick = Duration::from_secs(10);

    loop {
        tokio::select! {
            res = stream.recv_datagram() => {
                match res {
                    Ok(Some(pkt)) => {
                        last_active = Instant::now();
                        let _ = sock.send(&pkt).await;
                    }
                    _ => break,
                }
            }
            res = sock.recv(&mut buf) => {
                match res {
                    Ok(n) if n > 0 => {
                        last_active = Instant::now();
                        match stream.send_datagram(&buf[..n]) {
                            Ok(()) | Err(Error::DatagramTooLarge) => {}
                            Err(_) => break,
                        }
                    }
                    _ => break,
                }
            }
            _ = tokio::time::sleep(tick) => {
                if last_active.elapsed() >= UDP_FLOW_IDLE {
                    break;
                }
            }
        }
    }
    stream.close_write();
}
