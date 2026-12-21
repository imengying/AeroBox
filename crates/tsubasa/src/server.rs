//! Multi-user, multi-port Tsubasa UDP server engine (`TsubasaServer`).
//!
//! Accepts Tsubasa sessions on 1..=64 UDP ports (preserving port flow affinity via `PortSet`),
//! handles in-session ML-KEM-768 PQ upgrade, `PORTS` discovery, `ACK` reports, `PROBEREQ`,
//! `FEC`/`HARQ`, `KeepInPlace` migration, and delegates outbound TCP/UDP connections through a
//! host-supplied [`OutboundDialer`] so SSRF policies (e.g. `--allow-loopback`) are enforced.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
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
use crate::obfs::{OBFS_OVERHEAD, ObfsMode, Obfuscator};
use crate::sizing::{DEFAULT_MAX_WIRE, Window};
use crate::stream::{
    RESET_DIAL_FAILED, RESET_TARGET, StreamConfig, StreamConn, StreamTransport, TsubasaStream,
    UDP_PREFIX,
};
use crate::{Error, Result};

const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(180);
const UDP_FLOW_IDLE: Duration = Duration::from_secs(120);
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
    pub fec: bool,
    pub pq: bool,
    pub max_wire: usize,
}

impl ServerConfig {
    pub fn capabilities(&self) -> u64 {
        let mut caps = CAP_STREAM | CAP_DATAGRAM;
        if self.pq {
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
    obfs: Option<Arc<Obfuscator>>,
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
            let out = if let Some(obf) = &self.obfs {
                obf.wrap(&wire)?
            } else {
                wire
            };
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

/// Multi-user, multi-port Tsubasa UDP server.
pub struct TsubasaServer {
    cfg: ServerConfig,
    ports: Arc<PortSet>,
    responder: Responder,
    obfs_per_user: Vec<Option<Arc<Obfuscator>>>,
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
        let obfs_per_user: Vec<Option<Arc<Obfuscator>>> = psks
            .iter()
            .map(|psk| {
                cfg.obfs
                    .then(|| Arc::new(Obfuscator::new(psk, cfg.obfs_mode)))
            })
            .collect();
        let ports = Arc::new(PortSet::bind(&cfg.listen_addrs).await?);
        let responder = Responder::new(psks, cfg.capabilities());
        Ok(Self {
            cfg,
            ports,
            responder,
            obfs_per_user,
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

        let mut ack_tick = tokio::time::interval(ACK_INTERVAL);
        ack_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut prune_tick = tokio::time::interval(PRUNE_INTERVAL);
        prune_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        let obfs_overhead = if self.cfg.obfs { OBFS_OVERHEAD } else { 0 };
        let max_wire = self.cfg.effective_max_wire();

        loop {
            tokio::select! {
                maybe = rx_rx.recv() => {
                    let Some((sock_idx, peer, raw)) = maybe else { break };
                    self.ports.note(peer, sock_idx, false);

                    // Unwrap obfuscation (if enabled) and identify session ID or handshake-init.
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
                            let Ok(link) = Link::new(sess, Window::default(), max_wire, obfs_overhead)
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
                            let out = if let Some(obf) = &self.obfs_per_user[key_idx] {
                                match obf.wrap(&resp_wire) {
                                    Ok(w) => w,
                                    Err(_) => continue,
                                }
                            } else {
                                resp_wire
                            };
                            let _ = self.ports.send_to(&out, peer).await;
                        }
                        continue;
                    }

                    if wire.len() < 4 {
                        continue;
                    }
                    let sid = u32::from_be_bytes([wire[0], wire[1], wire[2], wire[3]]);
                    let Some(ss) = sessions.get(&sid).cloned() else {
                        continue;
                    };
                    let Ok((events, path, newest)) = ss.link.decode_on(&wire) else {
                        continue;
                    };
                    self.ports.note(peer, sock_idx, true);
                    ss.update_peer(path, peer, newest);
                    let obf = self.obfs_per_user[ss.key_idx].as_deref();

                    for ev in events {
                        match ev {
                            LinkEvent::Reply(pkts) => {
                                for p in pkts {
                                    let _ = send_maybe_obfs(&self.ports, obf, &p, peer).await;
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
                                let _ = send_maybe_obfs(&self.ports, obf, &ka, peer).await;
                            }
                            LinkEvent::PortsAsk { carry } => {
                                if carry > 1 {
                                    ss.link.enable_acks();
                                }
                                let resp = ss.link.encode_ports_on(path, &self.ports.ports);
                                let _ = send_maybe_obfs(&self.ports, obf, &resp, peer).await;
                            }
                            LinkEvent::ProbeReq { gen_id, specs } => {
                                for s in specs {
                                    for _ in 0..s.count {
                                        if let Ok(p) = ss.link.encode_probe(gen_id, s.size as usize) {
                                            let _ = send_maybe_obfs(&self.ports, obf, &p, peer).await;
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
                                    let _ = send_maybe_obfs(&self.ports, obf, &w, dst).await;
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
                                            obfs: self.obfs_per_user[ss.key_idx].clone(),
                                        });
                                        let (conn, driver, mut accept_rx) = StreamConn::new(
                                            StreamConfig::server(ss.link.min_rtt(), true),
                                            transport,
                                        );
                                        let entry = Arc::new(ServerStreamEntry {
                                            conn: conn.clone(),
                                            cur_sess,
                                        });
                                        map.insert(key, Arc::clone(&entry));

                                        let sc_map = Arc::clone(&stream_conns);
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
                            LinkEvent::Probe { .. }
                            | LinkEvent::Data { .. }
                            | LinkEvent::Ports(_) => {}
                        }
                    }
                }
                _ = ack_tick.tick() => {
                    for ss in sessions.values() {
                        let obf = self.obfs_per_user[ss.key_idx].as_deref();
                        for (path, ack) in ss.link.encode_acks() {
                            let dst = ss.peer_for(path);
                            let _ = send_maybe_obfs(&self.ports, obf, &ack, dst).await;
                        }
                    }
                }
                _ = prune_tick.tick() => {
                    let now = Instant::now();
                    sessions.retain(|_, ss| {
                        now.saturating_duration_since(*ss.last_rx.lock()) < SESSION_IDLE_TIMEOUT
                    });
                    self.ports.prune();
                    // Reap completed JoinSet tasks without blocking.
                    while tasks.try_join_next().is_some() {}
                }
            }
        }
        Ok(())
    }

    fn unwrap_multi(
        &self,
        raw: &[u8],
        sessions: &HashMap<u32, Arc<ServerSession>>,
    ) -> Option<(Vec<u8>, Option<usize>)> {
        // Fast path: match an existing session via peek_sid.
        for (idx, opt_obf) in self.obfs_per_user.iter().enumerate() {
            let obf = opt_obf.as_ref()?;
            let sid = obf.peek_sid(raw)?;
            if sid != 0 && sessions.get(&sid).is_some_and(|s| s.key_idx == idx) {
                return obf.unwrap(raw).ok().map(|w| (w, Some(idx)));
            }
        }
        // Handshake-init path: peek_sid == 0.
        for (idx, opt_obf) in self.obfs_per_user.iter().enumerate() {
            let obf = opt_obf.as_ref()?;
            if obf.peek_sid(raw) == Some(0) {
                return obf.unwrap(raw).ok().map(|w| (w, Some(idx)));
            }
        }
        None
    }
}

async fn send_maybe_obfs(
    ports: &PortSet,
    obf: Option<&Obfuscator>,
    wire: &[u8],
    peer: SocketAddr,
) -> Result<()> {
    let out = match obf {
        Some(o) => o.wrap(wire)?,
        None => wire.to_vec(),
    };
    ports.send_to(&out, peer).await?;
    Ok(())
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
