//! Multi-user, multi-port Tsubasa auto-wire UDP server engine (`TsubasaServer`).
//!
//! Automatically detects each client's wire dress on arrival (bare, Section 7 full/short
//! AES-256 obfuscation in plain or TLS-record prefix mode, and Section 8 QUIC look with
//! 1-RTT hybrid ML-KEM-768 + 0-RTT `CapBack` flow resumption), answers each session in the
//! exact wire dress its client used, and serves all wire dresses simultaneously on the same
//! UDP listener(s).

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::{Mutex, RwLock};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use super::argon2id::derive_psk;
use super::crypto::{
    CAP_310, CAP_312, CAP_BACK, CAP_BRIEF, CAP_CREDIT, CAP_DATAGRAM, CAP_KNOCK, CAP_LAST, CAP_LINE,
    CAP_PQ, CAP_STREAM, CAP_THIRDS, CAP_TWO_KEYS, CAP_WAITS, Responder,
};
use super::frame::Knock;
use super::link::{Link, LinkEvent};
use super::mimic::{AcceptOutcome, DEFAULT_HANDSHAKE_DATAGRAM, QuicAcceptor, is_quic_long_header};
use super::obfs::has_tls_record_prefix;
use super::sizing::{DEFAULT_MAX_WIRE, Window};
use super::stream::{
    LAST_PREFIX, RESET_DIAL_FAILED, RESET_TARGET, StreamConfig, StreamConn, TsubasaStream,
    UDP_PREFIX,
};
use super::{Error, Result};

mod ports;
mod probe;

use ports::{
    Dress, KnockErr, PortSet, ServerSession, ServerStreamEntry, ServerStreamTransport, ServerWire,
    UserCodecs, Worn,
};
use probe::ProbeRelay;

const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(180);
const REST_IDLE_TIMEOUT: Duration = Duration::from_secs(24 * 3600);
const REST_FLOW_OVER: Duration = Duration::from_secs(31);
const UDP_FLOW_IDLE: Duration = Duration::from_secs(120);
const MAX_SESSIONS: usize = 4096;
const MAX_SESSIONS_PER_USER: usize = 512;
const MAX_STREAM_CONNS: usize = 4096;
const MAX_STREAM_CONNS_PER_USER: usize = 512;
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
    fn dial_tcp<'a>(&'a self, target: &'a str) -> DialTcpFuture<'a> {
        Box::pin(async move {
            let stream = TcpStream::connect(target).await?;
            let _ = stream.set_nodelay(true);
            let boxed: Box<dyn AsyncStream> = Box::new(stream);
            Ok(boxed)
        })
    }

    fn dial_udp<'a>(&'a self, target: &'a str) -> DialUdpFuture<'a> {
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

#[derive(Clone)]
pub enum ServerCredential {
    Password(String),
    Psk([u8; 32]),
}

/// Auto-wire server configuration. Wire dress (bare, obfs, or QUIC look) is chosen
/// by each client and detected automatically per session.
#[derive(Clone)]
pub struct ServerConfig {
    pub listen_addrs: Vec<SocketAddr>,
    pub credentials: Vec<ServerCredential>,
    /// Optional fallback HTTP/3 target (`host:port`) for non-Tsubasa QUIC probes.
    /// When unset, probes are forwarded to the SNI requested by the probe or active QUIC clients.
    pub look_site: Option<String>,
    pub fec: bool,
    pub pq: bool,
    pub max_rate: u64,
}

impl ServerConfig {
    fn capabilities(&self) -> u64 {
        let mut caps = CAP_STREAM
            | CAP_DATAGRAM
            | CAP_310
            | CAP_BACK
            | CAP_312
            | CAP_TWO_KEYS
            | CAP_WAITS
            | CAP_THIRDS
            | CAP_BRIEF
            | CAP_CREDIT
            | CAP_LINE
            | CAP_KNOCK
            | CAP_LAST;
        if self.pq {
            caps |= CAP_PQ;
        }
        caps
    }
}

/// Bound, ready-to-run Tsubasa auto-wire UDP server.
pub struct TsubasaServer {
    look_site: Option<String>,
    fec: bool,
    max_rate: u64,
    ports: Arc<PortSet>,
    responder: Responder,
    codecs_per_user: Vec<UserCodecs>,
    dialer: Arc<dyn OutboundDialer>,
}

impl TsubasaServer {
    pub async fn bind(cfg: ServerConfig, dialer: Arc<dyn OutboundDialer>) -> Result<Self> {
        if cfg.credentials.is_empty() {
            return Err(Error::InvalidConfig(
                "tsubasa server requires at least one user".into(),
            ));
        }
        let ports = Arc::new(PortSet::bind(&cfg.listen_addrs).await?);

        let capabilities = cfg.capabilities();
        let psks = tokio::task::spawn_blocking(move || {
            cfg.credentials
                .into_iter()
                .map(|credential| match credential {
                    ServerCredential::Password(password) => derive_psk(password.as_bytes()),
                    ServerCredential::Psk(psk) => psk,
                })
                .collect::<Vec<_>>()
        })
        .await
        .map_err(io::Error::other)?;
        let codecs_per_user = psks.iter().map(UserCodecs::new).collect();
        let responder = Responder::new(psks, capabilities);
        Ok(Self {
            look_site: cfg.look_site,
            fec: cfg.fec,
            max_rate: cfg.max_rate,
            ports,
            responder,
            codecs_per_user,
            dialer,
        })
    }

    pub fn local_addrs(&self) -> Vec<SocketAddr> {
        self.ports
            .socks
            .iter()
            .filter_map(|s| s.local_addr().ok())
            .collect()
    }

    /// Runs the server event loop indefinitely until the caller drops/aborts this future.
    pub async fn run(self) -> Result<()> {
        self.run_until(std::future::pending()).await
    }

    /// Returns after all UDP listener sockets are available for rebinding.
    pub async fn run_until(self, shutdown: impl Future<Output = ()>) -> Result<()> {
        tokio::pin!(shutdown);
        let (rx_tx, mut rx_rx) = mpsc::channel::<(usize, SocketAddr, Vec<u8>)>(4096);
        let mut tasks = JoinSet::new();

        for (sock_idx, sock) in self.ports.socks.iter().enumerate() {
            let s = Arc::clone(sock);
            let tx = rx_tx.clone();
            tasks.spawn(async move {
                let mut buf = vec![0u8; 4096];
                while let Ok((n, peer)) = s.recv_from(&mut buf).await {
                    if n > 0 && tx.send((sock_idx, peer, buf[..n].to_vec())).await.is_err() {
                        break;
                    }
                }
            });
        }
        drop(rx_tx);

        let mut sessions: HashMap<u32, Arc<ServerSession>> = HashMap::new();
        let stream_conns: StreamConnMap = Arc::new(Mutex::new(HashMap::new()));
        let mut quic_acceptor = QuicAcceptor::new();
        let mut probe_relay =
            ProbeRelay::new(Arc::downgrade(&self.ports), Arc::clone(&self.dialer));
        let mut hints: HashMap<SocketAddr, Worn> = HashMap::new();
        let mut ip_hints: HashMap<IpAddr, Worn> = HashMap::new();

        let mut ack_tick = tokio::time::interval(ACK_INTERVAL);
        ack_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut prune_tick = tokio::time::interval(PRUNE_INTERVAL);
        prune_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                maybe = rx_rx.recv() => {
                    let Some((sock_idx, peer, raw)) = maybe else { break };
                    self.ports.note(peer, sock_idx, false);

                    if let Some((wire, worn, matched_sess)) =
                        self.unwrap_auto(&raw, peer, &sessions, &mut hints, &mut ip_hints)
                    {
                        if let Some(ss) = matched_sess {
                            self.handle_data_packet(
                                sock_idx,
                                peer,
                                ss,
                                &wire,
                                &sessions,
                                &stream_conns,
                                &mut tasks,
                            )
                            .await;
                        } else if worn.dress != Dress::Quic {
                            // Classic or v313 in-pieces Handshake-Init (bare or obfuscated).
                            if let Ok((resps, maybe_sess, key_idx)) =
                                self.responder.accept_key_from(&wire, worn.key_idx, peer.ip())
                            {
                                let mut send_replies = true;
                                if let Some(sess) = maybe_sess {
                                    let sid = sess.id();
                                    let data_short = sess.short();
                                    let data_wire = if worn.dress == Dress::Bare {
                                        ServerWire::Bare
                                    } else {
                                        self.codecs_per_user[key_idx]
                                            .wire_for(worn.dress, data_short)
                                    };
                                    match Link::new(
                                        sess,
                                        Window::default(),
                                        DEFAULT_MAX_WIRE,
                                        data_wire.overhead(),
                                    ) {
                                        Ok(link) => {
                                            let ss = Arc::new(ServerSession::new(
                                                key_idx,
                                                worn.dress,
                                                data_wire,
                                                String::new(),
                                                Arc::new(link),
                                                peer,
                                            ));
                                            if Self::admit_session(&mut sessions, sid, ss) {
                                                record_hint(
                                                    &mut hints,
                                                    &mut ip_hints,
                                                    peer,
                                                    Worn {
                                                        key_idx: Some(key_idx),
                                                        dress: worn.dress,
                                                        short: data_short,
                                                    },
                                                    sessions.len(),
                                                );
                                            } else {
                                                send_replies = false;
                                            }
                                        }
                                        Err(_) => {
                                            send_replies = false;
                                        }
                                    }
                                } else {
                                    record_hint(
                                        &mut hints,
                                        &mut ip_hints,
                                        peer,
                                        Worn {
                                            key_idx: Some(key_idx),
                                            dress: worn.dress,
                                            short: false,
                                        },
                                        sessions.len(),
                                    );
                                }
                                if send_replies && !resps.is_empty() {
                                    self.ports.note(peer, sock_idx, true);
                                    let reply_wire = if worn.dress == Dress::Bare {
                                        ServerWire::Bare
                                    } else {
                                        self.codecs_per_user[key_idx].wire_for(worn.dress, false)
                                    };
                                    for resp_wire in resps {
                                        if let Ok(out) = reply_wire.wrap(&resp_wire) {
                                            let _ = self.ports.send_to(&out, peer).await;
                                        }
                                    }
                                }
                            }
                        }
                        continue;
                    }

                    // Otherwise: QUIC Initial handshake or active-probe traffic.
                    if !is_quic_long_header(&raw) {
                        if (probe_relay.has_peer(peer) || self.look_site.is_some())
                            && let Some(target_site) = self.fallback_site("", &sessions)
                        {
                            probe_relay.forward(peer, target_site, vec![raw], &mut tasks);
                        }
                        continue;
                    }
                    let here_check = |k: usize, sid: u32| -> bool {
                        sessions
                            .get(&sid)
                            .is_some_and(|s| s.key_idx == k && s.dress == Dress::Quic)
                    };
                    match quic_acceptor.feed_with_here(peer, &raw, &self.responder, Some(&here_check)) {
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
                            server_name,
                        } => {
                            self.ports.note(peer, sock_idx, true);
                            let admitted = if let Some(pj) = path_join {
                                if pj.back
                                    && let Some(existing) = sessions.get(&pj.sid)
                                    && existing.key_idx == key_idx
                                    && existing.dress == Dress::Quic
                                {
                                    existing.update_peer(pj.path, peer, true);
                                    record_hint(
                                        &mut hints,
                                        &mut ip_hints,
                                        peer,
                                        Worn {
                                            key_idx: Some(key_idx),
                                            dress: Dress::Quic,
                                            short: existing.short,
                                        },
                                        sessions.len(),
                                    );
                                }
                                true
                            } else {
                                let sid = session.id();
                                let data_short = session.short();
                                let data_wire =
                                    self.codecs_per_user[key_idx].wire_for(Dress::Quic, data_short);
                                match Link::new(
                                    *session,
                                    Window::default(),
                                    DEFAULT_HANDSHAKE_DATAGRAM,
                                    data_wire.overhead(),
                                ) {
                                    Ok(link) => {
                                        let ok = Self::admit_session(
                                            &mut sessions,
                                            sid,
                                            Arc::new(ServerSession::new(
                                                key_idx,
                                                Dress::Quic,
                                                data_wire,
                                                server_name,
                                                Arc::new(link),
                                                peer,
                                            )),
                                        );
                                        if ok {
                                            record_hint(
                                                &mut hints,
                                                &mut ip_hints,
                                                peer,
                                                Worn {
                                                    key_idx: Some(key_idx),
                                                    dress: Dress::Quic,
                                                    short: data_short,
                                                },
                                                sessions.len(),
                                            );
                                        }
                                        ok
                                    }
                                    Err(_) => false,
                                }
                            };
                            if admitted {
                                for r in replies {
                                    let _ = self.ports.send_to(&r, peer).await;
                                }
                            }
                        }
                        AcceptOutcome::NotOurs {
                            buffered,
                            server_name,
                        } => {
                            if let Some(target_site) =
                                self.fallback_site(&server_name, &sessions)
                            {
                                probe_relay.forward(peer, target_site, buffered, &mut tasks);
                            }
                        }
                    }
                }
                _ = ack_tick.tick() => {
                    for ss in sessions.values() {
                        for (path, pkt) in ss.link.tell() {
                            let peer = ss.peer_for(path);
                            if let Ok(out) = ss.wire.wrap(&pkt) {
                                let _ = self.ports.send_to(&out, peer).await;
                            }
                        }
                    }
                }
                _ = prune_tick.tick() => {
                    let now = Instant::now();
                    sessions.retain(|_, ss| {
                        let limit = if ss.comes_back {
                            REST_IDLE_TIMEOUT
                        } else {
                            SESSION_IDLE_TIMEOUT
                        };
                        now.saturating_duration_since(*ss.last_rx.lock()) < limit
                    });
                    {
                        let mut map = stream_conns.lock();
                        map.retain(|_, e| !e.conn.is_closed());
                        for e in map.values() {
                            if let Some(hint) = e.conn.measured_line() {
                                let ss = e.cur_sess.read();
                                ss.link.say_line(hint);
                            }
                        }
                    }
                    self.ports.prune();
                    quic_acceptor.prune();
                    probe_relay.prune();
                    while tasks.try_join_next().is_some() {}
                }
            }
        }
        // Each reader owns a socket. Wait for cancellation before a reload can bind it again.
        tasks.shutdown().await;
        Ok(())
    }

    fn fallback_site(
        &self,
        asked_name: &str,
        sessions: &HashMap<u32, Arc<ServerSession>>,
    ) -> Option<String> {
        if let Some(site) = &self.look_site {
            return Some(site.clone());
        }
        let asked = asked_name.trim();
        if !asked.is_empty() && !asked.contains(':') {
            return Some(format!("{asked}:443"));
        }
        sessions
            .values()
            .filter(|s| !s.site.is_empty())
            .min_by_key(|s| s.born)
            .map(|s| format!("{}:443", s.site))
    }

    fn admit_session(
        sessions: &mut HashMap<u32, Arc<ServerSession>>,
        sid: u32,
        ss: Arc<ServerSession>,
    ) -> bool {
        let now = Instant::now();
        if sessions.len() >= MAX_SESSIONS {
            sessions.retain(|_, s| {
                let limit = if s.comes_back {
                    REST_IDLE_TIMEOUT
                } else {
                    SESSION_IDLE_TIMEOUT
                };
                now.saturating_duration_since(*s.last_rx.lock()) < limit
            });
            if sessions.len() >= MAX_SESSIONS {
                // Evict oldest resting CapBack sessions first (matches upstream forgetResting).
                let mut resting: Vec<(u32, Instant)> = sessions
                    .iter()
                    .filter(|(_, s)| {
                        s.comes_back
                            && now.saturating_duration_since(*s.last_rx.lock()) > REST_FLOW_OVER
                    })
                    .map(|(&id, s)| (id, *s.last_rx.lock()))
                    .collect();
                resting.sort_by_key(|&(_, at)| at);
                let drop_n = resting.len().div_ceil(2);
                for (id, _) in resting.into_iter().take(drop_n) {
                    sessions.remove(&id);
                }
                if sessions.len() >= MAX_SESSIONS {
                    return false;
                }
            }
        }
        let user_count = sessions
            .values()
            .filter(|s| s.key_idx == ss.key_idx)
            .count();
        if user_count >= MAX_SESSIONS_PER_USER {
            return false;
        }
        sessions.insert(sid, ss);
        true
    }

    fn try_worn(
        &self,
        raw: &[u8],
        try_w: Worn,
        sessions: &HashMap<u32, Arc<ServerSession>>,
    ) -> Option<(Vec<u8>, Worn, Option<Arc<ServerSession>>)> {
        let sid = match (try_w.dress, try_w.short) {
            (Dress::Bare, _) => {
                (raw.len() >= 4).then(|| u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]))?
            }
            (Dress::ObfsTls | Dress::ObfsPlain, false) => self.codecs_per_user[try_w.key_idx?]
                .obfs_tls
                .peek_sid(raw)?,
            (Dress::ObfsTls | Dress::ObfsPlain, true) => self.codecs_per_user[try_w.key_idx?]
                .obfs_tls
                .peek_sid_short(raw)?,
            (Dress::Quic, false) => self.codecs_per_user[try_w.key_idx?]
                .quic_full
                .peek_sid(raw)?,
            (Dress::Quic, true) => self.codecs_per_user[try_w.key_idx?]
                .quic_short
                .peek_sid(raw)?,
        };

        if sid == 0 {
            if try_w.dress == Dress::Quic || try_w.short {
                return None;
            }
            let (inner, exact_dress) = match try_w.dress {
                Dress::Bare => (raw.to_vec(), Dress::Bare),
                Dress::ObfsTls | Dress::ObfsPlain => {
                    let inner = self.codecs_per_user[try_w.key_idx?]
                        .obfs_tls
                        .unwrap(raw)
                        .ok()?;
                    let d = if has_tls_record_prefix(raw) {
                        Dress::ObfsTls
                    } else {
                        Dress::ObfsPlain
                    };
                    (inner, d)
                }
                Dress::Quic => return None,
            };
            return Some((
                inner,
                Worn {
                    key_idx: try_w.key_idx,
                    dress: exact_dress,
                    short: false,
                },
                None,
            ));
        }

        let ss = sessions.get(&sid)?;
        let dress_matches = matches!(
            (try_w.dress, ss.dress),
            (Dress::Bare, Dress::Bare)
                | (Dress::Quic, Dress::Quic)
                | (
                    Dress::ObfsTls | Dress::ObfsPlain,
                    Dress::ObfsTls | Dress::ObfsPlain
                )
        );
        if !dress_matches || ss.short != try_w.short {
            return None;
        }
        if let Some(k) = try_w.key_idx
            && ss.key_idx != k
        {
            return None;
        }
        let inner = match (try_w.dress, try_w.short) {
            (Dress::Bare, _) => raw.to_vec(),
            (Dress::ObfsTls | Dress::ObfsPlain, false) => {
                self.codecs_per_user[ss.key_idx].obfs_tls.unwrap(raw).ok()?
            }
            (Dress::ObfsTls | Dress::ObfsPlain, true) => self.codecs_per_user[ss.key_idx]
                .obfs_tls
                .unwrap_short(raw)
                .ok()?,
            (Dress::Quic, false) => self.codecs_per_user[ss.key_idx]
                .quic_full
                .unwrap(raw)
                .ok()?,
            (Dress::Quic, true) => self.codecs_per_user[ss.key_idx]
                .quic_short
                .unwrap(raw)
                .ok()?,
        };
        Some((
            inner,
            Worn {
                key_idx: Some(ss.key_idx),
                dress: ss.dress,
                short: ss.short,
            },
            Some(Arc::clone(ss)),
        ))
    }

    fn unwrap_auto(
        &self,
        raw: &[u8],
        peer: SocketAddr,
        sessions: &HashMap<u32, Arc<ServerSession>>,
        hints: &mut HashMap<SocketAddr, Worn>,
        ip_hints: &mut HashMap<IpAddr, Worn>,
    ) -> Option<(Vec<u8>, Worn, Option<Arc<ServerSession>>)> {
        if let Some(&h) = hints.get(&peer).or_else(|| ip_hints.get(&peer.ip())) {
            if let Some(res) = self.try_worn(raw, h, sessions) {
                if hints.get(&peer) != Some(&res.1) {
                    record_hint(hints, ip_hints, peer, res.1, sessions.len());
                }
                return Some(res);
            }
            if h.dress != Dress::Bare {
                let mut flipped = h;
                flipped.short = !h.short;
                if let Some(res) = self.try_worn(raw, flipped, sessions) {
                    record_hint(hints, ip_hints, peer, res.1, sessions.len());
                    return Some(res);
                }
            }
        }

        // Bare fast path (any user key).
        for short in [true, false] {
            if let Some(res) = self.try_worn(
                raw,
                Worn {
                    key_idx: None,
                    dress: Dress::Bare,
                    short,
                },
                sessions,
            ) {
                record_hint(hints, ip_hints, peer, res.1, sessions.len());
                return Some(res);
            }
        }

        // Scan per-user codecs (short & full obfs, short & full QUIC).
        let obfs_dress = if has_tls_record_prefix(raw) {
            Dress::ObfsTls
        } else {
            Dress::ObfsPlain
        };
        for key_idx in 0..self.codecs_per_user.len() {
            for (dress, short) in [
                (obfs_dress, true),
                (obfs_dress, false),
                (Dress::Quic, true),
                (Dress::Quic, false),
            ] {
                let try_w = Worn {
                    key_idx: Some(key_idx),
                    dress,
                    short,
                };
                if let Some(res) = self.try_worn(raw, try_w, sessions) {
                    record_hint(hints, ip_hints, peer, res.1, sessions.len());
                    return Some(res);
                }
            }
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_data_packet(
        &self,
        sock_idx: usize,
        peer: SocketAddr,
        ss: Arc<ServerSession>,
        wire: &[u8],
        sessions: &HashMap<u32, Arc<ServerSession>>,
        stream_conns: &StreamConnMap,
        tasks: &mut JoinSet<()>,
    ) {
        let Ok((events, path, newest)) = ss.link.decode_on(wire) else {
            return;
        };
        self.ports.note(peer, sock_idx, true);
        ss.update_peer(path, peer, newest);

        for ev in events {
            match ev {
                LinkEvent::Answer(ans_path) => {
                    if let Some(pkt) = ss.link.tell_on(ans_path) {
                        let dst = ss.peer_for(ans_path);
                        if let Ok(out) = ss.wire.wrap(&pkt) {
                            let _ = self.ports.send_to(&out, dst).await;
                        }
                    }
                }
                LinkEvent::ProbeReq { gen_id, specs } => {
                    for s in specs {
                        for _ in 0..s.count {
                            if let Ok(pkt) = ss.link.encode_probe(gen_id, s.size as usize)
                                && let Ok(out) = ss.wire.wrap(&pkt)
                            {
                                let _ = self.ports.send_to(&out, peer).await;
                            }
                        }
                    }
                }
                LinkEvent::ShapeCfg { win, max_wire } => {
                    let _ = ss.link.set_window(win, max_wire);
                }
                LinkEvent::Carry => {
                    ss.link.say_ports(&self.ports.ports);
                    if let Some(pkt) = ss.link.tell_on(path)
                        && let Ok(out) = ss.wire.wrap(&pkt)
                    {
                        let _ = self.ports.send_to(&out, peer).await;
                    }
                }
                LinkEvent::Place(proof) => {
                    if proof.len() >= 4 {
                        let old_sid = u32::from_be_bytes([proof[0], proof[1], proof[2], proof[3]]);
                        if let Some(old_ss) = sessions.get(&old_sid)
                            && old_ss.key_idx == ss.key_idx
                            && old_ss.link.moved_to(&proof, ss.link.id())
                        {
                            let sc = stream_conns.lock();
                            for (&(u, _), entry) in sc.iter() {
                                if u == ss.key_idx && Arc::ptr_eq(&entry.cur_sess.read(), old_ss) {
                                    *entry.cur_sess.write() = Arc::clone(&ss);
                                }
                            }
                        }
                    }
                }
                LinkEvent::Line(hint) => {
                    let map = stream_conns.lock();
                    for ((kidx, _), entry) in map.iter() {
                        if *kidx == ss.key_idx {
                            entry.conn.apply_line(hint);
                        }
                    }
                }
                LinkEvent::Knock(asked) => {
                    let (to_send, already_named) = {
                        let now = Instant::now();
                        let mut kn = ss.knock.lock();
                        kn.sent.retain(|k| asked.contains(k));
                        let mut fresh = Vec::new();
                        let mut named = Vec::new();
                        for k in asked {
                            if kn.sent.contains(&k) {
                                named.push(k);
                            } else if kn.allow(now) {
                                fresh.push(k);
                            }
                        }
                        (fresh, named)
                    };
                    let mut reply = already_named;
                    for k in to_send {
                        let mut to = peer;
                        to.set_port(k.port);
                        match self.ports.send_knock(k.server, to).await {
                            Ok(()) => {
                                ss.knock.lock().sent.push(k);
                                reply.push(k);
                            }
                            Err(KnockErr::NoPort) => {
                                reply.push(Knock {
                                    port: k.port,
                                    server: 0,
                                    nonce: k.nonce,
                                });
                            }
                            Err(KnockErr::Io) => {}
                        }
                    }
                    ss.link.say_knocked(&reply);
                    if let Some(pkt) = ss.link.tell_on(path)
                        && let Ok(out) = ss.wire.wrap(&pkt)
                    {
                        let _ = self.ports.send_to(&out, peer).await;
                    }
                }
                LinkEvent::Keepalive { .. } | LinkEvent::Ports(_) => {}
                LinkEvent::Stream { token, data } => {
                    let key = (ss.key_idx, token);
                    let entry = {
                        let mut map = stream_conns.lock();
                        if let Some(e) = map.get(&key) {
                            if !e.conn.is_closed() {
                                Some(Arc::clone(e))
                            } else {
                                map.remove(&key);
                                None
                            }
                        } else {
                            None
                        }
                    };
                    let entry = match entry {
                        Some(e) => Some(e),
                        None => {
                            let mut map = stream_conns.lock();
                            if map.len() >= MAX_STREAM_CONNS {
                                map.retain(|_, e| !e.conn.is_closed());
                            }
                            let user_streams =
                                map.keys().filter(|&&(u, _)| u == ss.key_idx).count();
                            if map.len() >= MAX_STREAM_CONNS
                                || user_streams >= MAX_STREAM_CONNS_PER_USER
                            {
                                None
                            } else {
                                let cur_sess = Arc::new(RwLock::new(Arc::clone(&ss)));
                                let transport = Arc::new(ServerStreamTransport {
                                    cur_sess: Arc::clone(&cur_sess),
                                    token,
                                    ports: Arc::downgrade(&self.ports),
                                });
                                let mut scfg =
                                    StreamConfig::server(Duration::from_millis(100), self.fec);
                                scfg.max_rate = self.max_rate;
                                scfg.reads_312 = ss.link.has(CAP_312);
                                let (conn, driver, mut accept_rx) =
                                    StreamConn::new(scfg, transport);
                                if let Some(hint) = ss.link.peer_line() {
                                    conn.apply_line(hint);
                                }
                                let entry = Arc::new(ServerStreamEntry {
                                    conn: conn.clone(),
                                    cur_sess,
                                });
                                map.insert(key, Arc::clone(&entry));
                                drop(map);

                                let dialer = Arc::clone(&self.dialer);
                                let sc_map = Arc::clone(stream_conns);
                                crate::runtime::network_tasks::spawn_in(tasks, async move {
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

                                Some(entry)
                            }
                        }
                    };
                    if let Some(entry) = entry {
                        *entry.cur_sess.write() = Arc::clone(&ss);
                        entry.conn.receive(data);
                    }
                }
            }
        }
    }
}

fn record_hint(
    hints: &mut HashMap<SocketAddr, Worn>,
    ip_hints: &mut HashMap<IpAddr, Worn>,
    peer: SocketAddr,
    w: Worn,
    sessions_len: usize,
) {
    let cap = 4 * sessions_len + 1024;
    if hints.len() > cap {
        hints.clear();
    }
    if ip_hints.len() > cap {
        ip_hints.clear();
    }
    hints.insert(peer, w);
    ip_hints.insert(peer.ip(), w);
}

async fn serve_stream(stream: TsubasaStream, dialer: Arc<dyn OutboundDialer>) {
    let raw_addr = stream.addr();
    let addr = raw_addr.strip_prefix(LAST_PREFIX).unwrap_or(&raw_addr);
    if let Some(target) = addr.strip_prefix(UDP_PREFIX) {
        serve_udp(stream, target.to_string(), dialer).await;
        return;
    }
    let target_conn =
        match tokio::time::timeout(Duration::from_secs(10), dialer.dial_tcp(addr)).await {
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
