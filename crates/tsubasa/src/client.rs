//! Tsubasa async UDP client engine (`TsubasaClient` + `TsubasaClientDriver`).
//!
//! Uses a host-supplied [`UdpSocketFactory`] (never calls `UdpSocket::bind` directly),
//! so Linux (`fwmark` / `bind_interface`) and Android (`VpnService.protect()` /
//! `NetworkStrategy`) retain full socket ownership and routing control.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use parking_lot::RwLock;
use tokio::net::UdpSocket;
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinSet;

use crate::argon2id::derive_psk;
use crate::crypto::{CAP_DATAGRAM, CAP_PQ, CAP_STREAM, Initiator, MAX_PATHS, PathJoin};
use crate::link::{Link, LinkEvent};
use crate::mimic::{DATA_OVERHEAD_CLIENT, LookMode, QuicClientHandshake, QuicDataShaper};
use crate::obfs::{OBFS_OVERHEAD, ObfsMode, Obfuscator};
use crate::sizing::{DEFAULT_MAX_WIRE, Window};
use crate::stream::{
    StreamConfig, StreamConn, StreamConnDriver, StreamTransport, TsubasaStream, UDP_PREFIX,
};
use crate::{Error, Result};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);
const HANDSHAKE_RETRY: Duration = Duration::from_millis(250);
const QUIC_HANDSHAKE_RETRY: Duration = Duration::from_millis(300);
const PQ_TIMEOUT: Duration = Duration::from_secs(8);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
const KEEPALIVE_PROBE_RETRY: Duration = Duration::from_secs(1);
const IDLE_PROBE_DEAD: Duration = Duration::from_secs(15);
const ACK_INTERVAL: Duration = Duration::from_millis(50);
const DEFAULT_QUIC_SNI: &str = "www.cloudflare.com";

/// Host-provided UDP socket factory (bound/protected/marked for the given server address).
pub trait UdpSocketFactory: Send + Sync + 'static {
    fn open_udp<'a>(
        &'a self,
        target: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = io::Result<Arc<UdpSocket>>> + Send + 'a>>;
}

/// Standard `tokio::net::UdpSocket` factory (used in tests and standalone clients).
pub struct DefaultUdpSocketFactory;

impl UdpSocketFactory for DefaultUdpSocketFactory {
    fn open_udp<'a>(
        &'a self,
        target: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = io::Result<Arc<UdpSocket>>> + Send + 'a>> {
        Box::pin(async move {
            let bind_addr: SocketAddr = if target.is_ipv6() {
                "[::]:0".parse().unwrap()
            } else {
                "0.0.0.0:0".parse().unwrap()
            };
            let sock = UdpSocket::bind(bind_addr).await?;
            sock.connect(target).await?;
            Ok(Arc::new(sock))
        })
    }
}

#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub server_addr: SocketAddr,
    pub password: String,
    pub psk: Option<[u8; 32]>,
    pub obfs: bool,
    pub obfs_mode: ObfsMode,
    pub look: LookMode,
    pub sni: String,
    pub fec: bool,
    pub paths: u8,
    pub pq: bool,
    pub hop_secs: u64,
    pub max_rate: u64,
    pub max_wire: usize,
}

impl ClientConfig {
    pub fn resolved_psk(&self) -> [u8; 32] {
        self.psk
            .unwrap_or_else(|| derive_psk(self.password.as_bytes()))
    }

    pub fn effective_paths(&self) -> usize {
        (self.paths as usize).clamp(1, MAX_PATHS)
    }

    pub fn effective_max_wire(&self) -> usize {
        if self.max_wire == 0 {
            DEFAULT_MAX_WIRE
        } else {
            self.max_wire
        }
    }

    pub fn effective_sni(&self) -> &str {
        let s = self.sni.trim();
        if s.is_empty() { DEFAULT_QUIC_SNI } else { s }
    }

    pub fn capabilities(&self) -> u64 {
        let mut caps = CAP_STREAM | CAP_DATAGRAM;
        if self.pq || self.look == LookMode::Quic {
            caps |= CAP_PQ;
        }
        caps
    }
}

enum WireCodec {
    Bare,
    Obfs(Arc<Obfuscator>),
    Quic(Arc<QuicDataShaper>),
}

impl WireCodec {
    fn from_config(cfg: &ClientConfig, psk: &[u8; 32]) -> Self {
        match cfg.look {
            LookMode::Quic => Self::Quic(Arc::new(QuicDataShaper::new(psk, true))),
            LookMode::None if cfg.obfs => Self::Obfs(Arc::new(Obfuscator::new(psk, cfg.obfs_mode))),
            LookMode::None => Self::Bare,
        }
    }

    fn overhead(&self) -> usize {
        match self {
            Self::Bare => 0,
            Self::Obfs(_) => OBFS_OVERHEAD,
            Self::Quic(_) => DATA_OVERHEAD_CLIENT,
        }
    }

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
}

struct ActiveSession {
    link: Arc<Link>,
    sockets: Vec<Arc<UdpSocket>>,
}

struct ClientShared {
    cfg: ClientConfig,
    psk: [u8; 32],
    wire: WireCodec,
    factory: Arc<dyn UdpSocketFactory>,
    token: u32,
    active: RwLock<ActiveSession>,
    closed: AtomicBool,
    rekey_notify: Notify,
}

impl ClientShared {
    async fn send_raw_on(&self, path: u8, wire: Vec<u8>) -> Result<()> {
        let sock = {
            let act = self.active.read();
            let idx = (path as usize) % act.sockets.len().max(1);
            act.sockets.get(idx).cloned()
        };
        let Some(sock) = sock else {
            return Err(Error::Closed);
        };
        let payload = self.wire.wrap(&wire)?;
        sock.send(&payload).await?;
        Ok(())
    }

    fn current_link(&self) -> Arc<Link> {
        Arc::clone(&self.active.read().link)
    }
}

struct ClientStreamTransport {
    shared: Arc<ClientShared>,
}

impl StreamTransport for ClientStreamTransport {
    fn send_packet<'a>(
        &'a self,
        pkt: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(async move {
            let link = self.shared.current_link();
            let (path, wire) = link.encode_stream(self.shared.token, &pkt)?;
            self.shared.send_raw_on(path, wire).await
        })
    }

    fn max_packet(&self) -> usize {
        self.shared.current_link().max_stream_payload()
    }
}

/// Cloneable client handle for opening multiplexed TCP streams and UDP datagram flows.
#[derive(Clone)]
pub struct TsubasaClient {
    shared: Arc<ClientShared>,
    streams: StreamConn,
}

struct DriverCloseGuard {
    shared: Arc<ClientShared>,
    streams: StreamConn,
}

impl Drop for DriverCloseGuard {
    fn drop(&mut self) {
        self.shared.closed.store(true, Ordering::Release);
        self.streams.close();
    }
}

/// Background driver owning the UDP receive loops, PQ/keepalive/multipath/hop/re-handshake tasks,
/// and the `StreamConnDriver`. Callers run `driver.run().await` inside their own supervisor.
pub struct TsubasaClientDriver {
    shared: Arc<ClientShared>,
    streams: StreamConn,
    stream_driver: StreamConnDriver,
    _accept_rx: mpsc::Receiver<TsubasaStream>,
    _close_guard: DriverCloseGuard,
}

impl TsubasaClient {
    /// Performs the initial UDP handshake (1-RTT hybrid PQ under QUIC look, or standard
    /// handshake + ML-KEM-768 upgrade) and returns `(client_handle, driver)`.
    pub async fn connect(
        cfg: ClientConfig,
        factory: Arc<dyn UdpSocketFactory>,
    ) -> Result<(Self, TsubasaClientDriver)> {
        let psk = cfg.resolved_psk();
        let wire = WireCodec::from_config(&cfg, &psk);
        let (link, sock) =
            dial_session(&cfg, cfg.server_addr, &psk, &wire, factory.as_ref()).await?;

        if !link.has(CAP_STREAM) {
            return Err(Error::NoStreams);
        }

        let mut token_bytes = [0u8; 4];
        getrandom::fill(&mut token_bytes).map_err(|_| Error::RandomFailed)?;
        let token = u32::from_be_bytes(token_bytes);

        let init_rtt = link.handshake_rtt();
        let mut stream_cfg = StreamConfig::client(init_rtt, cfg.fec);
        stream_cfg.max_rate = cfg.max_rate;

        let shared = Arc::new(ClientShared {
            cfg,
            psk,
            wire,
            factory,
            token,
            active: RwLock::new(ActiveSession {
                link,
                sockets: vec![sock],
            }),
            closed: AtomicBool::new(false),
            rekey_notify: Notify::new(),
        });

        let transport = Arc::new(ClientStreamTransport {
            shared: Arc::clone(&shared),
        });
        let (streams, stream_driver, accept_rx) = StreamConn::new(stream_cfg, transport);

        let client = Self {
            shared: Arc::clone(&shared),
            streams: streams.clone(),
        };
        let close_guard = DriverCloseGuard {
            shared: Arc::clone(&shared),
            streams: streams.clone(),
        };
        let driver = TsubasaClientDriver {
            shared,
            streams,
            stream_driver,
            _accept_rx: accept_rx,
            _close_guard: close_guard,
        };
        Ok((client, driver))
    }

    pub fn is_closed(&self) -> bool {
        self.shared.closed.load(Ordering::Acquire) || self.streams.is_closed()
    }

    pub fn close(&self) {
        self.shared.closed.store(true, Ordering::Release);
        self.streams.close();
    }

    /// Requests an immediate non-blocking background rekey (e.g. after a mobile
    /// network handoff or NAT rebinding) without tearing down active streams.
    pub fn trigger_rekey(&self) {
        if !self.is_closed() {
            self.shared.rekey_notify.notify_one();
        }
    }

    /// Opens a reliable TCP stream tunneled to `target_addr` (`"host:port"`).
    pub fn open_tcp(&self, target_addr: &str) -> Result<TsubasaStream> {
        if self.is_closed() {
            return Err(Error::Closed);
        }
        self.streams.open(target_addr)
    }

    /// Opens a UDP datagram stream tunneled to `target_addr` (`"host:port"`).
    pub fn open_udp(&self, target_addr: &str) -> Result<TsubasaStream> {
        if self.is_closed() {
            return Err(Error::Closed);
        }
        if !self.shared.current_link().has(CAP_DATAGRAM) {
            return Err(Error::NoDatagrams);
        }
        let prefixed = format!("{UDP_PREFIX}{target_addr}");
        self.streams.open(&prefixed)
    }
}

impl TsubasaClientDriver {
    /// Drives the UDP transport + stream multiplexer until closed or fatal failure.
    pub async fn run(self) {
        let Self {
            shared,
            streams,
            stream_driver,
            _accept_rx,
            _close_guard,
        } = self;

        // Always discover server ports when multipath > 1 or session hopping is active.
        let want_paths = shared.cfg.effective_paths();
        if want_paths > 1 || shared.cfg.hop_secs > 0 {
            let link = shared.current_link();
            if want_paths > 1 {
                link.want_reports(ACK_INTERVAL);
            }
            link.say_carry(want_paths as u8);
            for (path, pkt) in link.tell() {
                let _ = shared.send_raw_on(path, pkt).await;
            }
        }

        let udp_loop = drive_client_udp(Arc::clone(&shared), streams.clone());
        let stream_loop = stream_driver.run();
        tokio::select! {
            _ = udp_loop => {}
            _ = stream_loop => {}
        }
        // `_close_guard` closes `shared` and `streams` on normal exit, panic, or task abort.
        drop(_close_guard);
    }
}

fn jittered_duration(base: Duration, pct: u32) -> Duration {
    let mut b = [0u8; 2];
    let _ = getrandom::fill(&mut b);
    let r = u16::from_le_bytes(b) as f64 / (u16::MAX as f64); // 0.0 ..= 1.0
    let frac = (pct as f64) / 100.0;
    let scale = (1.0 - frac) + 2.0 * frac * r;
    Duration::from_secs_f64((base.as_secs_f64() * scale).max(0.5))
}

type RekeyOutcome = Option<(Arc<Link>, Arc<UdpSocket>, usize)>;

async fn drive_client_udp(shared: Arc<ClientShared>, streams: StreamConn) {
    let (rx_tx, mut rx_rx) = mpsc::channel::<(usize, Vec<u8>)>(2048);
    let mut readers = JoinSet::new();
    let mut rekey_jobs: JoinSet<RekeyOutcome> = JoinSet::new();

    spawn_socket_readers(&shared, &rx_tx, &mut readers);

    let mut ack_tick = tokio::time::interval(ACK_INTERVAL);
    ack_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let mut next_ka = Instant::now() + jittered_duration(KEEPALIVE_INTERVAL, 30);
    let mut probe_started: Option<Instant> = None;
    let mut next_hop = (shared.cfg.hop_secs > 0)
        .then(|| Instant::now() + jittered_duration(Duration::from_secs(shared.cfg.hop_secs), 33));

    let mut last_rx = Instant::now();
    let mut ports_opened = false;
    let mut known_ports: Vec<u16> = vec![shared.cfg.server_addr.port()];
    let mut port_cursor: usize = 0;

    while !shared.closed.load(Ordering::Acquire) && !streams.is_closed() {
        let mut wake_at = next_ka;
        if let Some(hop_at) = next_hop
            && hop_at < wake_at
        {
            wake_at = hop_at;
        }
        let link_due = shared.current_link().due();
        tokio::select! {
            maybe = rx_rx.recv() => {
                let Some((_sock_idx, raw)) = maybe else { break };
                let Ok(wire) = shared.wire.unwrap(&raw) else {
                    continue;
                };
                let link = shared.current_link();
                let Ok((events, _path, _newest)) = link.decode_on(&wire) else {
                    continue;
                };
                last_rx = Instant::now();
                probe_started = None;

                for ev in events {
                    match ev {
                        LinkEvent::Stream { token, data } => {
                            if token == shared.token {
                                streams.receive(data);
                            }
                        }
                        LinkEvent::Reply(pkts) => {
                            for p in pkts {
                                let _ = shared.send_raw_on(0, p).await;
                            }
                        }
                        LinkEvent::Answer(path) => {
                            if let Some(p) = link.tell_on(path) {
                                let _ = shared.send_raw_on(path, p).await;
                            }
                        }
                        LinkEvent::ProbeReq { gen_id, specs } => {
                            for s in specs {
                                for _ in 0..s.count {
                                    if let Ok(p) = link.encode_probe(gen_id, s.size as usize) {
                                        let _ = shared.send_raw_on(0, p).await;
                                    }
                                }
                            }
                        }
                        LinkEvent::ShapeCfg { win, max_wire } => {
                            let _ = link.set_window(win, max_wire);
                        }
                        LinkEvent::Ports(ports) => {
                            if !ports.is_empty() {
                                known_ports = ports;
                            }
                            let want = shared.cfg.effective_paths();
                            if !ports_opened && want > 1 && !known_ports.is_empty() {
                                ports_opened = true;
                                open_extra_paths(&shared, &known_ports, want, &rx_tx, &mut readers).await;
                            }
                        }
                        LinkEvent::Keepalive { .. } | LinkEvent::Carry(_) | LinkEvent::Place(_) => {}
                    }
                }
            }
            Some(joined) = rekey_jobs.join_next(), if !rekey_jobs.is_empty() => {
                if let Ok(Some((new_link, new_sock, next_cursor))) = joined {
                    port_cursor = next_cursor;
                    let old_link = shared.current_link();
                    if shared.cfg.effective_paths() > 1 || shared.cfg.hop_secs > 0 {
                        ports_opened = false;
                        if shared.cfg.effective_paths() > 1 {
                            new_link.want_reports(ACK_INTERVAL);
                        }
                        new_link.say_carry(shared.cfg.effective_paths() as u8);
                    }
                    let in_place = new_link.keepalive_in_place_of(&old_link);
                    {
                        let mut act = shared.active.write();
                        act.link = Arc::clone(&new_link);
                        act.sockets = vec![new_sock];
                    }
                    readers.abort_all();
                    spawn_socket_readers(&shared, &rx_tx, &mut readers);
                    let _ = shared.send_raw_on(0, in_place).await;
                    streams.ping();
                    last_rx = Instant::now();
                    probe_started = None;
                }
                if shared.cfg.hop_secs > 0 {
                    next_hop = Some(
                        Instant::now()
                            + jittered_duration(Duration::from_secs(shared.cfg.hop_secs), 33),
                    );
                }
            }
            _ = tokio::time::sleep_until(wake_at.into()) => {
                let now = Instant::now();
                let should_hop = next_hop.is_some_and(|at| now >= at);
                let mut need_rekey = should_hop;

                if now >= next_ka {
                    let link = shared.current_link();
                    let n = link.active_paths();
                    for path in 0..n {
                        let ka = link.keepalive_on(path as u8);
                        let _ = shared.send_raw_on(path as u8, ka).await;
                    }
                    // Idle dead-session check: if unanswered, probe every 1s
                    // until `IDLE_PROBE_DEAD`, then establish a fresh session.
                    if last_rx.elapsed() >= KEEPALIVE_INTERVAL {
                        match probe_started {
                            None => {
                                probe_started = Some(now);
                                next_ka = now + KEEPALIVE_PROBE_RETRY;
                            }
                            Some(started) if now.saturating_duration_since(started) >= IDLE_PROBE_DEAD => {
                                need_rekey = true;
                                probe_started = None;
                                next_ka = now + jittered_duration(KEEPALIVE_INTERVAL, 30);
                            }
                            Some(_) => {
                                next_ka = now + KEEPALIVE_PROBE_RETRY;
                            }
                        }
                    } else {
                        next_ka = now + jittered_duration(KEEPALIVE_INTERVAL, 30);
                    }
                }

                if need_rekey && rekey_jobs.is_empty() {
                    // Defer the next hop deadline while this background rekey is in flight so
                    // we don't busy-wake on an expired `next_hop` timer.
                    if should_hop {
                        next_hop = None;
                    }
                    spawn_rekey_job(&shared, &known_ports, port_cursor, &mut rekey_jobs);
                }
            }
            _ = shared.rekey_notify.notified(), if rekey_jobs.is_empty() => {
                spawn_rekey_job(&shared, &known_ports, port_cursor, &mut rekey_jobs);
            }
            _ = ack_tick.tick(), if link_due => {
                let link = shared.current_link();
                for (path, pkt) in link.tell() {
                    let _ = shared.send_raw_on(path, pkt).await;
                }
            }
        }
    }

    rekey_jobs.abort_all();
    readers.abort_all();
}

fn spawn_rekey_job(
    shared: &Arc<ClientShared>,
    known_ports: &[u16],
    start_cursor: usize,
    rekey_jobs: &mut JoinSet<RekeyOutcome>,
) {
    let shared_bg = Arc::clone(shared);
    let ports_bg = known_ports.to_vec();
    rekey_jobs.spawn(async move {
        let attempts = ports_bg.len().max(1);
        let mut cursor = start_cursor;
        for _ in 0..attempts {
            cursor = (cursor + 1) % ports_bg.len().max(1);
            let port = ports_bg
                .get(cursor)
                .copied()
                .unwrap_or_else(|| shared_bg.cfg.server_addr.port());
            let target = SocketAddr::new(shared_bg.cfg.server_addr.ip(), port);
            if let Ok((link, sock)) = dial_session(
                &shared_bg.cfg,
                target,
                &shared_bg.psk,
                &shared_bg.wire,
                shared_bg.factory.as_ref(),
            )
            .await
            {
                return Some((link, sock, cursor));
            }
        }
        None
    });
}

fn spawn_socket_readers(
    shared: &Arc<ClientShared>,
    rx_tx: &mpsc::Sender<(usize, Vec<u8>)>,
    readers: &mut JoinSet<()>,
) {
    let sockets: Vec<Arc<UdpSocket>> = shared.active.read().sockets.clone();
    for (idx, sock) in sockets.into_iter().enumerate() {
        spawn_one_reader(idx, sock, rx_tx.clone(), readers);
    }
}

fn spawn_one_reader(
    idx: usize,
    sock: Arc<UdpSocket>,
    rx_tx: mpsc::Sender<(usize, Vec<u8>)>,
    readers: &mut JoinSet<()>,
) {
    readers.spawn(async move {
        let mut buf = vec![0u8; 65536];
        while let Ok(n) = sock.recv(&mut buf).await {
            if n == 0 {
                continue;
            }
            if rx_tx.try_send((idx, buf[..n].to_vec())).is_err() {
                // Drop under extreme backpressure like UDP.
            }
        }
    });
}

async fn open_extra_paths(
    shared: &Arc<ClientShared>,
    ports: &[u16],
    want: usize,
    rx_tx: &mpsc::Sender<(usize, Vec<u8>)>,
    readers: &mut JoinSet<()>,
) {
    let base_ip = shared.cfg.server_addr.ip();
    let cur_sid = shared.current_link().id();
    let mut added = Vec::new();
    for path_idx in 1..want {
        let port = ports[path_idx % ports.len()];
        let target = SocketAddr::new(base_ip, port);
        let Ok(sock) = shared.factory.open_udp(target).await else {
            continue;
        };
        // Under QUIC look, every extra flow opens with a hybrid PathJoin handshake flight.
        if shared.cfg.look == LookMode::Quic {
            let join = PathJoin {
                sid: cur_sid,
                path: path_idx as u8,
            };
            if dial_quic_handshake(
                &sock,
                &shared.psk,
                shared.cfg.capabilities(),
                shared.cfg.effective_sni(),
                Some(join),
            )
            .await
            .is_err()
            {
                continue;
            }
        }
        added.push(sock);
    }
    if added.is_empty() {
        return;
    }
    let total = {
        let mut act = shared.active.write();
        let start_idx = act.sockets.len();
        for (off, sock) in added.into_iter().enumerate() {
            spawn_one_reader(start_idx + off, Arc::clone(&sock), rx_tx.clone(), readers);
            act.sockets.push(sock);
        }
        act.link.set_active_paths(act.sockets.len());
        act.sockets.len()
    };
    let link = shared.current_link();
    for path in 1..total {
        let ka = link.keepalive_on(path as u8);
        let _ = shared.send_raw_on(path as u8, ka).await;
    }
}

async fn dial_quic_handshake(
    sock: &UdpSocket,
    psk: &[u8; 32],
    caps: u64,
    sni: &str,
    path_join: Option<PathJoin>,
) -> Result<(crate::crypto::Session, Duration)> {
    let mut hs = QuicClientHandshake::new(*psk, caps, sni, path_join)?;
    let started = Instant::now();
    let deadline = started + HANDSHAKE_TIMEOUT;
    let mut retry = QUIC_HANDSHAKE_RETRY;
    let mut buf = vec![0u8; 4096];

    loop {
        for pkt in hs.next_flight()? {
            sock.send(&pkt).await?;
        }
        let wait_until = (Instant::now() + retry).min(deadline);
        loop {
            match tokio::time::timeout_at(wait_until.into(), sock.recv(&mut buf)).await {
                Ok(Ok(n)) => {
                    if let Some(sess) = hs.feed(&buf[..n])? {
                        if let Ok(second) = hs.second_flight() {
                            for dg in second {
                                let _ = sock.send(&dg).await;
                            }
                        }
                        return Ok((sess, started.elapsed()));
                    }
                }
                Ok(Err(e)) => return Err(Error::Io(e)),
                Err(_) => break,
            }
        }
        if Instant::now() >= deadline {
            return Err(Error::Timeout);
        }
        retry = (retry * 2).min(Duration::from_secs(2));
    }
}

async fn dial_session(
    cfg: &ClientConfig,
    target: SocketAddr,
    psk: &[u8; 32],
    wire: &WireCodec,
    factory: &dyn UdpSocketFactory,
) -> Result<(Arc<Link>, Arc<UdpSocket>)> {
    let sock = factory.open_udp(target).await?;

    if cfg.look == LookMode::Quic {
        let (sess, hs_rtt) =
            dial_quic_handshake(&sock, psk, cfg.capabilities(), cfg.effective_sni(), None).await?;
        let link = Arc::new(Link::new(
            sess,
            Window::default(),
            cfg.effective_max_wire(),
            wire.overhead(),
        )?);
        link.set_handshake_rtt(hs_rtt);
        return Ok((link, sock));
    }

    let init = Initiator::new(*psk, cfg.capabilities())?;
    let hello_raw = init.hello()?;
    let hello_wire = wire.wrap(&hello_raw)?;

    let started = Instant::now();
    let deadline = started + HANDSHAKE_TIMEOUT;
    let mut buf = vec![0u8; 4096];

    let (sess, hs_rtt) = loop {
        sock.send(&hello_wire).await?;
        let wait_until = (Instant::now() + HANDSHAKE_RETRY).min(deadline);
        match tokio::time::timeout_at(wait_until.into(), sock.recv(&mut buf)).await {
            Ok(Ok(n)) => {
                let Ok(inner) = wire.unwrap(&buf[..n]) else {
                    continue;
                };
                match init.finish(&inner) {
                    Ok(sess) => break (sess, started.elapsed()),
                    Err(err @ Error::VersionMismatch { .. }) => return Err(err),
                    Err(_) => continue,
                }
            }
            Ok(Err(e)) => return Err(Error::Io(e)),
            Err(_) => {
                if Instant::now() >= deadline {
                    return Err(Error::Timeout);
                }
            }
        }
    };

    let link = Arc::new(Link::new(
        sess,
        Window::default(),
        cfg.effective_max_wire(),
        wire.overhead(),
    )?);
    link.set_handshake_rtt(hs_rtt);

    // Complete in-session ML-KEM-768 upgrade before returning the live link.
    if link.pq_pending() {
        let flight = link.pq_initiate()?;
        for pkt in flight {
            let out = wire.wrap(&pkt)?;
            sock.send(&out).await?;
        }

        let pq_deadline = Instant::now() + PQ_TIMEOUT;
        let tick_iv = ((hs_rtt * 5 / 4) + Duration::from_millis(20))
            .clamp(Duration::from_millis(60), Duration::from_secs(1));
        let mut next_tick = Instant::now() + tick_iv;

        while link.pq_pending() {
            if let Some(reason) = link.pq_err() {
                return Err(Error::PqFailed(reason));
            }
            let now = Instant::now();
            if now >= pq_deadline {
                return Err(Error::Timeout);
            }
            let wait_until = next_tick.min(pq_deadline);
            match tokio::time::timeout_at(wait_until.into(), sock.recv(&mut buf)).await {
                Ok(Ok(n)) => {
                    let Ok(inner) = wire.unwrap(&buf[..n]) else {
                        continue;
                    };
                    if let Ok((evs, _, _)) = link.decode_on(&inner) {
                        for ev in evs {
                            if let LinkEvent::Reply(replies) = ev {
                                for r in replies {
                                    let out = wire.wrap(&r)?;
                                    sock.send(&out).await?;
                                }
                            }
                        }
                    }
                }
                Ok(Err(e)) => return Err(Error::Io(e)),
                Err(_) => {
                    if Instant::now() >= next_tick {
                        for pkt in link.pq_tick() {
                            let out = wire.wrap(&pkt)?;
                            sock.send(&out).await?;
                        }
                        next_tick = Instant::now() + tick_iv;
                    }
                }
            }
        }
    }

    Ok((link, sock))
}
