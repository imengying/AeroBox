//! Tsubasa `v313.43` async UDP client engine (`TsubasaClient` + `TsubasaClientDriver`).
//!
//! Uses a host-supplied [`UdpSocketFactory`] (never calls `UdpSocket::bind` directly),
//! so Linux (`fwmark` / `bind_interface`) and Android (`VpnService.protect()` /
//! `NetworkStrategy`) retain full socket ownership and routing control.
//!
//! Supports `Cap312` short packet headers, §7.1 short-header obfs, §5.11 short stream frames,
//! `also_addrs` multi-address UDP multipath, and `CapBack` QUIC-look idle flow rest + 0-RTT
//! come-back.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use parking_lot::{Mutex, RwLock};
use tokio::net::UdpSocket;
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::argon2id::derive_psk;
use hkdf::hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::crypto::{
    CAP_310, CAP_312, CAP_BACK, CAP_DATAGRAM, CAP_PQ, CAP_STREAM, CAP_TWO_KEYS, CAP_WAITS,
    Initiator, MAX_PATHS, PathJoin,
};
use crate::link::{Link, LinkEvent};
use crate::mimic::{
    DATA_OVERHEAD_CLIENT, EARLY_OVERHEAD, LookMode, QuicClientHandshake, QuicDataShaper,
};
use crate::obfs::{OBFS_OVERHEAD, ObfsMode, Obfuscator};
use crate::sizing::{DEFAULT_MAX_WIRE, Window};
use crate::stream::{
    StreamConfig, StreamConn, StreamConnDriver, StreamTransport, TsubasaStream, UDP_PREFIX,
};
use crate::{Error, Result};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);
const HANDSHAKE_RETRY: Duration = Duration::from_millis(250);
const QUIC_HANDSHAKE_RETRY: Duration = Duration::from_millis(300);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
const QUIC_FLOW_SAYS: Duration = Duration::from_secs(27);
const QUIC_FLOW_OVER: Duration = Duration::from_secs(29);
const KEEPALIVE_PROBE_RETRY: Duration = Duration::from_secs(1);
const IDLE_PROBE_DEAD: Duration = Duration::from_secs(15);
const ACK_INTERVAL: Duration = Duration::from_millis(50);
const DEFAULT_QUIC_SITES: &[&str] = &[
    "developer.mozilla.org",
    "getbootstrap.com",
    "www.canva.com",
    "www.decathlon.com",
    "www.deepl.com",
    "www.dell.com",
    "www.evernote.com",
    "www.fastly.com",
    "www.hubspot.com",
    "www.jsdelivr.com",
    "www.kayak.com",
    "www.mozilla.org",
    "www.shopify.com",
    "www.w3.org",
    "www.wireshark.org",
    "www.wix.com",
];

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
    /// Additional UDP addresses of the server (`also=` in `tsubasa://` links) for multipath.
    pub also_addrs: Vec<SocketAddr>,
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

    pub fn effective_sni(&self, psk: &[u8; 32], target: SocketAddr) -> &str {
        let s = self.sni.trim();
        if !s.is_empty() {
            return s;
        }
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(psk).expect("HMAC key");
        mac.update(target.to_string().as_bytes());
        let sum = mac.finalize().into_bytes();
        DEFAULT_QUIC_SITES[(sum[0] as usize) % DEFAULT_QUIC_SITES.len()]
    }

    pub fn capabilities(&self) -> u64 {
        let mut caps = CAP_STREAM | CAP_DATAGRAM | CAP_310 | CAP_312 | CAP_TWO_KEYS | CAP_WAITS;
        if self.pq || self.look == LookMode::Quic {
            caps |= CAP_PQ;
        }
        if self.look == LookMode::Quic {
            caps |= CAP_BACK;
        }
        caps
    }
}

#[derive(Clone)]
enum WireCodec {
    Bare,
    Obfs { obfs: Arc<Obfuscator>, short: bool },
    Quic { shaper: Arc<QuicDataShaper> },
}

impl WireCodec {
    fn for_handshake(cfg: &ClientConfig, psk: &[u8; 32]) -> Self {
        match cfg.look {
            LookMode::Quic => Self::Quic {
                shaper: Arc::new(QuicDataShaper::new(psk, true)),
            },
            LookMode::None if cfg.obfs => Self::Obfs {
                obfs: Arc::new(Obfuscator::new(psk, cfg.obfs_mode)),
                short: false,
            },
            LookMode::None => Self::Bare,
        }
    }

    fn for_session(cfg: &ClientConfig, psk: &[u8; 32], short: bool) -> Self {
        match cfg.look {
            LookMode::Quic => {
                let mut q = QuicDataShaper::new(psk, true);
                if short {
                    q = q.with_short();
                }
                Self::Quic {
                    shaper: Arc::new(q),
                }
            }
            LookMode::None if cfg.obfs => Self::Obfs {
                obfs: Arc::new(Obfuscator::new(psk, cfg.obfs_mode)),
                short,
            },
            LookMode::None => Self::Bare,
        }
    }

    fn overhead(&self) -> usize {
        match self {
            Self::Bare => 0,
            Self::Obfs { obfs, short } => {
                if *short {
                    obfs.short_overhead()
                } else {
                    OBFS_OVERHEAD
                }
            }
            Self::Quic { .. } => DATA_OVERHEAD_CLIENT,
        }
    }

    fn wrap(&self, inner: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Bare => Ok(inner.to_vec()),
            Self::Obfs { obfs, short } => {
                if *short {
                    obfs.wrap_short(inner)
                } else {
                    obfs.wrap(inner)
                }
            }
            Self::Quic { shaper } => shaper.wrap(inner),
        }
    }

    fn unwrap(&self, raw: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Bare => Ok(raw.to_vec()),
            Self::Obfs { obfs, short } => {
                if *short {
                    obfs.unwrap_short(raw)
                } else {
                    obfs.unwrap(raw)
                }
            }
            Self::Quic { shaper } => shaper.unwrap(raw),
        }
    }
}

struct PendingBack {
    hs: QuicClientHandshake,
    shaper: Arc<QuicDataShaper>,
    sock: Arc<UdpSocket>,
    last_send: Instant,
}

struct ActiveSession {
    link: Arc<Link>,
    wire: WireCodec,
    primary: Arc<UdpSocket>,
    extra: Vec<Option<Arc<UdpSocket>>>,
    resting: bool,
}

struct ClientShared {
    cfg: ClientConfig,
    psk: [u8; 32],
    factory: Arc<dyn UdpSocketFactory>,
    token: u32,
    active: RwLock<ActiveSession>,
    pending_back: Mutex<Option<PendingBack>>,
    back_wake: Notify,
    closed: AtomicBool,
    rekey_notify: Notify,
}

impl ClientShared {
    fn current_link(&self) -> Arc<Link> {
        Arc::clone(&self.active.read().link)
    }

    fn current_wire(&self) -> WireCodec {
        self.active.read().wire.clone()
    }

    fn is_behind_hello(&self) -> bool {
        self.active.read().resting || self.pending_back.lock().is_some()
    }

    async fn send_raw_on(&self, path: u8, wire_pkt: Vec<u8>) -> Result<()> {
        // Under QUIC-look CapBack: if flows are resting, open a returning flow and send 0-RTT early.
        if self.cfg.look == LookMode::Quic && self.active.read().resting {
            self.begin_back_flow().await?;
        }
        let early_send = {
            let pb = self.pending_back.lock();
            pb.as_ref().map(|p| {
                let early = p.hs.early(&p.shaper, &wire_pkt);
                (Arc::clone(&p.sock), early)
            })
        };
        if let Some((sock, early_res)) = early_send {
            let early = early_res?;
            sock.send(&early).await?;
            return Ok(());
        }

        let (sock, codec) = {
            let act = self.active.read();
            let sock = if path == 0 {
                &act.primary
            } else {
                act.extra
                    .get(path as usize - 1)
                    .and_then(Option::as_ref)
                    .ok_or(Error::Closed)?
            };
            (Arc::clone(sock), act.wire.clone())
        };
        let payload = codec.wrap(&wire_pkt)?;
        sock.send(&payload).await?;
        Ok(())
    }

    async fn begin_back_flow(&self) -> Result<()> {
        let (sid, short) = {
            let act = self.active.read();
            if !act.resting {
                return Ok(());
            }
            (act.link.id(), act.link.short())
        };
        let sock = self.factory.open_udp(self.cfg.server_addr).await?;
        let mut hs = QuicClientHandshake::new(
            self.psk,
            self.cfg.capabilities(),
            self.cfg.effective_sni(&self.psk, self.cfg.server_addr),
            Some(PathJoin {
                sid,
                path: 0,
                back: true,
            }),
            true,
        )?;
        let flight = hs.next_flight()?;
        for dg in &flight {
            sock.send(dg).await?;
        }
        let shaper = Arc::new(hs.flow_shaper(short));
        {
            let mut pb = self.pending_back.lock();
            if pb.is_none() {
                *pb = Some(PendingBack {
                    hs,
                    shaper,
                    sock: Arc::clone(&sock),
                    last_send: Instant::now(),
                });
            }
        }
        {
            let mut act = self.active.write();
            act.resting = false;
            act.link.reset_paths();
            act.extra.fill(None);
            act.primary = sock;
        }
        self.back_wake.notify_one();
        Ok(())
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
        let base = self.shared.current_link().max_stream_payload();
        if self.shared.is_behind_hello() {
            base.saturating_sub(EARLY_OVERHEAD)
        } else {
            base
        }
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
        let (link, wire, sock) =
            dial_session(&cfg, cfg.server_addr, &psk, factory.as_ref()).await?;

        if !link.has(CAP_STREAM) {
            return Err(Error::NoStreams);
        }

        let mut token_bytes = [0u8; 4];
        getrandom::fill(&mut token_bytes).map_err(|_| Error::RandomFailed)?;
        token_bytes[0] |= 0x80;
        if token_bytes[3] == 0 {
            token_bytes[3] = 1;
        }
        let token = u32::from_be_bytes(token_bytes);

        let init_rtt = link.handshake_rtt();
        let mut stream_cfg = StreamConfig::client(init_rtt, cfg.fec);
        stream_cfg.max_rate = cfg.max_rate;
        stream_cfg.reads_312 = link.has(CAP_312);
        if cfg.look == LookMode::Quic && link.peer_announced(CAP_BACK) {
            stream_cfg.keepalive = None;
        }

        let extra = vec![None; cfg.effective_paths() - 1];
        let shared = Arc::new(ClientShared {
            cfg,
            psk,
            factory,
            token,
            active: RwLock::new(ActiveSession {
                link,
                wire,
                primary: sock,
                extra,
                resting: false,
            }),
            pending_back: Mutex::new(None),
            back_wake: Notify::new(),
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

    /// Requests an immediate non-blocking background rekey without tearing down active streams.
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
        drop(_close_guard);
    }
}

fn jittered_duration(base: Duration, pct: u32) -> Duration {
    let mut b = [0u8; 2];
    let _ = getrandom::fill(&mut b);
    let r = u16::from_le_bytes(b) as f64 / (u16::MAX as f64);
    let frac = (pct as f64) / 100.0;
    let scale = (1.0 - frac) + 2.0 * frac * r;
    Duration::from_secs_f64((base.as_secs_f64() * scale).max(0.5))
}

fn keepalive_interval(cfg: &ClientConfig) -> Duration {
    if cfg.look == LookMode::Quic {
        QUIC_FLOW_SAYS
    } else {
        jittered_duration(KEEPALIVE_INTERVAL, 30)
    }
}

type RekeyOutcome = Option<(Arc<Link>, WireCodec, Arc<UdpSocket>, usize)>;
type PathJobs = JoinSet<Result<(u8, Arc<UdpSocket>)>>;

fn start_rekey(
    jobs: &mut JoinSet<RekeyOutcome>,
    shared: &Arc<ClientShared>,
    target: SocketAddr,
    next_cursor: usize,
) {
    let shared = Arc::clone(shared);
    jobs.spawn(async move {
        let (link, wire, socket) =
            dial_session(&shared.cfg, target, &shared.psk, shared.factory.as_ref())
                .await
                .ok()?;
        Some((link, wire, socket, next_cursor))
    });
}

async fn drive_client_udp(shared: Arc<ClientShared>, streams: StreamConn) {
    let (rx_tx, mut rx_rx) = mpsc::channel(2048);
    let mut readers = start_primary_reader(&shared, &rx_tx);
    let mut path_jobs = PathJobs::new();
    let mut rekey_jobs: JoinSet<RekeyOutcome> = JoinSet::new();

    let mut ack_tick = tokio::time::interval(ACK_INTERVAL);
    ack_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let mut next_ka = Instant::now() + keepalive_interval(&shared.cfg);
    let mut probe_started: Option<Instant> = None;
    let hop_deadline = || {
        (shared.cfg.hop_secs > 0).then(|| {
            Instant::now() + jittered_duration(Duration::from_secs(shared.cfg.hop_secs), 33)
        })
    };
    let mut next_hop = hop_deadline();

    let mut last_rx = Instant::now();
    let mut known_ports: Vec<u16> = vec![shared.cfg.server_addr.port()];
    let mut port_cursor: usize = 0;

    let mut paths_started = !shared.cfg.also_addrs.is_empty();
    if paths_started {
        path_jobs = open_extra_paths(&shared, &known_ports);
    }

    while !shared.closed.load(Ordering::Acquire) && !streams.is_closed() {
        let wake_at = next_hop.map_or(next_ka, |at| at.min(next_ka));
        let link_due = shared.current_link().due();
        tokio::select! {
            _ = shared.back_wake.notified() => {
                path_jobs = PathJobs::new();
                readers = start_primary_reader(&shared, &rx_tx);
                last_rx = Instant::now();
                probe_started = None;
                next_ka = Instant::now() + keepalive_interval(&shared.cfg);
            }
            Some(joined) = path_jobs.join_next(), if !path_jobs.is_empty() => {
                if let Ok(Ok((path, sock))) = joined && !shared.is_behind_hello() {
                    let link = {
                        let mut act = shared.active.write();
                        act.extra[path as usize - 1] = Some(Arc::clone(&sock));
                        Arc::clone(&act.link)
                    };
                    spawn_reader(sock, rx_tx.clone(), &mut readers);
                    link.activate_path(path);
                    let _ = shared.send_raw_on(path, link.keepalive_on(path)).await;
                }
            }
            maybe = rx_rx.recv() => {
                let Some(raw) = maybe else { break };

                // Check whether a returning QUIC-look `Back` handshake is awaiting its answer.
                let back_done = {
                    let mut pb_guard = shared.pending_back.lock();
                    if let Some(pb) = pb_guard.as_mut() {
                        match pb.hs.feed(&raw) {
                            Ok(Some(_)) => {
                                let gone = pb.hs.gone();
                                let second = pb.hs.second_flight().unwrap_or_default();
                                let sock = Arc::clone(&pb.sock);
                                let shaper = Arc::clone(&pb.shaper);
                                *pb_guard = None;
                                Some((gone, second, sock, shaper))
                            }
                            _ => None,
                        }
                    } else {
                        None
                    }
                };
                if let Some((gone, second, sock, shaper)) = back_done {
                    for dg in second {
                        let _ = sock.send(&dg).await;
                    }
                    if gone {
                        shared.rekey_notify.notify_one();
                    } else {
                        shared.active.write().wire = WireCodec::Quic { shaper };
                        path_jobs = open_extra_paths(&shared, &known_ports);
                        paths_started = true;
                    }
                    last_rx = Instant::now();
                    probe_started = None;
                    continue;
                }

                let Ok(wire) = shared.current_wire().unwrap(&raw) else {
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
                            if !paths_started {
                                paths_started = true;
                                path_jobs = open_extra_paths(&shared, &known_ports);
                            }
                        }
                        LinkEvent::Keepalive { .. } | LinkEvent::Carry | LinkEvent::Place(_) => {}
                    }
                }
            }
            Some(joined) = rekey_jobs.join_next(), if !rekey_jobs.is_empty() => {
                if let Ok(Some((new_link, new_wire, new_sock, next_cursor))) = joined {
                    port_cursor = next_cursor;
                    let old_link = shared.current_link();
                    if shared.cfg.effective_paths() > 1 || shared.cfg.hop_secs > 0 {
                        if shared.cfg.effective_paths() > 1 {
                            new_link.want_reports(ACK_INTERVAL);
                        }
                        new_link.say_carry(shared.cfg.effective_paths() as u8);
                    }
                    let in_place = new_link.keepalive_in_place_of(&old_link);
                    *shared.pending_back.lock() = None;
                    {
                        let mut act = shared.active.write();
                        act.link = Arc::clone(&new_link);
                        act.wire = new_wire;
                        act.primary = new_sock;
                        act.extra.fill(None);
                        act.resting = false;
                    }
                    readers = start_primary_reader(&shared, &rx_tx);
                    path_jobs = open_extra_paths(&shared, &known_ports);
                    paths_started = true;
                    let _ = shared.send_raw_on(0, in_place).await;
                    streams.ping();
                    last_rx = Instant::now();
                    probe_started = None;
                }
                next_hop = hop_deadline();
            }
            _ = tokio::time::sleep_until(wake_at) => {
                let now = Instant::now();
                // Consume this deadline once. The rekey completion schedules the next hop.
                let should_hop = next_hop.take_if(|at| now >= *at).is_some();
                let mut need_rekey = should_hop;

                // Under QUIC-look CapBack: let flows rest when nothing is open for QUIC_FLOW_OVER.
                let can_rest = shared.cfg.look == LookMode::Quic
                    && shared.current_link().has(CAP_BACK)
                    && streams.open_stream_count() == 0;
                if can_rest && !should_hop {
                    if now.saturating_duration_since(last_rx) >= QUIC_FLOW_OVER {
                        shared.active.write().resting = true;
                        probe_started = None;
                    }
                    next_ka = now + QUIC_FLOW_SAYS;
                } else if now >= next_ka {
                    let link = shared.current_link();
                    for path in link.active_paths() {
                        let ka = link.keepalive_on(path);
                        let _ = shared.send_raw_on(path, ka).await;
                    }
                    if let Some(started) = probe_started {
                        if now.saturating_duration_since(started) >= IDLE_PROBE_DEAD {
                            need_rekey = true;
                            probe_started = None;
                            next_ka = now + keepalive_interval(&shared.cfg);
                        } else {
                            next_ka = now + KEEPALIVE_PROBE_RETRY;
                        }
                    } else if now.saturating_duration_since(last_rx) >= keepalive_interval(&shared.cfg) {
                        probe_started = Some(now);
                        next_ka = now + KEEPALIVE_PROBE_RETRY;
                    } else {
                        next_ka = now + keepalive_interval(&shared.cfg);
                    }
                }

                if need_rekey && rekey_jobs.is_empty() {
                    let mut target = shared.cfg.server_addr;
                    target.set_port(known_ports[port_cursor % known_ports.len()]);
                    start_rekey(&mut rekey_jobs, &shared, target, port_cursor.wrapping_add(1));
                }
            }
            _ = shared.rekey_notify.notified(), if rekey_jobs.is_empty() => {
                start_rekey(&mut rekey_jobs, &shared, shared.cfg.server_addr, port_cursor);
            }
            _ = ack_tick.tick(), if link_due || shared.pending_back.lock().is_some() => {
                // Retransmit pending `Back` ClientHello if unanswered.
                let retry_flight = {
                    let mut pb_guard = shared.pending_back.lock();
                    if let Some(pb) = pb_guard.as_mut()
                        && pb.last_send.elapsed() >= QUIC_HANDSHAKE_RETRY
                    {
                        pb.last_send = Instant::now();
                        pb.hs.next_flight().ok().map(|f| (Arc::clone(&pb.sock), f))
                    } else {
                        None
                    }
                };
                if let Some((sock, flight)) = retry_flight {
                    for dg in flight {
                        let _ = sock.send(&dg).await;
                    }
                }
                let link = shared.current_link();
                for (path, pkt) in link.tell() {
                    let _ = shared.send_raw_on(path, pkt).await;
                }
            }
        }
    }
}

fn start_primary_reader(shared: &ClientShared, tx: &mpsc::Sender<Vec<u8>>) -> JoinSet<()> {
    let mut readers = JoinSet::new();
    let sock = Arc::clone(&shared.active.read().primary);
    spawn_reader(sock, tx.clone(), &mut readers);
    readers
}

fn spawn_reader(sock: Arc<UdpSocket>, tx: mpsc::Sender<Vec<u8>>, readers: &mut JoinSet<()>) {
    readers.spawn(async move {
        let mut buf = vec![0u8; 4096];
        while let Ok(n) = sock.recv(&mut buf).await {
            if n > 0 && tx.send(buf[..n].to_vec()).await.is_err() {
                break;
            }
        }
    });
}

// Slot zero is already connected. Prefer distinct explicit addresses, then
// advertised ports, before reusing any endpoint for another local UDP flow.
fn path_targets(
    primary: SocketAddr,
    also: &[SocketAddr],
    ports: &[u16],
    count: usize,
) -> Vec<SocketAddr> {
    let mut targets = vec![primary];
    for addr in also
        .iter()
        .copied()
        .chain([SocketAddr::new(primary.ip(), 0)])
    {
        let port = addr.port();
        let candidates = if port == 0 {
            ports
        } else {
            std::slice::from_ref(&port)
        };
        for &port in candidates {
            let mut target = addr;
            target.set_port(port);
            if !targets.contains(&target) {
                targets.push(target);
                if targets.len() == count {
                    return targets;
                }
            }
        }
    }
    targets
}

fn open_extra_paths(shared: &Arc<ClientShared>, ports: &[u16]) -> PathJobs {
    let mut jobs = PathJobs::new();
    let count = shared.cfg.effective_paths();
    if count == 1 {
        return jobs;
    }
    let active = shared.active.read();
    let primary = active.primary.peer_addr().unwrap_or(shared.cfg.server_addr);
    let sid = active.link.id();
    let targets = path_targets(primary, &shared.cfg.also_addrs, ports, count);
    for path in 1..count {
        let target = targets[path % targets.len()];
        let path = path as u8;
        let shared = Arc::clone(shared);
        jobs.spawn(async move {
            let sock = shared.factory.open_udp(target).await?;
            if shared.cfg.look == LookMode::Quic {
                dial_quic_handshake(
                    &sock,
                    &shared.psk,
                    shared.cfg.capabilities(),
                    shared.cfg.effective_sni(&shared.psk, target),
                    Some(PathJoin {
                        sid,
                        path,
                        back: false,
                    }),
                    true,
                )
                .await?;
            }
            Ok((path, sock))
        });
    }
    jobs
}

async fn dial_quic_handshake(
    sock: &UdpSocket,
    psk: &[u8; 32],
    caps: u64,
    sni: &str,
    path_join: Option<PathJoin>,
    returns: bool,
) -> Result<(crate::crypto::Session, Duration)> {
    let mut hs = QuicClientHandshake::new(*psk, caps, sni, path_join, returns)?;
    let started = Instant::now();
    let deadline = started + HANDSHAKE_TIMEOUT;
    let mut retry = QUIC_HANDSHAKE_RETRY;
    let mut buf = vec![0u8; 4096];

    loop {
        let flight = hs.next_flight()?;
        for dg in &flight {
            sock.send(dg).await?;
        }
        let wait_until = (Instant::now() + retry).min(deadline);
        loop {
            match tokio::time::timeout_at(wait_until, sock.recv(&mut buf)).await {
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
    factory: &dyn UdpSocketFactory,
) -> Result<(Arc<Link>, WireCodec, Arc<UdpSocket>)> {
    let sock = factory.open_udp(target).await?;

    if cfg.look == LookMode::Quic {
        let (sess, hs_rtt) = dial_quic_handshake(
            &sock,
            psk,
            cfg.capabilities(),
            cfg.effective_sni(psk, target),
            None,
            false,
        )
        .await?;
        let wire = WireCodec::for_session(cfg, psk, sess.short());
        let link = Arc::new(Link::new(
            sess,
            Window::default(),
            cfg.effective_max_wire(),
            wire.overhead(),
        )?);
        link.set_handshake_rtt(hs_rtt);
        return Ok((link, wire, sock));
    }

    let hs_wire = WireCodec::for_handshake(cfg, psk);
    let mut init = Initiator::new(*psk, cfg.capabilities())?;
    if cfg.pq {
        init.in_pieces()?;
    }

    let started = Instant::now();
    let deadline = started + HANDSHAKE_TIMEOUT;
    let mut buf = vec![0u8; 4096];
    let mut sent_initial = false;
    let mut first_rtt: Option<Duration> = None;

    let (sess, hs_rtt) = loop {
        let count = if !sent_initial {
            sent_initial = true;
            init.pieces()
        } else {
            1
        };
        for _ in 0..count {
            let hello_raw = init.hello()?;
            let hello_wire = hs_wire.wrap(&hello_raw)?;
            sock.send(&hello_wire).await?;
        }
        let wait_until = (Instant::now() + HANDSHAKE_RETRY).min(deadline);
        let mut finished = None;
        loop {
            match tokio::time::timeout_at(wait_until, sock.recv(&mut buf)).await {
                Ok(Ok(n)) => {
                    let Ok(inner) = hs_wire.unwrap(&buf[..n]) else {
                        continue;
                    };
                    match init.finish(&inner) {
                        Ok(sess) => {
                            let rtt = first_rtt.unwrap_or_else(|| started.elapsed());
                            finished = Some((sess, rtt));
                            break;
                        }
                        Err(Error::More) => {
                            first_rtt.get_or_insert_with(|| started.elapsed());
                            continue;
                        }
                        Err(err @ Error::VersionMismatch { .. }) => return Err(err),
                        Err(_) => continue,
                    }
                }
                Ok(Err(e)) => return Err(Error::Io(e)),
                Err(_) => break,
            }
        }
        if let Some(done) = finished {
            break done;
        }
        if Instant::now() >= deadline {
            return Err(Error::Timeout);
        }
    };

    let data_wire = WireCodec::for_session(cfg, psk, sess.short());
    let link = Arc::new(Link::new(
        sess,
        Window::default(),
        cfg.effective_max_wire(),
        data_wire.overhead(),
    )?);
    link.set_handshake_rtt(hs_rtt);

    Ok((link, data_wire, sock))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_start_with_current_primary_then_distinct_extra_addresses_and_ports() {
        let primary: SocketAddr = "127.0.0.1:8445".parse().unwrap();
        let other_port = "127.0.0.1:8444".parse().unwrap();
        let also = "[::1]:9000".parse().unwrap();
        let ports = [8444, 8445];
        assert_eq!(path_targets(primary, &[], &ports, 2), [primary, other_port]);
        assert_eq!(
            path_targets(primary, &[primary, also, also], &ports, 3),
            [primary, also, other_port]
        );
        let ip_only = "[::1]:0".parse().unwrap();
        let inherited = "[::1]:8444".parse().unwrap();
        assert_eq!(
            path_targets(primary, &[ip_only], &ports, 2),
            [primary, inherited]
        );
    }
}
