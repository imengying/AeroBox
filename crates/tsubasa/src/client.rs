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
use std::time::{Duration, Instant};

use parking_lot::{Mutex, RwLock};
use tokio::net::UdpSocket;
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinSet;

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
    sockets: Vec<Arc<UdpSocket>>,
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
            let idx = (path as usize) % act.sockets.len().max(1);
            (act.sockets.get(idx).cloned(), act.wire.clone())
        };
        let Some(sock) = sock else {
            return Err(Error::Closed);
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
            act.sockets = vec![sock];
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

        let shared = Arc::new(ClientShared {
            cfg,
            psk,
            factory,
            token,
            active: RwLock::new(ActiveSession {
                link,
                wire,
                sockets: vec![sock],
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

async fn drive_client_udp(shared: Arc<ClientShared>, streams: StreamConn) {
    let (rx_tx, mut rx_rx) = mpsc::channel::<(usize, Vec<u8>)>(2048);
    let mut readers = JoinSet::new();
    let mut rekey_jobs: JoinSet<RekeyOutcome> = JoinSet::new();

    spawn_socket_readers(&shared, &rx_tx, &mut readers);

    let mut ack_tick = tokio::time::interval(ACK_INTERVAL);
    ack_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let mut next_ka = Instant::now() + keepalive_interval(&shared.cfg);
    let mut probe_started: Option<Instant> = None;
    let mut next_hop = (shared.cfg.hop_secs > 0)
        .then(|| Instant::now() + jittered_duration(Duration::from_secs(shared.cfg.hop_secs), 33));

    let mut last_rx = Instant::now();
    let mut ports_opened = false;
    let mut known_ports: Vec<u16> = vec![shared.cfg.server_addr.port()];
    let mut port_cursor: usize = 0;

    // If extra `also_addrs` are configured with `paths > 1`, open them immediately.
    if shared.cfg.effective_paths() > 1 && !shared.cfg.also_addrs.is_empty() {
        ports_opened = true;
        open_extra_paths(
            &shared,
            &known_ports,
            shared.cfg.effective_paths(),
            &rx_tx,
            &mut readers,
        )
        .await;
    }

    while !shared.closed.load(Ordering::Acquire) && !streams.is_closed() {
        let mut wake_at = next_ka;
        if let Some(hop_at) = next_hop
            && hop_at < wake_at
        {
            wake_at = hop_at;
        }
        let link_due = shared.current_link().due();
        tokio::select! {
            _ = shared.back_wake.notified() => {
                readers.abort_all();
                spawn_socket_readers(&shared, &rx_tx, &mut readers);
                last_rx = Instant::now();
                probe_started = None;
                next_ka = Instant::now() + keepalive_interval(&shared.cfg);
            }
            maybe = rx_rx.recv() => {
                let Some((_sock_idx, raw)) = maybe else { break };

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
                            let want = shared.cfg.effective_paths();
                            if !ports_opened && want > 1 && !known_ports.is_empty() {
                                ports_opened = true;
                                open_extra_paths(&shared, &known_ports, want, &rx_tx, &mut readers).await;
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
                        ports_opened = false;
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
                        act.sockets = vec![new_sock];
                        act.resting = false;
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
                    let n = link.active_paths();
                    for path in 0..n {
                        let ka = link.keepalive_on(path as u8);
                        let _ = shared.send_raw_on(path as u8, ka).await;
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
                    let target_port = known_ports
                        .get(port_cursor % known_ports.len().max(1))
                        .copied()
                        .unwrap_or_else(|| shared.cfg.server_addr.port());
                    let next_cursor = port_cursor.wrapping_add(1);
                    let mut target = shared.cfg.server_addr;
                    target.set_port(target_port);
                    let s = Arc::clone(&shared);
                    rekey_jobs.spawn(async move {
                        dial_session(&s.cfg, target, &s.psk, s.factory.as_ref())
                            .await
                            .ok()
                            .map(|(l, w, sock)| (l, w, sock, next_cursor))
                    });
                }
            }
            _ = shared.rekey_notify.notified() => {
                if rekey_jobs.is_empty() {
                    let target = shared.cfg.server_addr;
                    let next_cursor = port_cursor;
                    let s = Arc::clone(&shared);
                    rekey_jobs.spawn(async move {
                        dial_session(&s.cfg, target, &s.psk, s.factory.as_ref())
                            .await
                            .ok()
                            .map(|(l, w, sock)| (l, w, sock, next_cursor))
                    });
                }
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
    readers.abort_all();
    rekey_jobs.abort_all();
}

fn spawn_socket_readers(
    shared: &Arc<ClientShared>,
    tx: &mpsc::Sender<(usize, Vec<u8>)>,
    readers: &mut JoinSet<()>,
) {
    let socks = shared.active.read().sockets.clone();
    for (idx, sock) in socks.into_iter().enumerate() {
        spawn_one_reader(idx, sock, tx.clone(), readers);
    }
}

fn spawn_one_reader(
    idx: usize,
    sock: Arc<UdpSocket>,
    tx: mpsc::Sender<(usize, Vec<u8>)>,
    readers: &mut JoinSet<()>,
) {
    readers.spawn(async move {
        let mut buf = vec![0u8; 4096];
        while let Ok(n) = sock.recv(&mut buf).await {
            if n > 0 && tx.send((idx, buf[..n].to_vec())).await.is_err() {
                break;
            }
        }
    });
}

async fn open_extra_paths(
    shared: &Arc<ClientShared>,
    known_ports: &[u16],
    want_paths: usize,
    rx_tx: &mpsc::Sender<(usize, Vec<u8>)>,
    readers: &mut JoinSet<()>,
) {
    let mut targets: Vec<SocketAddr> = Vec::new();
    for &addr in &shared.cfg.also_addrs {
        if addr.port() == 0 {
            for &port in known_ports {
                let mut a = addr;
                a.set_port(port);
                if !targets.contains(&a) {
                    targets.push(a);
                }
            }
        } else if !targets.contains(&addr) {
            targets.push(addr);
        }
    }
    for &port in known_ports {
        let mut a = shared.cfg.server_addr;
        a.set_port(port);
        if !targets.contains(&a) {
            targets.push(a);
        }
    }
    if targets.is_empty() {
        targets.push(shared.cfg.server_addr);
    }

    let link = shared.current_link();
    let sid = link.id();
    let mut opened = 1usize;

    for path in 1..want_paths {
        let target = targets[path % targets.len()];
        let Ok(sock) = shared.factory.open_udp(target).await else {
            continue;
        };
        if shared.cfg.look == LookMode::Quic {
            let join = PathJoin {
                sid,
                path: path as u8,
                back: false,
            };
            if dial_quic_handshake(
                &sock,
                &shared.psk,
                shared.cfg.capabilities(),
                shared.cfg.effective_sni(&shared.psk, target),
                Some(join),
                true,
            )
            .await
            .is_err()
            {
                continue;
            }
        }
        let sock_idx = {
            let mut act = shared.active.write();
            let idx = act.sockets.len();
            act.sockets.push(Arc::clone(&sock));
            idx
        };
        spawn_one_reader(sock_idx, sock, rx_tx.clone(), readers);
        let ka = link.keepalive_on(path as u8);
        let _ = shared.send_raw_on(path as u8, ka).await;
        opened += 1;
    }
    link.set_active_paths(opened);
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
            match tokio::time::timeout_at(wait_until.into(), sock.recv(&mut buf)).await {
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
