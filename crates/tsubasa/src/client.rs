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
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use crate::argon2id::derive_psk;
use crate::crypto::{CAP_DATAGRAM, CAP_PQ, CAP_STREAM, Initiator, MAX_PATHS};
use crate::link::{Link, LinkEvent};
use crate::obfs::{OBFS_OVERHEAD, ObfsMode, Obfuscator};
use crate::sizing::{DEFAULT_MAX_WIRE, Window};
use crate::stream::{
    StreamConfig, StreamConn, StreamConnDriver, StreamTransport, TsubasaStream, UDP_PREFIX,
};
use crate::{Error, Result};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);
const HANDSHAKE_RETRY: Duration = Duration::from_millis(250);
const PQ_TIMEOUT: Duration = Duration::from_secs(8);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
const ACK_INTERVAL: Duration = Duration::from_millis(50);
const FEC_FLUSH_INTERVAL: Duration = Duration::from_millis(25);
const REKEY_IDLE_DEAD: Duration = Duration::from_secs(45);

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
    pub fec: bool,
    pub paths: u8,
    pub pq: bool,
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

    pub fn capabilities(&self) -> u64 {
        let mut caps = CAP_STREAM | CAP_DATAGRAM;
        if self.pq {
            caps |= CAP_PQ;
        }
        caps
    }
}

struct ActiveSession {
    link: Arc<Link>,
    sockets: Vec<Arc<UdpSocket>>,
}

struct ClientShared {
    cfg: ClientConfig,
    psk: [u8; 32],
    obf: Option<Arc<Obfuscator>>,
    factory: Arc<dyn UdpSocketFactory>,
    token: u32,
    active: RwLock<ActiveSession>,
    closed: AtomicBool,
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
        let payload = if let Some(obf) = &self.obf {
            obf.wrap(&wire)?
        } else {
            wire
        };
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

    fn arrived(&self) -> (u64, u64) {
        self.shared.current_link().arrived()
    }
}

/// Cloneable client handle for opening multiplexed TCP streams and UDP datagram flows.
#[derive(Clone)]
pub struct TsubasaClient {
    shared: Arc<ClientShared>,
    streams: StreamConn,
}

/// Background driver owning the UDP receive loops, PQ/keepalive/multipath/re-handshake tasks,
/// and the `StreamConnDriver`. Callers run `driver.run().await` inside their own supervisor.
pub struct TsubasaClientDriver {
    shared: Arc<ClientShared>,
    streams: StreamConn,
    stream_driver: StreamConnDriver,
    _accept_rx: mpsc::Receiver<TsubasaStream>,
}

impl TsubasaClient {
    /// Performs the initial UDP handshake (and in-session ML-KEM-768 PQ upgrade if enabled)
    /// and returns `(client_handle, driver)`.
    pub async fn connect(
        cfg: ClientConfig,
        factory: Arc<dyn UdpSocketFactory>,
    ) -> Result<(Self, TsubasaClientDriver)> {
        let psk = cfg.resolved_psk();
        let obf = cfg
            .obfs
            .then(|| Arc::new(Obfuscator::new(&psk, cfg.obfs_mode)));
        let (link, sock) = dial_session(&cfg, &psk, obf.as_deref(), factory.as_ref()).await?;

        if !link.has(CAP_STREAM) {
            return Err(Error::NoStreams);
        }

        let mut token_bytes = [0u8; 4];
        getrandom::fill(&mut token_bytes).map_err(|_| Error::RandomFailed)?;
        let token = u32::from_be_bytes(token_bytes);

        let init_rtt = link.handshake_rtt();
        let shared = Arc::new(ClientShared {
            cfg: cfg.clone(),
            psk,
            obf,
            factory,
            token,
            active: RwLock::new(ActiveSession {
                link,
                sockets: vec![sock],
            }),
            closed: AtomicBool::new(false),
        });

        let transport = Arc::new(ClientStreamTransport {
            shared: Arc::clone(&shared),
        });
        let (streams, stream_driver, accept_rx) =
            StreamConn::new(StreamConfig::client(init_rtt, true), transport);

        let client = Self {
            shared: Arc::clone(&shared),
            streams: streams.clone(),
        };
        let driver = TsubasaClientDriver {
            shared,
            streams,
            stream_driver,
            _accept_rx: accept_rx,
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
        } = self;

        // Request server ports if multipath is requested (> 1 path).
        let want_paths = shared.cfg.effective_paths();
        if want_paths > 1 {
            let link = shared.current_link();
            link.enable_acks();
            let ask = link.encode_ports_ask(want_paths as u8);
            let _ = shared.send_raw_on(0, ask).await;
        }

        let udp_loop = drive_client_udp(Arc::clone(&shared), streams.clone());
        let stream_loop = stream_driver.run();
        tokio::select! {
            _ = udp_loop => {}
            _ = stream_loop => {}
        }
        shared.closed.store(true, Ordering::Release);
        streams.close();
    }
}

async fn drive_client_udp(shared: Arc<ClientShared>, streams: StreamConn) {
    let (rx_tx, mut rx_rx) = mpsc::channel::<(usize, Vec<u8>)>(2048);
    let mut readers = JoinSet::new();

    spawn_socket_readers(&shared, &rx_tx, &mut readers);

    let mut ka_tick = tokio::time::interval(KEEPALIVE_INTERVAL);
    ka_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut ack_tick = tokio::time::interval(ACK_INTERVAL);
    ack_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut fec_tick = tokio::time::interval(FEC_FLUSH_INTERVAL);
    fec_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let mut last_rx = Instant::now();
    let mut ports_opened = false;

    while !shared.closed.load(Ordering::Acquire) && !streams.is_closed() {
        tokio::select! {
            maybe = rx_rx.recv() => {
                let Some((sock_idx, raw)) = maybe else { break };
                let wire = if let Some(obf) = &shared.obf {
                    match obf.unwrap(&raw) {
                        Ok(w) => w,
                        Err(_) => continue,
                    }
                } else {
                    raw
                };
                let link = shared.current_link();
                let Ok((events, _path, _newest)) = link.decode_on(&wire) else {
                    continue;
                };
                last_rx = Instant::now();
                let _ = sock_idx;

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
                        LinkEvent::FecCfg { redundancy, .. } => {
                            link.set_redundancy(redundancy);
                        }
                        LinkEvent::Nack(entries) => {
                            for (p, w) in link.answer_nack(&entries) {
                                let _ = shared.send_raw_on(p, w).await;
                            }
                        }
                        LinkEvent::Ports(ports) => {
                            let want = shared.cfg.effective_paths();
                            if !ports_opened && want > 1 && !ports.is_empty() {
                                ports_opened = true;
                                open_extra_paths(&shared, &ports, want, &rx_tx, &mut readers).await;
                            }
                        }
                        LinkEvent::Keepalive { .. }
                        | LinkEvent::Probe { .. }
                        | LinkEvent::Data { .. }
                        | LinkEvent::PortsAsk { .. } => {}
                    }
                }
            }
            _ = ka_tick.tick() => {
                let link = shared.current_link();
                let n = link.active_paths();
                for path in 0..n {
                    let ka = link.keepalive_on(path as u8);
                    let _ = shared.send_raw_on(path as u8, ka).await;
                }
                // Re-handshake if path appears dead (make-before-break + KeepInPlace).
                if last_rx.elapsed() >= REKEY_IDLE_DEAD
                    && let Ok((new_link, new_sock)) = dial_session(
                        &shared.cfg,
                        &shared.psk,
                        shared.obf.as_deref(),
                        shared.factory.as_ref(),
                    )
                    .await
                {
                    let old_link = shared.current_link();
                    let in_place = new_link.keepalive_in_place_of(&old_link);
                    {
                        let mut act = shared.active.write();
                        act.link = Arc::clone(&new_link);
                        act.sockets = vec![new_sock];
                    }
                    readers.abort_all();
                    spawn_socket_readers(&shared, &rx_tx, &mut readers);
                    let _ = shared.send_raw_on(0, in_place).await;
                    if shared.cfg.effective_paths() > 1 {
                        ports_opened = false;
                        new_link.enable_acks();
                        let ask = new_link.encode_ports_ask(shared.cfg.effective_paths() as u8);
                        let _ = shared.send_raw_on(0, ask).await;
                    }
                    streams.ping();
                    last_rx = Instant::now();
                }
            }
            _ = ack_tick.tick() => {
                let link = shared.current_link();
                for (path, ack) in link.encode_acks() {
                    let _ = shared.send_raw_on(path, ack).await;
                }
            }
            _ = fec_tick.tick() => {
                let link = shared.current_link();
                for (path, w) in link.flush_fec() {
                    let _ = shared.send_raw_on(path, w).await;
                }
                for (path, w) in link.nack_scan() {
                    let _ = shared.send_raw_on(path, w).await;
                }
            }
        }
    }

    readers.abort_all();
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
    let mut added = Vec::new();
    for path_idx in 1..want {
        let port = ports[path_idx % ports.len()];
        let target = SocketAddr::new(base_ip, port);
        if let Ok(sock) = shared.factory.open_udp(target).await {
            added.push(sock);
        }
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

async fn dial_session(
    cfg: &ClientConfig,
    psk: &[u8; 32],
    obf: Option<&Obfuscator>,
    factory: &dyn UdpSocketFactory,
) -> Result<(Arc<Link>, Arc<UdpSocket>)> {
    let sock = factory.open_udp(cfg.server_addr).await?;
    let init = Initiator::new(*psk, cfg.capabilities())?;
    let hello_raw = init.hello()?;
    let hello_wire = match obf {
        Some(o) => o.wrap(&hello_raw)?,
        None => hello_raw,
    };

    let started = Instant::now();
    let deadline = started + HANDSHAKE_TIMEOUT;
    let mut buf = vec![0u8; 4096];

    let (sess, hs_rtt) = loop {
        sock.send(&hello_wire).await?;
        let wait_until = (Instant::now() + HANDSHAKE_RETRY).min(deadline);
        match tokio::time::timeout_at(wait_until.into(), sock.recv(&mut buf)).await {
            Ok(Ok(n)) => {
                let inner = match obf {
                    Some(o) => match o.unwrap(&buf[..n]) {
                        Ok(w) => w,
                        Err(_) => continue,
                    },
                    None => buf[..n].to_vec(),
                };
                match init.finish(&inner) {
                    Ok(sess) => break (sess, started.elapsed()),
                    Err(Error::VersionMismatch { .. }) => {
                        return Err(init.finish(&inner).err().unwrap());
                    }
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

    let obfs_overhead = if obf.is_some() { OBFS_OVERHEAD } else { 0 };
    let link = Arc::new(Link::new(
        sess,
        Window::default(),
        cfg.effective_max_wire(),
        obfs_overhead,
    )?);
    link.set_handshake_rtt(hs_rtt);
    if cfg.fec {
        link.enable_fec(8, 1, true);
    }

    // Complete in-session ML-KEM-768 upgrade before returning the live link.
    if link.pq_pending() {
        let flight = link.pq_initiate()?;
        for pkt in flight {
            let wire = match obf {
                Some(o) => o.wrap(&pkt)?,
                None => pkt,
            };
            sock.send(&wire).await?;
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
                    let inner = match obf {
                        Some(o) => match o.unwrap(&buf[..n]) {
                            Ok(w) => w,
                            Err(_) => continue,
                        },
                        None => buf[..n].to_vec(),
                    };
                    if let Ok((evs, _, _)) = link.decode_on(&inner) {
                        for ev in evs {
                            if let LinkEvent::Reply(replies) = ev {
                                for r in replies {
                                    let wire = match obf {
                                        Some(o) => o.wrap(&r)?,
                                        None => r,
                                    };
                                    sock.send(&wire).await?;
                                }
                            }
                        }
                    }
                }
                Ok(Err(e)) => return Err(Error::Io(e)),
                Err(_) => {
                    if Instant::now() >= next_tick {
                        for pkt in link.pq_tick() {
                            let wire = match obf {
                                Some(o) => o.wrap(&pkt)?,
                                None => pkt,
                            };
                            sock.send(&wire).await?;
                        }
                        next_tick = Instant::now() + tick_iv;
                    }
                }
            }
        }
    }

    Ok((link, sock))
}
