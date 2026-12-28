//! Native pure-Rust Tsubasa outbound connector (`ProxyConnector`).

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use aerobox_tsubasa::{
    ClientConfig as ProtoClientConfig, LookMode, ObfsMode, TsubasaClient, TsubasaStream,
    UdpSocketFactory, derive_psk,
};
use async_trait::async_trait;
use log::debug;
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::{OnceCell, watch};
use tokio_util::task::AbortOnDropHandle;

use crate::address::{Address, NetLocation, ResolvedLocation};
use crate::async_stream::{
    AsyncFlushMessage, AsyncMessageStream, AsyncPing, AsyncReadMessage, AsyncShutdownMessage,
    AsyncStream, AsyncWriteMessage,
};
use crate::config::{
    ClientConfig, ClientProxyConfig, ResolvedClientConfig, ResolvedClientProxyConfig, Transport,
    client::{TsubasaClientConfig, TsubasaLookMode, TsubasaObfsMode},
};
use crate::tcp::carrier_dialer::{CarrierDialer, RouteKey};
use crate::tcp::proxy_connector::ProxyConnector;
use crate::tcp::tcp_handler::TcpClientSetupResult;

const SETUP_TIMEOUT: Duration = Duration::from_secs(15);

pub(crate) fn validate(config: &ClientConfig, first: bool) -> io::Result<()> {
    let ClientProxyConfig::Tsubasa(settings) = &config.protocol else {
        return Ok(());
    };
    if !first
        || config.transport != Transport::Udp
        || config.tcp_settings.is_some()
        || config.quic_settings.is_some()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Tsubasa clients require transport: udp at hop 0 without TCP or QUIC settings",
        ));
    }
    settings.validate()
}

pub(crate) fn validate_resolved(config: &ResolvedClientConfig, first: bool) -> io::Result<()> {
    let ResolvedClientProxyConfig::Tsubasa(settings) = &config.protocol else {
        return Ok(());
    };
    if !first
        || config.transport != Transport::Udp
        || config.tcp_settings.is_some()
        || config.quic_settings.is_some()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Tsubasa clients require transport: udp at hop 0 without TCP or QUIC settings",
        ));
    }
    settings.validate()
}

#[derive(Clone, Debug)]
struct Failure(Arc<io::Error>);

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for Failure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.0.as_ref())
    }
}

impl Failure {
    fn from(error: io::Error) -> Self {
        Self(Arc::new(error))
    }

    fn error(&self) -> io::Error {
        io::Error::new(self.0.kind(), self.clone())
    }
}

type Outcome = Option<Result<Arc<Session>, Failure>>;

struct DriverCleanupGuard {
    client: TsubasaClient,
    slots: Weak<Mutex<HashMap<RouteKey, Slot>>>,
    key: RouteKey,
}

impl Drop for DriverCleanupGuard {
    fn drop(&mut self) {
        self.client.close();
        if let Some(slots) = self.slots.upgrade() {
            let mut guard = slots.lock();
            let is_dead = guard.get(&self.key).is_some_and(|slot| {
                matches!(&*slot.result.borrow(), Some(Ok(session)) if session.client.is_closed())
            });
            if is_dead {
                guard.remove(&self.key);
            }
        }
    }
}

struct Session {
    client: TsubasaClient,
    _driver: AbortOnDropHandle<()>,
}

struct Slot {
    result: watch::Receiver<Outcome>,
    task: AbortOnDropHandle<()>,
}

#[derive(Default)]
struct Pool {
    slots: Arc<Mutex<HashMap<RouteKey, Slot>>>,
}

impl Pool {
    async fn get(
        &self,
        dialer: Arc<dyn CarrierDialer>,
        config: &TsubasaClientConfig,
        psk_cell: &Arc<OnceCell<[u8; 32]>>,
    ) -> io::Result<Arc<Session>> {
        let mut receiver = {
            let mut slots = self.slots.lock();
            slots.retain(|_, slot| match &*slot.result.borrow() {
                Some(Ok(session)) => !session.client.is_closed(),
                Some(Err(_)) => false,
                None => !slot.task.is_finished(),
            });
            slots
                .entry(dialer.route_key().clone())
                .or_insert_with(|| self.spawn_slot(dialer, config.clone(), Arc::clone(psk_cell)))
                .result
                .clone()
        };
        loop {
            let outcome = receiver.borrow_and_update().clone();
            if let Some(result) = outcome {
                return result.map_err(|error| error.error());
            }
            receiver.changed().await.map_err(|_| {
                io::Error::new(io::ErrorKind::ConnectionAborted, "Tsubasa session retired")
            })?;
        }
    }

    fn spawn_slot(
        &self,
        dialer: Arc<dyn CarrierDialer>,
        config: TsubasaClientConfig,
        psk_cell: Arc<OnceCell<[u8; 32]>>,
    ) -> Slot {
        let (sender, result) = watch::channel(None);
        let slots = Arc::downgrade(&self.slots);
        let key = dialer.route_key().clone();
        let task = crate::network_tasks::spawn(async move {
            let connect_res = async {
                let psk = *psk_cell
                    .get_or_try_init(|| async {
                        let password = config.password.clone();
                        tokio::task::spawn_blocking(move || derive_psk(password.as_bytes()))
                            .await
                            .map_err(io::Error::other)
                    })
                    .await?;

                let (initial_socket, server_addr) = dialer.open_udp_socket(None).await?;
                let obfs_mode = match config.obfs_mode {
                    TsubasaObfsMode::Plain => ObfsMode::Plain,
                    TsubasaObfsMode::Tls => ObfsMode::Tls,
                };
                let look = match config.look {
                    TsubasaLookMode::None => LookMode::None,
                    TsubasaLookMode::Quic => LookMode::Quic,
                };
                let also_addrs: Vec<SocketAddr> = config
                    .also
                    .iter()
                    .filter_map(|raw| {
                        let t = raw.trim();
                        if let Ok(addr) = t.parse::<SocketAddr>() {
                            (addr.port() != 0).then_some(addr)
                        } else {
                            t.parse::<std::net::IpAddr>()
                                .ok()
                                .map(|ip| SocketAddr::new(ip, 0))
                        }
                    })
                    .collect();
                let proto_cfg = ProtoClientConfig {
                    server_addr,
                    also_addrs,
                    password: String::new(),
                    psk: Some(psk),
                    obfs: config.obfs,
                    obfs_mode,
                    look,
                    sni: config.sni.clone().unwrap_or_default(),
                    fec: config.fec,
                    paths: config.paths,
                    pq: config.pq,
                    hop_secs: config.hop_secs,
                    max_rate: 0,
                    max_wire: 0,
                };

                let factory = Arc::new(DialerUdpSocketFactory::new(
                    dialer,
                    server_addr,
                    initial_socket,
                ));
                tokio::time::timeout(SETUP_TIMEOUT, TsubasaClient::connect(proto_cfg, factory))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "Tsubasa handshake timed out")
                    })?
                    .map_err(io::Error::other)
            }
            .await;

            let (client, driver) = match connect_res {
                Ok(pair) => pair,
                Err(err) => {
                    let _ = sender.send(Some(Err(Failure::from(err))));
                    return;
                }
            };

            let cleanup_guard = DriverCleanupGuard {
                client: client.clone(),
                slots,
                key,
            };
            let driver_handle = AbortOnDropHandle::new(crate::network_tasks::spawn(async move {
                // Always mark the client closed and evict the slot, even if
                // `NetworkLifetime::cancel()` aborts this task mid-await.
                let _cleanup = cleanup_guard;
                driver.run().await;
            }));

            let session = Arc::new(Session {
                client,
                _driver: driver_handle,
            });
            let _ = sender.send(Some(Ok(session)));
        });
        Slot {
            result,
            task: AbortOnDropHandle::new(task),
        }
    }
}

struct DialerUdpSocketFactory {
    dialer: Arc<dyn CarrierDialer>,
    primary_addr: SocketAddr,
    initial: Mutex<Option<Arc<UdpSocket>>>,
}

impl DialerUdpSocketFactory {
    fn new(
        dialer: Arc<dyn CarrierDialer>,
        primary_addr: SocketAddr,
        initial: Arc<UdpSocket>,
    ) -> Self {
        Self {
            dialer,
            primary_addr,
            initial: Mutex::new(Some(initial)),
        }
    }
}

impl UdpSocketFactory for DialerUdpSocketFactory {
    fn open_udp<'a>(
        &'a self,
        target: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = io::Result<Arc<UdpSocket>>> + Send + 'a>> {
        if target == self.primary_addr
            && let Some(sock) = self.initial.lock().take()
        {
            return Box::pin(async move { Ok(sock) });
        }
        Box::pin(async move {
            let loc = NetLocation::from_ip_addr(target.ip(), target.port()).into();
            let (sock, _) = self.dialer.open_udp_socket(Some(loc)).await?;
            Ok(sock)
        })
    }
}

pub(crate) struct Client {
    location: NetLocation,
    config: TsubasaClientConfig,
    psk: Arc<OnceCell<[u8; 32]>>,
    sessions: Pool,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TsubasaClient")
            .field("location", &self.location)
            .finish_non_exhaustive()
    }
}

impl Client {
    pub fn new(config: ResolvedClientConfig) -> io::Result<Self> {
        validate_resolved(&config, true)?;
        let ResolvedClientProxyConfig::Tsubasa(settings) = config.protocol else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a Tsubasa client",
            ));
        };
        Ok(Self {
            location: config.address,
            config: settings,
            psk: Arc::new(OnceCell::new()),
            sessions: Pool::default(),
        })
    }
}

fn format_target(loc: &NetLocation) -> String {
    match loc.address() {
        Address::Ipv6(ip) => format!("[{ip}]:{}", loc.port()),
        Address::Ipv4(ip) => format!("{ip}:{}", loc.port()),
        Address::Hostname(host) => format!("{host}:{}", loc.port()),
    }
}

#[async_trait]
impl ProxyConnector for Client {
    fn proxy_location(&self) -> &NetLocation {
        &self.location
    }

    fn supports_udp(&self) -> bool {
        self.config.udp_enabled
    }

    fn needs_carrier_dialer(&self) -> bool {
        true
    }

    async fn connect_tcp_with_dialer(
        &self,
        dialer: Arc<dyn CarrierDialer>,
        target: &ResolvedLocation,
    ) -> io::Result<TcpClientSetupResult> {
        let session = self.sessions.get(dialer, &self.config, &self.psk).await?;
        let dest = format_target(target.location());
        let stream = session
            .client
            .open_tcp(&dest)
            .map_err(|err| io::Error::new(io::ErrorKind::ConnectionAborted, err))?;
        Ok(TcpClientSetupResult {
            client_stream: Box::new(TsubasaTcpStream {
                stream,
                _session: session,
            }),
            early_data: None,
        })
    }

    async fn connect_udp_with_dialer(
        &self,
        dialer: Arc<dyn CarrierDialer>,
        target: ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        if !self.supports_udp() {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "UDP disabled"));
        }
        let session = self.sessions.get(dialer, &self.config, &self.psk).await?;
        let dest = format_target(target.location());
        let stream = session
            .client
            .open_udp(&dest)
            .map_err(|err| io::Error::new(io::ErrorKind::ConnectionAborted, err))?;
        Ok(Box::new(TsubasaUdpStream {
            stream,
            _session: session,
            closed: false,
        }))
    }

    async fn setup_tcp_stream(
        &self,
        _: Box<dyn AsyncStream>,
        _: &ResolvedLocation,
    ) -> io::Result<TcpClientSetupResult> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Tsubasa requires a carrier dialer",
        ))
    }

    async fn setup_udp_bidirectional(
        &self,
        _: Box<dyn AsyncStream>,
        _: ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Tsubasa requires a carrier dialer",
        ))
    }
}

struct TsubasaTcpStream {
    stream: TsubasaStream,
    _session: Arc<Session>,
}

impl AsyncRead for TsubasaTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for TsubasaTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl AsyncPing for TsubasaTcpStream {
    fn supports_ping(&self) -> bool {
        false
    }

    fn poll_write_ping(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl AsyncStream for TsubasaTcpStream {}

struct TsubasaUdpStream {
    stream: TsubasaStream,
    _session: Arc<Session>,
    closed: bool,
}

impl AsyncReadMessage for TsubasaUdpStream {
    fn read_message_eof_on_empty(&self) -> bool {
        false
    }

    fn poll_read_message(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "Tsubasa UDP association closed",
            )));
        }
        match self.stream.poll_recv_datagram(cx, buf) {
            Poll::Ready(Ok(true)) => Poll::Ready(Ok(())),
            Poll::Ready(Ok(false)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "Tsubasa UDP association closed",
            ))),
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWriteMessage for TsubasaUdpStream {
    fn poll_write_message(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<()>> {
        if self.closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        match self.stream.send_datagram(buf) {
            Ok(()) => Poll::Ready(Ok(())),
            Err(aerobox_tsubasa::Error::DatagramTooLarge) => {
                debug!(
                    "dropping oversized Tsubasa UDP datagram ({} > {})",
                    buf.len(),
                    self.stream.max_datagram()
                );
                Poll::Ready(Ok(()))
            }
            Err(err) => Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, err))),
        }
    }
}

impl AsyncFlushMessage for TsubasaUdpStream {
    fn poll_flush_message(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncShutdownMessage for TsubasaUdpStream {
    fn poll_shutdown_message(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.closed = true;
        self.stream.close_write();
        Poll::Ready(Ok(()))
    }
}

impl AsyncPing for TsubasaUdpStream {
    fn supports_ping(&self) -> bool {
        false
    }

    fn poll_write_ping(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl AsyncMessageStream for TsubasaUdpStream {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ResolvedClientHop;
    use crate::option_util::OneOrSome;
    use crate::resolver::NativeResolver;
    use crate::tcp::chain_builder::try_build_client_proxy_chain;
    use aerobox_tsubasa::{DefaultOutboundDialer, ServerConfig, ServerUser, TsubasaServer};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn tsubasa_client_chain_relays_tcp_and_udp_end_to_end() {
        let tcp_echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp_echo.local_addr().unwrap();
        let tcp_task = tokio::spawn(async move {
            let (mut conn, _) = tcp_echo.accept().await.unwrap();
            let mut buf = Vec::new();
            conn.read_to_end(&mut buf).await.unwrap();
            conn.write_all(&buf).await.unwrap();
            conn.shutdown().await.unwrap();
        });

        let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp_echo.local_addr().unwrap();
        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let (n, peer) = udp_echo.recv_from(&mut buf).await.unwrap();
            udp_echo.send_to(&buf[..n], peer).await.unwrap();
        });

        let psk = derive_psk(b"shoes-tsubasa-test");
        let server_cfg = ServerConfig {
            listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            users: vec![ServerUser {
                name: "test".into(),
                password: String::new(),
                psk: Some(psk),
            }],
            look_site: None,
            fec: true,
            pq: true,
            max_rate: 0,
            max_wire: 0,
        };
        let server = TsubasaServer::bind(server_cfg, Arc::new(DefaultOutboundDialer))
            .await
            .unwrap();
        let server_addr = server.local_addrs()[0];
        let server_task = tokio::spawn(async move { server.run().await });

        let config: ResolvedClientConfig =
            crate::config::test_support::from_json(serde_json::json!({
                "address": server_addr.to_string(),
                "protocol": {
                    "type": "tsubasa",
                    "password": "shoes-tsubasa-test",
                    "obfs": true,
                    "obfs_mode": "tls",
                    "fec": true,
                    "paths": 2,
                    "pq": true
                }
            }))
            .unwrap();
        let resolver: Arc<dyn crate::resolver::Resolver> = Arc::new(NativeResolver::new());
        let chain = try_build_client_proxy_chain(
            OneOrSome::One(ResolvedClientHop::Single(config)),
            resolver.clone(),
        )
        .unwrap();

        tokio::time::timeout(Duration::from_secs(15), async {
            let mut stream = chain
                .connect_tcp(
                    NetLocation::from_ip_addr(tcp_addr.ip(), tcp_addr.port()).into(),
                    &resolver,
                )
                .await
                .unwrap()
                .client_stream;
            let payload = vec![0xA5u8; 16 * 1024];
            stream.write_all(&payload).await.unwrap();
            stream.shutdown().await.unwrap();
            let mut got = Vec::new();
            stream.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, payload);

            let mut dg = chain
                .connect_udp_bidirectional(
                    &resolver,
                    NetLocation::from_ip_addr(udp_addr.ip(), udp_addr.port()).into(),
                )
                .await
                .unwrap();
            let msg = b"hello tsubasa android udp";
            futures::future::poll_fn(|cx| Pin::new(&mut *dg).poll_write_message(cx, msg))
                .await
                .unwrap();
            let mut rbuf = [0u8; 256];
            let mut read_buf = ReadBuf::new(&mut rbuf);
            futures::future::poll_fn(|cx| Pin::new(&mut *dg).poll_read_message(cx, &mut read_buf))
                .await
                .unwrap();
            assert_eq!(read_buf.filled(), msg);
        })
        .await
        .unwrap();

        server_task.abort();
        tcp_task.abort();
        udp_task.abort();
    }
}
