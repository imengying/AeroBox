//! SocketConnectorImpl - Implementation of SocketConnector trait.
//!
//! Handles TCP and QUIC transports with bind_interface support.
//! Created from the socket-related fields of any ResolvedClientConfig.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::task::{Context, Poll};

use async_trait::async_trait;
use futures::stream::{FuturesUnordered, StreamExt};
use log::{debug, error};
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;

use crate::address::{NetLocation, ResolvedLocation};
use crate::config::{ClientQuicConfig, ResolvedClientConfig, Transport, quic_client::Obfuscation};
use crate::network::resolver::{Resolver, resolve_addresses, resolve_location};
use crate::network::socket_util::{
    new_tcp_socket_on_network, new_udp_socket, new_udp_socket_on_network,
};
use crate::runtime::thread_util::get_num_threads;
use crate::transport::async_stream::{AsyncMessageStream, AsyncStream};
use crate::transport::quic_endpoint::QuicEndpoint;
use crate::transport::quic_stream::QuicStream;
use crate::transport::rustls_config_util::TlsClientParams;

use super::socket_connector::SocketConnector;

mod config;
mod early;
mod naive;
mod quic;
mod udp;
use udp::UnconnectedUdpSocket;

const MAX_QUIC_ENDPOINTS: usize = 32;
const TCP_FALLBACK_DELAY: std::time::Duration = std::time::Duration::from_millis(250);
const TCP_ATTEMPT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
const MAX_TCP_ATTEMPTS: usize = 2;

fn interleave_tcp_addresses(addresses: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let Some(first) = addresses.first() else {
        return addresses;
    };
    let prefer_ipv6 = first.is_ipv6();
    let (preferred, alternate): (Vec<_>, Vec<_>) = addresses
        .into_iter()
        .partition(|address| address.is_ipv6() == prefer_ipv6);
    let mut alternate = alternate.into_iter();
    let mut ordered = Vec::with_capacity(preferred.len() + alternate.len());
    for address in preferred {
        ordered.push(address);
        if let Some(address) = alternate.next() {
            ordered.push(address);
        }
    }
    ordered.extend(alternate);
    ordered
}

pub(crate) async fn connect_tcp_candidates<T, F>(
    addresses: Vec<SocketAddr>,
    connect: impl FnMut(SocketAddr) -> std::io::Result<F>,
) -> std::io::Result<T>
where
    F: std::future::Future<Output = std::io::Result<T>>,
{
    connect_tcp_candidates_bounded(addresses, None, connect).await
}

pub(crate) async fn connect_tcp_candidates_bounded<T, F>(
    addresses: Vec<SocketAddr>,
    extra_attempts: Option<&tokio::sync::Semaphore>,
    mut connect: impl FnMut(SocketAddr) -> std::io::Result<F>,
) -> std::io::Result<T>
where
    F: std::future::Future<Output = std::io::Result<T>>,
{
    if addresses.len() == 1 {
        return connect(addresses[0])?.await;
    }

    let mut candidates = interleave_tcp_addresses(addresses).into_iter().enumerate();
    let mut fork_permit = None;
    let mut attempts = FuturesUnordered::new();
    let mut next_launch = tokio::time::Instant::now();
    let mut last_error: Option<(usize, std::io::Error)> = None;

    while candidates.len() != 0 || !attempts.is_empty() {
        let has_active = !attempts.is_empty();
        tokio::select! {
            biased;
            Some((index, address, result)) = attempts.next(), if has_active => {
                match result {
                    Ok(stream) => {
                        drop(attempts);
                        return Ok(stream);
                    }
                    Err(error) => {
                        // Either completed branch ends the two-attempt fork, freeing its permit.
                        fork_permit.take();
                        debug!("TCP connect to {address} failed: {error}");
                        if last_error.as_ref().is_none_or(|(previous, _)| index > *previous) {
                            last_error = Some((index, error));
                        }
                        next_launch = tokio::time::Instant::now();
                    }
                }
            }
            permit = async {
                tokio::time::sleep_until(next_launch).await;
                if has_active
                    && let Some(budget) = extra_attempts
                {
                    return budget.acquire().await.map(Some).map_err(std::io::Error::other);
                }
                Ok(None)
            },
                if candidates.len() != 0 && attempts.len() < MAX_TCP_ATTEMPTS =>
            {
                fork_permit = permit?;
                let (index, address) = candidates.next().unwrap();
                // Socket creation, binding and protection still fail closed.
                let attempt = connect(address)?;
                attempts.push(async move {
                    let result = tokio::time::timeout(TCP_ATTEMPT_TIMEOUT, attempt)
                        .await
                        .unwrap_or_else(|_| Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut, format!("TCP connect to {address} timed out"),
                        )));
                    (index, address, result)
                });
                next_launch = tokio::time::Instant::now() + TCP_FALLBACK_DELAY;
            }
        }
    }
    Err(last_error
        .map(|(_, error)| error)
        .unwrap_or_else(|| std::io::Error::other("no resolved addresses succeeded")))
}

#[derive(Debug)]
enum TransportConfig {
    Tcp { no_delay: bool },
    Quic(Box<QuicTransport>),
}

#[derive(Debug)]
struct QuicTransport {
    handshake_timeout: std::time::Duration,
    sni_hostname: Option<String>,
    ech: Option<QuicEch>,
    endpoints: QuicEndpoints,
}

#[derive(Debug)]
enum QuicEndpoints {
    Fixed {
        endpoints: Vec<Arc<QuicEndpoint>>,
        next: AtomicU8,
    },
    Hopping(HoppingEndpoint),
    Network(NetworkQuicEndpoints),
    Naive(naive::Endpoints),
}

impl QuicEndpoints {
    fn open(
        &self,
        connector: &SocketConnectorImpl,
        address: SocketAddr,
    ) -> std::io::Result<Arc<QuicEndpoint>> {
        match self {
            Self::Naive(naive) => connector
                .network
                .udp(|binding| naive.open(address, connector.bind_interface.clone(), binding)),
            Self::Hopping(hopping) => connector.network.udp(|binding| {
                hopping.open(address, connector.bind_interface.clone(), binding.cloned())
            }),
            Self::Network(endpoints) => connector
                .network
                .udp(|binding| endpoints.open(address, binding.unwrap())),
            Self::Fixed { endpoints, next } => {
                let index = next.fetch_add(1, Ordering::Relaxed) as usize % endpoints.len();
                Ok(endpoints[index].clone())
            }
        }
    }
}

#[derive(Clone, Debug)]
struct QuicEch {
    policy: Arc<crate::transport::ech::Policy>,
    base: Arc<rustls::ClientConfig>,
    transport: Arc<quinn::TransportConfig>,
}
impl QuicEch {
    fn client_config(
        &self,
        prepared: &crate::transport::ech::Prepared,
    ) -> std::io::Result<quinn::ClientConfig> {
        let crypto = quinn::crypto::rustls::QuicClientConfig::with_initial(
            prepared.config.clone(),
            aerobox_crypto::TLS13_AES_128_GCM_SHA256
                .quic_suite()
                .unwrap(),
        )
        .map_err(std::io::Error::other)?;
        let mut config = quinn::ClientConfig::new(Arc::new(crypto));
        config.transport_config(self.transport.clone());
        Ok(config)
    }
}

#[derive(Debug)]
struct HoppingEndpoint {
    settings: crate::config::quic_client::HoppingConfig,
    obfs: Option<Obfuscation>,
    config: quinn::ClientConfig,
    memory_bytes: usize,
    socket_buffer: usize,
    dial_options: crate::network::dial_options::DialOptions,
}

#[derive(Debug)]
struct NetworkQuicEndpoints {
    config: quinn::ClientConfig,
    obfs: Option<Obfuscation>,
    memory_bytes: usize,
    socket_buffer: usize,
    dial_options: crate::network::dial_options::DialOptions,
    cache: parking_lot::Mutex<NetworkEndpointCache>,
}

#[derive(Debug, Default)]
struct NetworkEndpointCache {
    snapshot: Option<crate::network::network_dial::NetworkKey>,
    entries: Vec<(
        crate::network::network_dial::NetworkKey,
        bool,
        Arc<QuicEndpoint>,
    )>,
}
impl NetworkEndpointCache {
    fn lookup(
        &mut self,
        key: crate::network::network_dial::NetworkKey,
        ipv6: bool,
    ) -> std::io::Result<Option<Arc<QuicEndpoint>>> {
        if self.snapshot.is_some_and(|old| !old.same_snapshot(key)) {
            if key.is_older_than(self.snapshot.unwrap()) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotConnected,
                    "QUIC physical-network snapshot has expired",
                ));
            }
            for (_, _, endpoint) in self.entries.drain(..) {
                endpoint.close(0_u32.into(), b"physical network changed");
            }
        }
        self.snapshot = Some(key);
        if let Some(index) = self
            .entries
            .iter()
            .position(|(candidate, family, _)| *candidate == key && *family == ipv6)
        {
            let entry = self.entries.remove(index);
            let endpoint = entry.2.clone();
            self.entries.push(entry);
            return Ok(Some(endpoint));
        }
        Ok(None)
    }
}
impl NetworkQuicEndpoints {
    fn open(
        &self,
        address: SocketAddr,
        binding: &crate::network::network_dial::NetworkBinding,
    ) -> std::io::Result<Arc<QuicEndpoint>> {
        let key = binding.key();
        if let Some(endpoint) = self.cache.lock().lookup(key, address.is_ipv6())? {
            return Ok(endpoint);
        }
        let socket =
            new_udp_socket_on_network(address.is_ipv6(), None, Some(binding))?.into_std()?;
        let socket = wrap_quic_socket(
            socket,
            self.socket_buffer,
            self.obfs.as_ref(),
            &self.dial_options,
        )?;
        let mut endpoint =
            QuicEndpoint::with_abstract_socket(None, socket, self.memory_bytes, None)?;
        endpoint.set_default_client_config(self.config.clone());
        let endpoint = Arc::new(endpoint);
        let mut cache = self.cache.lock();
        if let Some(existing) = cache.lookup(key, address.is_ipv6())? {
            return Ok(existing);
        }
        if cache.entries.len() == MAX_QUIC_ENDPOINTS {
            // Active carriers retain their own endpoint Arc when an idle cache
            // entry is evicted. Network retirement explicitly closes all flows.
            cache.entries.remove(0);
        }
        cache
            .entries
            .push((key, address.is_ipv6(), endpoint.clone()));
        Ok(endpoint)
    }
}

impl HoppingEndpoint {
    fn open(
        &self,
        address: SocketAddr,
        bind_interface: Option<String>,
        network: Option<crate::network::network_dial::NetworkBinding>,
    ) -> std::io::Result<Arc<QuicEndpoint>> {
        let obfs = self.obfs.clone();
        let socket_buffer = self.socket_buffer;
        let dial_options = self.dial_options.clone();
        let factory = Arc::new(move || {
            let socket = new_udp_socket_on_network(
                address.is_ipv6(),
                bind_interface.clone(),
                network.as_ref(),
            )?
            .into_std()?;
            wrap_quic_socket(socket, socket_buffer, obfs.as_ref(), &dial_options)
        });
        let socket = crate::transport::quic_client::hop::HoppingSocket::new(
            factory,
            address,
            &self.settings,
        )?;
        let mut endpoint =
            QuicEndpoint::with_abstract_socket(None, socket, self.memory_bytes, None)?;
        endpoint.set_default_client_config(self.config.clone());
        Ok(Arc::new(endpoint))
    }
}

fn wrap_quic_socket(
    socket: std::net::UdpSocket,
    buffer_size: usize,
    obfs: Option<&Obfuscation>,
    options: &crate::network::dial_options::DialOptions,
) -> std::io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
    crate::network::socket_util::set_udp_socket_buffers(
        socket2::SockRef::from(&socket),
        buffer_size,
    );
    let socket = options.wrap_quic_socket(socket)?;
    crate::transport::quic_client::obfs::wrap(socket, obfs)
}

/// Implementation of SocketConnector for TCP and QUIC transports.
///
/// Created from the socket-related fields of any ResolvedClientConfig:
/// - `bind_interface`
/// - `transport`
/// - `tcp_settings`
/// - `quic_settings`
#[derive(Debug)]
pub struct SocketConnectorImpl {
    network: crate::network::network_dial::NetworkPolicy,
    bind_interface: Option<String>,
    transport: TransportConfig,
    dial_options: crate::network::dial_options::DialOptions,
    direct_resolver: Option<crate::config::dns::DomainResolverConfig>,
    fast_open_write_first: bool,
}

impl SocketConnectorImpl {
    /// Create a simple TCP SocketConnector for direct connections.
    ///
    /// Used when only TCP is needed (no QUIC).
    #[cfg(test)]
    pub fn new_tcp(bind_interface: Option<String>, no_delay: bool) -> Self {
        Self {
            network: crate::network::network_dial::NetworkPolicy::new(&Default::default()),
            bind_interface,
            transport: TransportConfig::Tcp { no_delay },
            dial_options: Default::default(),
            direct_resolver: None,
            fast_open_write_first: false,
        }
    }

    fn resolver(&self, resolver: &Arc<dyn Resolver>) -> std::io::Result<Arc<dyn Resolver>> {
        self.direct_resolver
            .as_ref()
            .map(|config| crate::network::dns::routing::endpoint_resolver(resolver, config))
            .transpose()
            .map(|selected| selected.unwrap_or_else(|| resolver.clone()))
    }
}

#[async_trait]
impl SocketConnector for SocketConnectorImpl {
    async fn connect_quic(
        &self,
        resolver: &Arc<dyn Resolver>,
        address: &ResolvedLocation,
    ) -> std::io::Result<super::carrier_dialer::QuicCarrier> {
        self.dial_options
            .connect(self.connect_quic_candidates(resolver, address, async |carrier| Ok(carrier)))
            .await
    }

    async fn connect_quic_early(
        &self,
        resolver: &Arc<dyn Resolver>,
        address: &ResolvedLocation,
    ) -> std::io::Result<super::carrier_dialer::PendingQuicCarrier> {
        let deadline = tokio::time::Instant::now() + self.dial_options.timeout();
        tokio::time::timeout_at(
            deadline,
            self.connect_quic_early_candidates(resolver, address, deadline),
        )
        .await
        .map_err(std::io::Error::from)?
    }

    async fn connect(
        &self,
        resolver: &Arc<dyn Resolver>,
        address: &ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncStream>> {
        let connect_deadline = tokio::time::Instant::now() + self.dial_options.timeout();
        self.dial_options
            .connect(async {
                let resolver = self.resolver(resolver)?;
                match &self.transport {
                    TransportConfig::Tcp { no_delay } => {
                        let target_addrs = match address.resolved_addr() {
                            Some(r) => vec![r],
                            None => resolve_addresses(&resolver, address.location()).await?,
                        };
                        for addr in &target_addrs {
                            crate::network::socket_policy::check_outbound_address(addr.ip())?;
                        }

                        let defer_first_write =
                            self.fast_open_write_first && target_addrs.len() == 1;
                        let no_delay = *no_delay;
                        let options = self.dial_options.clone();
                        let bind_interface = self.bind_interface.clone();
                        self.network
                            .tcp(connect_deadline, move |network| {
                                let target_addrs = target_addrs.clone();
                                let options = options.clone();
                                let bind_interface = bind_interface.clone();
                                async move {
                                    connect_tcp_candidates(target_addrs, |address| {
                                        let socket = new_tcp_socket_on_network(
                                            bind_interface.clone(),
                                            address.is_ipv6(),
                                            &options,
                                            network.as_ref(),
                                        )?;
                                        let options = options.clone();
                                        Ok(async move {
                                            let stream = socket.connect(address).await?;
                                            if no_delay && let Err(e) = stream.set_nodelay(true) {
                                                error!("Failed to set TCP no-delay: {e}");
                                            }
                                            #[cfg(any(target_os = "linux", target_os = "android"))]
                                            if options.tcp_fast_open {
                                                let mut stream =
                                                    super::fast_open::FastOpenStream::new(
                                                        stream,
                                                        connect_deadline,
                                                    )?;
                                                if !defer_first_write {
                                                    stream.establish_without_data().await?;
                                                }
                                                return Ok(Box::new(stream) as Box<dyn AsyncStream>);
                                            }
                                            #[cfg(not(any(
                                                target_os = "linux",
                                                target_os = "android"
                                            )))]
                                            let _ = (defer_first_write, options, connect_deadline);
                                            Ok(Box::new(stream) as Box<dyn AsyncStream>)
                                        })
                                    })
                                    .await
                                }
                            })
                            .await
                    }
                    TransportConfig::Quic(_) => {
                        self.connect_quic_candidates(&resolver, address, async |carrier| {
                            let (send, recv) = carrier
                                .connection
                                .open_bi()
                                .await
                                .map_err(std::io::Error::other)?;
                            Ok(Box::new(QuicStream::from(send, recv)) as Box<dyn AsyncStream>)
                        })
                        .await
                    }
                }
            })
            .await
    }

    async fn connect_udp_bidirectional(
        &self,
        resolver: &Arc<dyn Resolver>,
        mut target: ResolvedLocation,
    ) -> std::io::Result<Box<dyn crate::transport::async_stream::AsyncMessageStream>> {
        debug!(
            "[SocketConnector] connect_udp_bidirectional called, target: {}",
            target.location()
        );

        self.dial_options
            .connect(async {
                let resolver = self.resolver(resolver)?;
                let remote_addr = resolve_location(&mut target, &resolver).await?;
                crate::network::socket_policy::check_outbound_address(remote_addr.ip())?;
                let client_socket = self.network.udp(|network| {
                    new_udp_socket_on_network(
                        remote_addr.is_ipv6(),
                        self.bind_interface.clone(),
                        network,
                    )
                })?;
                self.dial_options.apply_udp(
                    socket2::SockRef::from(&client_socket),
                    remote_addr.is_ipv6(),
                )?;

                // Don't use connect() - wrap in UnconnectedUdpSocket instead.
                // A connected UDP socket filters incoming packets by source address,
                // which breaks when bind_interface causes packets to arrive from
                // a different source than the target address.
                Ok(
                    Box::new(UnconnectedUdpSocket::new(client_socket, remote_addr))
                        as Box<dyn AsyncMessageStream>,
                )
            })
            .await
    }

    fn bind_interface(&self) -> Option<&str> {
        self.bind_interface.as_deref()
    }

    async fn connect_proxy_datagram(
        &self,
        resolver: &Arc<dyn Resolver>,
        mut target: ResolvedLocation,
    ) -> std::io::Result<Box<dyn crate::transport::async_stream::AsyncMessageStream>> {
        self.dial_options
            .connect(async {
                let resolver = self.resolver(resolver)?;
                let address = resolve_location(&mut target, &resolver).await?;
                crate::network::socket_policy::check_outbound_address(address.ip())?;
                let socket = self.network.udp(|network| {
                    new_udp_socket_on_network(
                        address.is_ipv6(),
                        self.bind_interface.clone(),
                        network,
                    )
                })?;
                self.dial_options
                    .apply_udp(socket2::SockRef::from(&socket), address.is_ipv6())?;
                socket.connect(address).await?;
                Ok(Box::new(socket) as Box<dyn AsyncMessageStream>)
            })
            .await
    }

    async fn connect_raw_udp(
        &self,
        resolver: &Arc<dyn Resolver>,
        mut target: ResolvedLocation,
    ) -> std::io::Result<(Arc<UdpSocket>, SocketAddr)> {
        self.dial_options
            .connect(async {
                let resolver = self.resolver(resolver)?;
                let address = resolve_location(&mut target, &resolver).await?;
                crate::network::socket_policy::check_outbound_address(address.ip())?;
                let socket = self.network.udp(|network| {
                    new_udp_socket_on_network(
                        address.is_ipv6(),
                        self.bind_interface.clone(),
                        network,
                    )
                })?;
                self.dial_options
                    .apply_udp(socket2::SockRef::from(&socket), address.is_ipv6())?;
                socket.connect(address).await?;
                Ok((Arc::new(socket), address))
            })
            .await
    }
}

/// A UDP socket wrapper that tracks the destination and uses send_to/recv_from.
/// Unlike a connected UDP socket, this accepts incoming packets from any source.
#[cfg(test)]
mod network_tests;

#[cfg(test)]
mod early_tests;

#[cfg(test)]
mod tests;
