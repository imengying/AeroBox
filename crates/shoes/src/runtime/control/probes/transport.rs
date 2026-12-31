//! Probe connector cache, HTTP/1.1 HEAD request execution, local-failure classification,
//! and SSRF destination-policy resolver wrapper.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use http_body_util::Empty;
use parking_lot::Mutex;

use crate::address::NetLocation;
use crate::network::client_proxy_chain::ClientChainGroup;
use crate::network::resolver::Resolver;
use crate::runtime::control::catalog::Catalog;
use crate::runtime::control::runtime::Generation;

use super::ProbeQuery;

pub(super) struct ProbeTransports {
    pub(super) connectors: Mutex<HashMap<String, Arc<ClientChainGroup>>>,
    pub(super) resolver: Arc<dyn Resolver>,
    pub(super) forbidden: Vec<ipnetwork::IpNetwork>,
    pub(super) network: Option<crate::runtime::network_tasks::NetworkTasks>,
}

impl ProbeTransports {
    pub(super) fn new(resolver: Arc<dyn Resolver>, forbidden: Vec<ipnetwork::IpNetwork>) -> Self {
        Self {
            connectors: Mutex::new(HashMap::new()),
            resolver,
            forbidden,
            network: crate::runtime::network_tasks::NetworkTasks::current(),
        }
    }

    pub(super) fn connector(
        &self,
        catalog: &Catalog,
        name: &str,
    ) -> io::Result<Arc<ClientChainGroup>> {
        if let Some(connector) = self.connectors.lock().get(name) {
            return Ok(connector.clone());
        }
        let route = catalog.route(name)?;
        let chain = crate::transport::tcp::chain_builder::try_build_client_proxy_chain(
            route.hops,
            self.resolver.clone(),
        )?;
        let connector = Arc::new(ClientChainGroup::new(vec![chain]));
        Ok(self
            .connectors
            .lock()
            .entry(name.into())
            .or_insert(connector)
            .clone())
    }
}

pub(crate) fn local_failure(error: &io::Error) -> bool {
    if crate::runtime::resources::is_exhausted(error) {
        return true;
    }
    let mut error: &(dyn std::error::Error + 'static) = error;
    loop {
        if error.is::<ProbePolicyDenied>()
            || error.is::<crate::network::dns::SyntheticDnsAnswer>()
            || error.is::<crate::runtime::control::catalog::RouteCapacity>()
        {
            return true;
        }
        let source = if let Some(error) = error.downcast_ref::<io::Error>() {
            if local_io_failure(error) {
                return true;
            }
            // io::Error::source can skip the wrapped error itself.
            error.get_ref().map(|inner| inner as &dyn std::error::Error)
        } else if let Some(error) = error.downcast_ref::<h2::Error>() {
            return error.get_io().is_some_and(local_failure);
        } else {
            error.source()
        };
        let Some(source) = source else { return false };
        error = source;
    }
}

fn local_io_failure(error: &io::Error) -> bool {
    #[cfg(unix)]
    if error.raw_os_error().is_some_and(|code| {
        matches!(
            code,
            libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM
        )
    }) {
        return true;
    }
    // Protocol handlers can use these same kinds for remote rejections.
    if error.raw_os_error().is_some()
        && matches!(
            error.kind(),
            io::ErrorKind::PermissionDenied | io::ErrorKind::InvalidInput | io::ErrorKind::NotFound
        )
    {
        return true;
    }
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock
            | io::ErrorKind::Unsupported
            | io::ErrorKind::Interrupted
            | io::ErrorKind::AddrInUse
            | io::ErrorKind::AddrNotAvailable
            | io::ErrorKind::OutOfMemory
            | io::ErrorKind::ResourceBusy
    )
}

#[derive(Debug)]
pub(super) struct ProbePolicyDenied;

impl std::fmt::Display for ProbePolicyDenied {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("probe destination is not allowed")
    }
}

impl std::error::Error for ProbePolicyDenied {}

pub(crate) async fn request(
    generation: &Generation,
    name: &str,
    query: &ProbeQuery,
) -> io::Result<(u16, bool)> {
    request_with_tls_config(
        generation,
        name,
        query,
        crate::transport::rustls_config_util::create_dns_client_config,
    )
    .await
}

pub(super) async fn request_with_tls_config(
    generation: &Generation,
    name: &str,
    query: &ProbeQuery,
    tls_config: impl FnOnce() -> rustls::ClientConfig,
) -> io::Result<(u16, bool)> {
    let transports = generation.probes.transports.lock().clone();
    let request =
        request_with_transports(&transports, &generation.catalog, name, query, tls_config);
    match &transports.network {
        Some(network) => tokio::select! {
            biased;
            _ = network.cancelled.cancelled() => Err(io::Error::new(io::ErrorKind::Interrupted, "probe network retired")),
            result = network.scope(request) => result,
        },
        None => request.await,
    }
}

pub(super) async fn request_with_transports(
    transports: &ProbeTransports,
    catalog: &Catalog,
    name: &str,
    query: &ProbeQuery,
    tls_config: impl FnOnce() -> rustls::ClientConfig,
) -> io::Result<(u16, bool)> {
    let resolver =
        ProbeResolver::for_query(transports.resolver.clone(), &transports.forbidden, query)?;
    let chain = transports.connector(catalog, name)?;
    let started = Instant::now();
    let host = query
        .url
        .host_str()
        .unwrap()
        .trim_start_matches('[')
        .trim_end_matches(']');
    let target = resolver.target.clone();
    let resolver: Arc<dyn Resolver> = Arc::new(resolver);
    let setup = chain.connect_tcp(target.into(), &resolver).await?;
    if setup
        .early_data
        .as_ref()
        .is_some_and(|bytes| !bytes.is_empty())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsolicited probe data",
        ));
    }
    let stream: Box<dyn crate::transport::async_stream::AsyncStream> =
        if query.url.scheme() == "https" {
            let server = rustls::pki_types::ServerName::try_from(host.to_owned())
                .map_err(io::Error::other)?;
            let connection = rustls::ClientConnection::new(Arc::new(tls_config()), server)
                .map_err(io::Error::other)?;
            Box::new(
                crate::transport::crypto::CryptoTlsStream::handshake(
                    setup.client_stream,
                    crate::transport::crypto::TlsConnection::new(connection),
                    crate::transport::crypto::TlsReadMode::Stream,
                    &[],
                )
                .await?,
            )
        } else {
            setup.client_stream
        };
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
            .await
            .map_err(io::Error::other)?;
    let path = &query.url[url::Position::BeforePath..url::Position::AfterQuery];
    let authority = &query.url[url::Position::BeforeHost..url::Position::AfterPort];
    let request = |close| {
        let mut request = hyper::Request::builder()
            .method("HEAD")
            .uri(if path.is_empty() { "/" } else { path })
            .header("Host", authority);
        if close {
            request = request.header("Connection", "close");
        }
        request
            .body(Empty::<Bytes>::new())
            .map_err(io::Error::other)
    };
    let exchange = async {
        let response = sender
            .send_request(request(!query.unified_delay)?)
            .await
            .map_err(io::Error::other)?;
        let first = (started.elapsed(), response.status().as_u16());
        let closes = response
            .headers()
            .get_all(hyper::header::CONNECTION)
            .iter()
            .any(|value| {
                value.to_str().is_ok_and(|value| {
                    value
                        .split(',')
                        .any(|token| token.trim().eq_ignore_ascii_case("close"))
                })
            });
        let reusable =
            query.unified_delay && !closes && response.version() == hyper::Version::HTTP_11;
        drop(response);
        if reusable && sender.ready().await.is_ok() {
            let round_trip = Instant::now();
            if let Ok(response) = sender.send_request(request(true)?).await {
                return Ok::<_, io::Error>((round_trip.elapsed(), response.status().as_u16()));
            }
        }
        // A server may close after its first valid HEAD. Preserve that actual
        // cold measurement rather than redialing or inventing a lower value.
        Ok(first)
    };
    // Drive both requests inline: cancellation drops the same connection and
    // the enclosing probe deadline still bounds setup plus both exchanges.
    tokio::pin!(exchange);
    let (elapsed, status) = tokio::select! {
        biased;
        result = &mut exchange => result,
        _ = connection => exchange.await,
    }?;
    let satisfied = query.expected.is_empty()
        || query
            .expected
            .iter()
            .any(|(start, end)| (*start..=*end).contains(&status));
    Ok((
        elapsed.as_millis().clamp(1, u16::MAX as u128) as u16,
        satisfied,
    ))
}

#[derive(Debug, Clone)]
pub(super) struct ProbeResolver {
    pub(super) inner: Arc<dyn Resolver>,
    pub(super) target: NetLocation,
    pub(super) forbidden_ranges: Vec<ipnetwork::IpNetwork>,
    pub(super) denied: fn(IpAddr) -> bool,
}

impl ProbeResolver {
    fn for_query(
        inner: Arc<dyn Resolver>,
        forbidden_ranges: &[ipnetwork::IpNetwork],
        query: &ProbeQuery,
    ) -> io::Result<Self> {
        let host = query
            .url
            .host_str()
            .unwrap()
            .trim_start_matches('[')
            .trim_end_matches(']');
        let target = NetLocation::new(
            crate::address::Address::from(host)?,
            query.url.port_or_known_default().unwrap(),
        );
        let resolver = Self {
            inner,
            target,
            forbidden_ranges: forbidden_ranges.to_vec(),
            denied: forbidden,
        };
        if let Some(address) = resolver.target.to_socket_addr_nonblocking() {
            resolver.check(&[address])?;
        }
        Ok(resolver)
    }

    fn check(&self, addresses: &[std::net::SocketAddr]) -> io::Result<()> {
        if addresses.is_empty()
            || addresses.iter().any(|address| {
                (self.denied)(address.ip())
                    || self
                        .forbidden_ranges
                        .iter()
                        .any(|range| range.contains(address.ip().to_canonical()))
            })
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                ProbePolicyDenied,
            ));
        }
        Ok(())
    }
}

impl Resolver for ProbeResolver {
    fn named(&self, name: &str) -> Option<Arc<dyn Resolver>> {
        // A node's endpoint resolver must survive the probe wrapper while
        // retaining the same target policy if the requested names coincide.
        self.inner.named(name).map(|inner| {
            Arc::new(Self {
                inner,
                ..self.clone()
            }) as Arc<dyn Resolver>
        })
    }
    fn resolve_location(&self, location: &NetLocation) -> crate::network::resolver::ResolveFuture {
        let resolve = self.inner.resolve_location(location);
        if location != &self.target {
            return resolve;
        }
        let policy = self.clone();
        Box::pin(async move {
            let addresses = resolve.await?;
            policy.check(&addresses)?;
            Ok(addresses)
        })
    }
}

pub(super) fn forbidden(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_broadcast()
                || matches!(ip.octets(), [198, 18 | 19, _, _])
        }
        IpAddr::V6(ip) => {
            ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_unicast_link_local()
        }
    }
}
