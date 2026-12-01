//! Bounded HTTP probes for controller requests and URL-test groups.
use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures::StreamExt;
use http_body_util::Empty;
use indexmap::IndexMap;
use parking_lot::Mutex;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use crate::net::address::NetLocation;
use crate::net::client_proxy_chain::ClientChainGroup;
use crate::net::control::catalog::Catalog;
use crate::net::control::runtime::{ControlRuntime, Generation};
use crate::net::resolver::Resolver;

pub(crate) const PROBE_CONCURRENCY: usize = 16;

#[derive(Default)]
struct History {
    history: Vec<Value>,
    alive: bool,
    urls: IndexMap<String, UrlHistory>,
}

struct UrlHistory {
    alive: bool,
    samples: Vec<Value>,
}

#[derive(Default)]
struct FullBudgetAttempts {
    // API batches retain request-wide deadlines and prioritize full-budget attempts.
    configured: IndexMap<String, tokio::time::Instant>,
    unfiltered: IndexMap<String, tokio::time::Instant>,
    filtered: IndexMap<String, tokio::time::Instant>,
}

pub struct ProbeState {
    transports: Mutex<Arc<ProbeTransports>>,
    history: Mutex<HashMap<String, History>>,
    full_budget_attempts: Mutex<HashMap<String, FullBudgetAttempts>>,
}

struct ProbeTransports {
    connectors: Mutex<HashMap<String, Arc<ClientChainGroup>>>,
    resolver: Arc<dyn Resolver>,
    forbidden: Vec<ipnetwork::IpNetwork>,
    network: Option<crate::net::network_tasks::NetworkTasks>,
}

impl ProbeState {
    pub fn url_history(&self, name: &str, url: &str) -> Value {
        self.history
            .lock()
            .get(name)
            .and_then(|history| history.urls.get(url))
            .map(|history| json!(history.samples))
            .unwrap_or_else(|| json!([]))
    }

    pub fn new(resolver: Arc<dyn Resolver>, forbidden: Vec<ipnetwork::IpNetwork>) -> Self {
        Self {
            transports: Mutex::new(Arc::new(ProbeTransports::new(resolver, forbidden))),
            history: Mutex::new(HashMap::new()),
            full_budget_attempts: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn reset_network(
        &self,
        resolver: Arc<dyn Resolver>,
        forbidden: Vec<ipnetwork::IpNetwork>,
    ) {
        let replacement = Arc::new(ProbeTransports::new(resolver, forbidden));
        *self.transports.lock() = replacement;
        self.full_budget_attempts.lock().clear();
    }

    pub fn decorate(&self, name: &str, object: &mut Value) {
        let histories = self.history.lock();
        let Some(history) = histories.get(name) else {
            object["alive"] = json!(true);
            object["history"] = json!([]);
            return;
        };
        object["alive"] = json!(history.alive);
        object["history"] = json!(history.history);
        let mut extra = serde_json::Map::new();
        for (url, history) in &history.urls {
            extra.insert(
                url.clone(),
                json!({"alive":history.alive,"history":history.samples}),
            );
        }
        object["extra"] = Value::Object(extra);
    }

    fn record(&self, name: &str, url: &str, delay: u16, satisfied: bool) {
        let mut histories = self.history.lock();
        let history = histories.entry(name.into()).or_default();
        let sample = json!({"time":chrono::Utc::now().to_rfc3339(),"delay":delay});
        history.alive = delay != 0;
        history.history.push(sample.clone());
        if history.history.len() > 10 {
            history.history.remove(0);
        }
        let mut samples = history
            .urls
            .shift_remove(url)
            .map(|history| history.samples)
            .unwrap_or_default();
        if history.urls.len() >= 8 {
            history.urls.shift_remove_index(0);
        }
        let mut url_sample = sample;
        if !satisfied {
            url_sample["delay"] = json!(0);
        }
        samples.push(url_sample);
        if samples.len() > 10 {
            samples.remove(0);
        }
        history.urls.insert(
            url.into(),
            UrlHistory {
                alive: satisfied,
                samples,
            },
        );
    }

    fn order_members(&self, indices: &mut [usize], members: &[String], query: &ProbeQuery) {
        let attempts = self.full_budget_attempts.lock();
        indices.sort_by_key(|&index| {
            attempts.get(&members[index]).and_then(|attempts| {
                let at = if query.expected.is_empty() {
                    attempts
                        .configured
                        .get(query.url.as_str())
                        .or_else(|| attempts.unfiltered.get(query.url.as_str()))
                } else {
                    attempts.filtered.get(query.url.as_str())
                };
                at.copied()
            })
        });
    }

    fn record_full_budget_attempt(
        &self,
        name: &str,
        query: &ProbeQuery,
        automatic: &crate::net::control::url_test::AutomaticGroups,
    ) {
        let configured = query.expected.is_empty()
            && automatic.0.values().any(|group| {
                group.config.url == query.url.as_str()
                    && group.members.iter().any(|member| member == name)
            });
        let mut attempts = self.full_budget_attempts.lock();
        let attempts = attempts.entry(name.into()).or_default();
        // Configured keys are bounded by the catalog, not arbitrary API URL eviction.
        let urls = if configured {
            &mut attempts.configured
        } else if !query.expected.is_empty() {
            &mut attempts.filtered
        } else {
            &mut attempts.unfiltered
        };
        urls.shift_remove(query.url.as_str());
        if !configured && urls.len() >= 8 {
            urls.shift_remove_index(0);
        }
        urls.insert(query.url.to_string(), tokio::time::Instant::now());
    }
}

impl ProbeTransports {
    fn new(resolver: Arc<dyn Resolver>, forbidden: Vec<ipnetwork::IpNetwork>) -> Self {
        Self {
            connectors: Mutex::new(HashMap::new()),
            resolver,
            forbidden,
            network: crate::net::network_tasks::NetworkTasks::current(),
        }
    }

    fn connector(&self, catalog: &Catalog, name: &str) -> io::Result<Arc<ClientChainGroup>> {
        if let Some(connector) = self.connectors.lock().get(name) {
            return Ok(connector.clone());
        }
        let route = catalog.route(name)?;
        let chain = crate::net::tcp::chain_builder::try_build_client_proxy_chain(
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

pub struct ProbeQuery {
    url: url::Url,
    pub(crate) timeout: Duration,
    expected: Vec<(u16, u16)>,
    unified_delay: bool,
}

impl ProbeQuery {
    /// Desktop latency tests measure a second HEAD on the established tunnel,
    /// excluding proxy and destination TLS setup when keep-alive is supported.
    pub(crate) fn with_unified_delay(mut self) -> Self {
        self.unified_delay = true;
        self
    }

    pub(crate) fn validate_automatic_target(&self) -> io::Result<()> {
        let denied = match self.url.host() {
            Some(url::Host::Ipv4(ip)) => forbidden(ip.into()),
            Some(url::Host::Ipv6(ip)) => forbidden(ip.into()),
            _ => false,
        };
        if denied {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "url-test URL is denied by probe destination policy",
            ));
        }
        Ok(())
    }

    pub fn parse(query: &HashMap<String, String>, _group: bool) -> io::Result<Self> {
        let bad = || io::Error::new(io::ErrorKind::InvalidInput, "invalid delay test query");
        let raw = query.get("url").ok_or_else(bad)?;
        if raw.len() > 2048 {
            return Err(bad());
        }
        let url = url::Url::parse(raw).map_err(|_| bad())?;
        if !matches!(url.scheme(), "http" | "https")
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
        {
            return Err(bad());
        }
        let timeout: u64 = query
            .get("timeout")
            .ok_or_else(bad)?
            .parse()
            .map_err(|_| bad())?;
        if timeout == 0 || timeout > 60_000 {
            return Err(bad());
        }
        let mut expected = Vec::new();
        if let Some(value) = query
            .get("expected")
            .filter(|value| !value.trim().is_empty() && value.trim() != "*")
        {
            for part in value.split([',', '/']) {
                let (start, end) = part.split_once('-').unwrap_or((part, part));
                let start: u16 = start.trim().parse().map_err(|_| bad())?;
                let end: u16 = end.trim().parse().map_err(|_| bad())?;
                if start > end {
                    return Err(bad());
                }
                expected.push((start, end));
            }
        }
        Ok(Self {
            url,
            timeout: Duration::from_millis(timeout),
            expected,
            unified_delay: false,
        })
    }
}

pub async fn probe(
    runtime: &ControlRuntime,
    generation: &Generation,
    name: &str,
    query: &ProbeQuery,
) -> io::Result<u16> {
    if runtime
        .activating
        .load(std::sync::atomic::Ordering::Acquire)
    {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "generation is activating",
        ));
    }
    let epoch = runtime.with_probe_generation(generation.id, || runtime.probe_epoch())?;
    let _permit = runtime
        .probes
        .try_acquire()
        .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "probe limit reached"))?;
    probe_until(
        runtime,
        generation,
        name,
        query,
        tokio::time::Instant::now() + query.timeout,
        &epoch,
        ProbeKind::Request { queued: false },
    )
    .await
}

/// Measure an outbound without listeners, routing changes or a running core.
pub async fn probe_outbound(
    configs: Vec<crate::net::config::Config>,
    name: &str,
    url: &str,
    timeout_ms: u64,
) -> io::Result<u16> {
    static PROBES: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(PROBE_CONCURRENCY);
    let query = ProbeQuery::parse(
        &HashMap::from([
            ("url".into(), url.into()),
            ("timeout".into(), timeout_ms.to_string()),
        ]),
        false,
    )?
    .with_unified_delay();
    let network = crate::net::network_tasks::NetworkLifetime::default();
    let result = network
        .scope(tokio::time::timeout(query.timeout, async {
            let _permit = PROBES.acquire().await.map_err(io::Error::other)?;
            let validated = crate::net::config::compile_configs(configs).await?;
            let catalog = validated.catalog.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "missing probe outbound catalog",
                )
            })?;
            let mut dns = crate::net::dns::build_dns_registry_with_limits(
                validated.dns_groups,
                validated.global_limits,
            )
            .await?;
            let transports =
                ProbeTransports::new(dns.get_or_create_default(), dns.forbidden_ranges().to_vec());
            let (delay, _) = request_with_transports(
                &transports,
                &catalog,
                name,
                &query,
                crate::net::rustls_config_util::create_dns_client_config,
            )
            .await?;
            Ok(delay)
        }))
        .await;
    network.cancel();
    network.wait().await;
    result.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "delay test timed out"))?
}

pub async fn probe_group(
    runtime: &ControlRuntime,
    generation: &Generation,
    members: &[String],
    query: &ProbeQuery,
) -> io::Result<serde_json::Map<String, Value>> {
    let epoch = runtime
        .with_probe_generation(generation.id, || runtime.probe_epoch())
        .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "group probes unavailable"))?;
    let deadline = tokio::time::Instant::now() + query.timeout;
    let mut indices: Vec<_> = (0..members.len()).collect();
    generation
        .probes
        .order_members(&mut indices, members, query);
    let mut results =
        futures::stream::iter(indices.into_iter().enumerate().map(|(ordinal, member)| {
            let name = members[member].clone();
            let epoch = &epoch;
            async move {
                let activating = || {
                    runtime
                        .activating
                        .load(std::sync::atomic::Ordering::Acquire)
                };
                if activating() || tokio::time::Instant::now() >= deadline {
                    return (name, None);
                }
                let permit = tokio::select! {
                    biased;
                    _ = epoch.cancelled() => return (name, None),
                    _ = runtime.shutdown.cancelled() => return (name, None),
                    permit = acquire_probe(runtime, deadline) => permit,
                };
                let Ok((_permit, waited)) = permit else {
                    return (name, None);
                };
                if activating() || tokio::time::Instant::now() >= deadline {
                    return (name, None);
                }
                let result = probe_until(
                    runtime,
                    generation,
                    &name,
                    query,
                    deadline,
                    epoch,
                    ProbeKind::Request {
                        queued: waited || ordinal >= PROBE_CONCURRENCY,
                    },
                )
                .await;
                (name, Some(result))
            }
        }))
        .buffer_unordered(PROBE_CONCURRENCY);
    let mut started = false;
    let mut successes = serde_json::Map::new();
    while let Some((name, result)) = results.next().await {
        let Some(result) = result else {
            continue;
        };
        started = true;
        if let Ok(delay) = result {
            successes.insert(name, json!(delay));
        }
    }
    if !successes.is_empty() {
        Ok(successes)
    } else if started {
        Err(io::Error::new(io::ErrorKind::TimedOut, "Timeout"))
    } else {
        Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "group probes unavailable",
        ))
    }
}

async fn acquire_probe(
    runtime: &ControlRuntime,
    deadline: tokio::time::Instant,
) -> io::Result<(tokio::sync::SemaphorePermit<'_>, bool)> {
    if let Ok(permit) = runtime.probes.try_acquire() {
        return Ok((permit, false));
    }
    let permit = tokio::time::timeout_at(deadline, runtime.probes.acquire())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Timeout"))?
        .map_err(|_| io::Error::new(io::ErrorKind::Interrupted, "probes stopped"))?;
    Ok((permit, true))
}

fn generation_changed() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "probe generation changed")
}

fn with_probe_epoch<T>(
    runtime: &ControlRuntime,
    generation: &Generation,
    epoch: &CancellationToken,
    apply: impl FnOnce() -> T,
) -> io::Result<T> {
    runtime.with_probe_generation(generation.id, || {
        if epoch.is_cancelled() {
            return Err(generation_changed());
        }
        Ok(apply())
    })?
}

enum ProbeKind<'a> {
    Request { queued: bool },
    Automatic(&'a super::url_test::AutomaticGroup),
}

async fn probe_until(
    runtime: &ControlRuntime,
    generation: &Generation,
    name: &str,
    query: &ProbeQuery,
    deadline: tokio::time::Instant,
    epoch: &CancellationToken,
    kind: ProbeKind<'_>,
) -> io::Result<u16> {
    with_probe_epoch(runtime, generation, epoch, || {
        if matches!(kind, ProbeKind::Request { queued: false }) {
            generation.probes.record_full_budget_attempt(
                name,
                query,
                &generation.catalog.selection.automatic,
            );
        }
    })?;
    let probe_request =
        crate::net::control::url_test::BACKGROUND.scope((), request(generation, name, query));
    let tickets = match kind {
        ProbeKind::Request { .. } => generation
            .catalog
            .selection
            .automatic
            .tickets(name, query.url.as_str()),
        ProbeKind::Automatic(group) => vec![(group, group.revision())],
    };
    let result = tokio::select! {
        biased;
        _ = runtime.shutdown.cancelled() => {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "controller stopped"));
        }
        _ = epoch.cancelled() => {
            return Err(generation_changed());
        }
        result = tokio::time::timeout_at(deadline, probe_request) => {
            match result {
                Ok(result) => result,
                // Queue time shortened this attempt's budget; expiry is not evidence of remote failure.
                Err(_) if matches!(kind, ProbeKind::Request { queued: true }) => {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "Timeout"));
                }
                Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "Timeout")),
            }
        }
    };
    let (delay, satisfied) = result.as_ref().copied().unwrap_or((0, false));
    with_probe_epoch(runtime, generation, epoch, || {
        if let Err(error) = &result
            && local_failure(error)
        {
            return;
        }
        generation
            .probes
            .record(name, query.url.as_str(), delay, satisfied);
        if query.expected.is_empty() {
            for (group, revision) in tickets {
                group.record_if_current(name, revision, (satisfied && delay != 0).then_some(delay));
            }
        }
    })?;
    result.map(|(delay, _)| delay)
}

pub(crate) fn local_failure(error: &io::Error) -> bool {
    if crate::net::resources::is_exhausted(error) {
        return true;
    }
    let mut error: &(dyn std::error::Error + 'static) = error;
    loop {
        if error.is::<ProbePolicyDenied>()
            || error.is::<crate::net::dns::SyntheticDnsAnswer>()
            || error.is::<super::catalog::RouteCapacity>()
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
struct ProbePolicyDenied;

impl std::fmt::Display for ProbePolicyDenied {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("probe destination is not allowed")
    }
}

impl std::error::Error for ProbePolicyDenied {}

pub(crate) async fn run_automatic(
    runtime: std::sync::Weak<ControlRuntime>,
    generation: Arc<Generation>,
    epoch: CancellationToken,
) {
    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let groups: Vec<_> = generation
        .catalog
        .nodes
        .keys()
        .filter_map(|name| generation.catalog.selection.automatic.0.get(name))
        .collect();
    let mut rounds = futures::stream::FuturesUnordered::new();
    let mut checking = vec![false; groups.len()];
    loop {
        let Some(runtime) = runtime.upgrade() else {
            return;
        };
        tokio::select! {
            biased;
            _ = runtime.shutdown.cancelled() => return,
            _ = epoch.cancelled() => return,
            Some(index) = rounds.next(), if !rounds.is_empty() => {
                checking[index] = false;
                continue;
            }
            _ = ticker.tick() => {}
        }
        if runtime.with_probe_generation(generation.id, || ()).is_err() {
            return;
        }
        let now = tokio::time::Instant::now();
        for (index, group) in groups.iter().enumerate() {
            if checking[index] {
                continue;
            }
            let Some(members) = group.due_members(now) else {
                continue;
            };
            checking[index] = true;
            let runtime = runtime.clone();
            let generation = &generation;
            let epoch = &epoch;
            let round = AutomaticRound {
                group,
                completed: false,
            };
            rounds.push(async move {
                run_automatic_round(round, &runtime, generation, members, epoch).await;
                index
            });
        }
    }
}

struct AutomaticRound<'a> {
    group: &'a crate::net::control::url_test::AutomaticGroup,
    completed: bool,
}

impl Drop for AutomaticRound<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.group.cancel_check();
        }
    }
}

async fn run_automatic_round(
    mut round: AutomaticRound<'_>,
    runtime: &ControlRuntime,
    generation: &Generation,
    members: std::ops::Range<usize>,
    epoch: &CancellationToken,
) {
    let group = round.group;
    let query = ProbeQuery {
        url: url::Url::parse(&group.config.url).expect("validated url-test URL"),
        timeout: Duration::from_millis(group.config.timeout),
        expected: Vec::new(),
        unified_delay: false,
    };
    let mut probes = futures::stream::iter(members)
        .map(|index| {
            let query = &query;
            async move {
                let permit = tokio::select! {
                    biased;
                    _ = runtime.shutdown.cancelled() => return,
                    _ = epoch.cancelled() => return,
                    permit = runtime.probes.acquire() => permit,
                };
                let Ok(_permit) = permit else {
                    return;
                };
                let _ = probe_until(
                    runtime,
                    generation,
                    &group.members[index],
                    query,
                    tokio::time::Instant::now() + query.timeout,
                    epoch,
                    ProbeKind::Automatic(group),
                )
                .await;
            }
        })
        .buffer_unordered(PROBE_CONCURRENCY);
    while probes.next().await.is_some() {}
    round.completed = with_probe_epoch(runtime, generation, epoch, || ()).is_ok();
}

pub(crate) async fn request(
    generation: &Generation,
    name: &str,
    query: &ProbeQuery,
) -> io::Result<(u16, bool)> {
    request_with_tls_config(
        generation,
        name,
        query,
        crate::net::rustls_config_util::create_dns_client_config,
    )
    .await
}

async fn request_with_tls_config(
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

async fn request_with_transports(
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
    let stream: Box<dyn crate::net::async_stream::AsyncStream> = if query.url.scheme() == "https" {
        let server =
            rustls::pki_types::ServerName::try_from(host.to_owned()).map_err(io::Error::other)?;
        let connection = rustls::ClientConnection::new(Arc::new(tls_config()), server)
            .map_err(io::Error::other)?;
        Box::new(
            crate::net::crypto::CryptoTlsStream::handshake(
                setup.client_stream,
                crate::net::crypto::TlsConnection::new(connection),
                crate::net::crypto::TlsReadMode::Stream,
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
struct ProbeResolver {
    inner: Arc<dyn Resolver>,
    target: NetLocation,
    forbidden_ranges: Vec<ipnetwork::IpNetwork>,
    denied: fn(IpAddr) -> bool,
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
            crate::net::address::Address::from(host)?,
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

    fn resolve_location(&self, location: &NetLocation) -> crate::net::resolver::ResolveFuture {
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

fn forbidden(ip: IpAddr) -> bool {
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

#[cfg(test)]
mod tests;
