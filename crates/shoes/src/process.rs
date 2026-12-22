use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use notify::RecommendedWatcher;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::address::NetLocation;
use crate::config::ResolvedConfig;
use crate::config::{self, BindLocation, Config, ValidatedConfigs};
use crate::dns::{self, DnsRegistry};
use crate::option_util::OneOrSome;
use crate::resources;
use crate::tcp::tcp_server::TcpListeners;

use crate::rule_updater::CacheLease;

mod requests;

#[cfg(any(test, feature = "network-fixtures"))]
#[path = "process/fixture.rs"]
mod fixture;
#[cfg(any(test, feature = "network-fixtures"))]
pub(crate) use fixture::run_fixture;

const RELOAD_DEBOUNCE: Duration = Duration::from_secs(5);

type DiscoverDependencies<'a> = dyn FnMut(&[PathBuf], &[PathBuf], Option<&Path>) + Send + 'a;

async fn validate_configs(
    paths: &[String],
    configs: Vec<Config>,
    discovered: &mut DiscoverDependencies<'_>,
) -> io::Result<ValidatedConfigs> {
    load_candidate(paths, configs, discovered, false, None, &mut None, &[])
        .await
        .map(|(validated, _, _)| validated)
}

async fn load_candidate(
    paths: &[String],
    mut configs: Vec<Config>,
    discovered: &mut DiscoverDependencies<'_>,
    for_runtime: bool,
    previous_servers: Option<&PreparedServers>,
    cache_lease: &mut Option<std::sync::Arc<CacheLease>>,
    retained_ranges: &[ipnetwork::IpNetwork],
) -> io::Result<(
    ValidatedConfigs,
    Vec<Config>,
    crate::rule_set::MemorySources,
)> {
    async {
        let expected_cache_dir =
            previous_servers.map(|previous| &previous.validated.rule_cache_dir);
        let cache_dir = crate::rule_set::cache_directory(&configs)?;
        let persistent_cache = cache_dir.is_some();
        let mut dependencies = crate::rule_set::dependencies(&mut configs)?;
        let mut recovery_dependencies = config::pem_candidate_dependencies(&mut configs)?;
        dependencies.extend(config::pem_reload_dependencies(&mut configs)?);
        recovery_dependencies.retain(|path| !dependencies.contains(path));
        discovered(
            &dependencies,
            &recovery_dependencies,
            expected_cache_dir.unwrap_or(&cache_dir).as_deref(),
        );
        let config_files: Vec<_> = paths.iter().map(PathBuf::from).collect();
        crate::rule_set::validate_remote_paths(&mut configs, &config_files)?;
        if let Some(expected) = expected_cache_dir
            && &cache_dir != expected
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "changing rule_cache_dir requires a restart",
            ));
        }
        if for_runtime
            && cache_lease.is_none()
            && let Some(directory) = cache_dir
        {
            *cache_lease = Some(std::sync::Arc::new(
                tokio::task::spawn_blocking(move || {
                    crate::rule_updater::create_cache_directory(&directory)?;
                    crate::rule_updater::cache_lease(&directory)
                })
                .await
                .map_err(io::Error::other)??,
            ));
        }
        let (mut configs, _) = config::convert_cert_paths(configs).await?;
        let mut memory = crate::rule_set::MemorySources::new();
        if !for_runtime
            && !persistent_cache
            && let Some(previous) = previous_servers
        {
            // Offline validation reuses immutable downloaded rules and never
            // attempts bootstrap, transport setup or network fetches.
            memory = previous.remote_rules.memory.clone();
        }
        if for_runtime {
            (configs, memory) = crate::rule_updater::bootstrap(
                configs,
                retained_ranges,
                previous_servers
                    .map(|previous| previous.remote_rules.memory.clone())
                    .unwrap_or_default(),
                cache_lease.clone(),
            )
            .await?;
        }
        let snapshot = if memory.is_empty() {
            Vec::new()
        } else {
            configs.clone()
        };
        let mut validated = config::compile_configs_with_memory(
            configs,
            (for_runtime || (!persistent_cache && previous_servers.is_some()))
                .then(|| memory.clone()),
        )
        .await?;
        validated.reload_files = dependencies;
        tokio::task::spawn_blocking(move || {
            if validated.catalog.is_some() {
                crate::control::validation::validate_resources(&validated)?;
            }
            Ok((validated, snapshot, memory))
        })
        .await
        .map_err(io::Error::other)?
    }
    .await
    .map_err(|error: io::Error| {
        io::Error::new(
            error.kind(),
            format!("Could not validate config files {paths:?}: {error}"),
        )
    })
}

struct PreparedServers {
    ntp: crate::ntp::Prepared,
    #[cfg(all(feature = "tun", target_os = "linux"))]
    managed: Option<std::sync::Arc<crate::desktop::Ingress>>,
    cache_lease: Option<std::sync::Arc<CacheLease>>,
    remote_rules: crate::rule_updater::Refresh,
    generation: Option<std::sync::Arc<crate::control::runtime::Generation>>,
    certificates: crate::certificates::Registry,
    validated: ValidatedConfigs,
    dns: DnsRegistry,
    tcp: TcpListeners,

    #[cfg(feature = "tun")]
    tun_fds: std::collections::HashMap<std::os::fd::RawFd, std::sync::Arc<std::os::fd::OwnedFd>>,
}

#[cfg(test)]
async fn prepare(paths: &[String], previous: Option<&DnsRegistry>) -> io::Result<PreparedServers> {
    prepare_tracking(
        paths,
        config::load_config_files(paths).await?,
        previous,
        None,
        &mut |_, _, _| {},
        &mut None,
        &crate::desktop::NetworkSession::default().topology(),
    )
    .await
}

async fn build_runtime_dns(
    validated: &ValidatedConfigs,
    previous: Option<&DnsRegistry>,
) -> io::Result<DnsRegistry> {
    let endpoints: Vec<_> = config::tun_endpoint_ips(&validated.configs).collect();
    dns::build_dns_registry_for_runtime(
        validated.dns_groups.clone(),
        validated.global_limits,
        previous,
        &endpoints,
        config::protects_tun_endpoints(&validated.configs),
    )
    .await
}

async fn prepare_tracking(
    paths: &[String],
    configs: Vec<Config>,
    previous: Option<&DnsRegistry>,
    previous_servers: Option<&PreparedServers>,
    discovered: &mut DiscoverDependencies<'_>,
    control: &mut Option<crate::control::runtime::ControlService>,
    network: &crate::desktop::NetworkTopology,
) -> io::Result<PreparedServers> {
    prepare_tracking_mode(
        paths,
        configs,
        previous,
        previous_servers,
        discovered,
        control,
        network,
        false,
    )
    .await
}

async fn prepare_tracking_mode(
    paths: &[String],
    configs: Vec<Config>,
    previous: Option<&DnsRegistry>,
    previous_servers: Option<&PreparedServers>,
    discovered: &mut DiscoverDependencies<'_>,
    control: &mut Option<crate::control::runtime::ControlService>,
    network: &crate::desktop::NetworkTopology,
    track_connections: bool,
) -> io::Result<PreparedServers> {
    let mut cache_lease = previous_servers.and_then(|previous| previous.cache_lease.clone());
    let (mut validated, snapshot, memory) = load_candidate(
        paths,
        configs,
        discovered,
        true,
        previous_servers,
        &mut cache_lease,
        previous.map_or(&[], DnsRegistry::forbidden_ranges),
    )
    .await?;
    network.validate(&validated.configs)?;
    for config in &mut validated.configs {
        if let ResolvedConfig::TunServer(tun) = config
            && tun.auto_route
            && tun.dns_hijack.is_none()
        {
            tun.dns_hijack = Some(true);
        }
    }
    if control.is_none() && (track_connections || validated.catalog.is_some()) {
        if previous.is_some()
            && (!validated.control.listeners.is_empty()
                || validated.control.cache_file_path.is_some())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "enabling controller or cache_file_path requires a restart",
            ));
        }
        *control = Some(crate::control::runtime::ControlService::new(
            validated.control.clone(),
        )?);
    }
    let control_generation = match control {
        Some(control) => {
            let (id, mut rules) = control.runtime.prepare(&mut validated).await?;
            if track_connections {
                rules = crate::control::rules::attach(
                    &mut validated,
                    id,
                    Some(control.runtime.flows.clone()),
                )?;
            }
            Some((id, rules))
        }
        None => None,
    };
    if let Some(previous) = previous {
        validated
            .validate_network_endpoints(previous.forbidden_ranges())
            .map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("{error}; guard retained from the running configuration until restart"),
                )
            })?;
    }

    for config in &mut validated.configs {
        let ResolvedConfig::Server(server) = config else {
            continue;
        };
        let BindLocation::Address(addresses) = &server.bind_location else {
            continue;
        };
        let addresses = addresses.clone();
        let resolved = tokio::task::spawn_blocking(move || {
            let mut resolved = Vec::new();
            for address in addresses.iter() {
                let socket_addrs = address.to_socket_addrs()?;
                // NetLocation has no scope ID; retain scoped literals in their original form.
                if socket_addrs.iter().any(
                    |addr| matches!(addr, std::net::SocketAddr::V6(addr) if addr.scope_id() != 0),
                ) {
                    resolved.push(address.clone());
                    continue;
                }
                for socket_addr in socket_addrs {
                    resolved.push(
                        NetLocation::from_ip_addr(socket_addr.ip(), socket_addr.port()).into(),
                    );
                }
            }
            Ok::<_, io::Error>(resolved)
        })
        .await
        .map_err(io::Error::other)??;
        if resolved.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "listener address resolved to no addresses",
            ));
        }
        server.bind_location = BindLocation::Address(OneOrSome::Some(resolved));
    }
    validated.refresh_catalog()?;
    dns::check_interception(&validated.configs, &validated.dns_groups).await?;
    let mut dns = build_runtime_dns(&validated, previous)
        .await
        .map_err(|error| {
            let live = resources::limits().quic_memory_bytes;
            let candidate = validated.global_limits.quic_memory_bytes;
            if live == candidate {
                error
            } else {
                io::Error::new(error.kind(), format!(
                    "{error}; DNS preparation uses the live QUIC cap {live:?}, not the candidate cap {candidate:?}"
                ))
            }
        })?;
    let certificates = match previous_servers {
        Some(previous) => {
            crate::certificates::Registry::prepare_with_retiring(
                &mut validated,
                Some(&previous.certificates),
                &previous.validated.configs,
            )
            .await?
        }
        None => crate::certificates::Registry::prepare(&mut validated, None).await?,
    };
    let generation = if let (Some((id, rules)), Some(catalog)) =
        (control_generation, validated.catalog.take())
    {
        let leaf_udp_support = crate::clash_api::dto::leaf_udp_support(&catalog)?;
        let generation = std::sync::Arc::new(crate::control::runtime::Generation {
            id,
            catalog,
            rules,
            leaf_udp_support,
            probes: crate::control::probes::ProbeState::new(
                dns.get_or_create_default(),
                dns.forbidden_ranges().to_vec(),
            ),
        });
        crate::clash_api::json_bytes(&crate::clash_api::dto::proxies(&generation))?;
        Some(generation)
    } else {
        None
    };
    #[cfg(feature = "tun")]
    let tun_fds = validated
        .configs
        .iter()
        .filter_map(|config| {
            let ResolvedConfig::TunServer(tun) = config else {
                return None;
            };
            let fd = tun.device_fd?;
            Some((fd, previous_servers?.tun_fds.get(&fd)?.clone()))
        })
        .collect();
    Ok(PreparedServers {
        ntp: crate::ntp::Prepared::new(
            validated.ntp.clone(),
            previous_servers.map(|previous| &previous.ntp),
        ),
        #[cfg(all(feature = "tun", target_os = "linux"))]
        managed: network.ingress(),
        cache_lease: cache_lease.clone(),
        remote_rules: crate::rule_updater::Refresh::new(
            snapshot,
            &validated.remote_rules,
            memory,
            previous_servers.map(|servers| &servers.remote_rules),
            cache_lease,
        )?,
        generation,
        certificates,
        validated,
        dns,
        tcp: TcpListeners::default(),
        #[cfg(feature = "tun")]
        tun_fds,
    })
}

#[derive(Default)]
struct RunningServers {
    ntp: Option<crate::ntp::Running>,
    listeners: Vec<JoinHandle<()>>,
    #[cfg(feature = "tun")]
    tun: Vec<JoinHandle<io::Result<()>>>,
    reporter: Option<resources::ResourceReporter>,
    dns_snapshots: Option<dns::DnsSnapshotTask>,
    quic_retirements: crate::listener_tasks::QuicRetirements,
}

impl RunningServers {
    async fn pause_network(
        &mut self,
        prepared: &mut PreparedServers,
        control: Option<&crate::control::runtime::ControlService>,
        lifetime: &crate::network_tasks::NetworkTasks,
    ) -> io::Result<()> {
        if let (Some(control), Some(generation)) = (control, &prepared.generation) {
            control.runtime.begin_activation(generation).await?;
        }

        lifetime.cancel();
        self.stop().await;
        lifetime.wait().await;
        prepared.tcp.defer_admission();
        prepared.dns.retire_network();
        self.quic_retirements.wait().await
    }

    async fn refresh_network(
        &mut self,
        prepared: &mut PreparedServers,
        network: &crate::desktop::NetworkSession,
    ) -> io::Result<()> {
        // Rejected activation may have published candidate limits and clock.
        self.configure_runtime(prepared).await?;
        network.refresh_bootstrap()?;
        prepared.dns = build_runtime_dns(&prepared.validated, Some(&prepared.dns)).await?;

        if let Some(generation) = &prepared.generation {
            generation.probes.reset_network(
                prepared.dns.get_or_create_default(),
                prepared.dns.forbidden_ranges().to_vec(),
            );
            generation.catalog.selection.automatic.choices_changed();
        }
        Ok(())
    }

    async fn shutdown_network(
        &mut self,
        registries: &[&PreparedServers],
        network: &mut crate::desktop::NetworkSession,
    ) -> io::Result<()> {
        if let Some(ntp) = &mut self.ntp {
            ntp.stop().await;
        }
        let network_result = network.deactivate().await;
        let worker_result = self.shutdown(registries).await;
        match (network_result, worker_result) {
            (Ok(()), result) => result,
            (Err(error), result) => Err(io::Error::other(format!(
                "network cleanup failed: {error}; worker cleanup: {result:?}"
            ))),
        }
    }
    async fn tun_failure(&mut self) -> io::Error {
        #[cfg(feature = "tun")]
        if !self.tun.is_empty() {
            let (result, index, _) = futures::future::select_all(self.tun.iter_mut()).await;
            drop(self.tun.swap_remove(index));
            return match result {
                Ok(Err(error)) => error,
                Ok(Ok(())) => io::Error::other("TUN service stopped unexpectedly"),
                Err(error) => io::Error::other(error),
            };
        }
        std::future::pending().await
    }

    async fn shutdown(&mut self, registries: &[&PreparedServers]) -> io::Result<()> {
        self.stop().await;
        self.ntp = None;
        let mut result = Ok(());
        for registry in registries {
            registry.certificates.stop().await;
            if let Err(error) = registry.dns.shutdown_checkpoint().await {
                log::warn!("Final Fake DNS checkpoint failed: {error}");
                if result.is_ok() {
                    result = Err(error);
                }
            }
        }
        result
    }

    async fn stop(&mut self) {
        if let Some(ntp) = &mut self.ntp {
            ntp.stop().await;
        }
        #[cfg(feature = "tun")]
        {
            for task in &self.tun {
                task.abort();
            }
            for task in self.tun.drain(..) {
                let _ = task.await;
            }
        }
        for task in &self.listeners {
            task.abort();
        }
        for task in self.listeners.drain(..) {
            let _ = task.await;
        }

        self.reporter = None;
        self.dns_snapshots = None;
    }

    async fn configure_runtime(&mut self, prepared: &PreparedServers) -> io::Result<()> {
        resources::configure(prepared.validated.global_limits)?;
        self.ntp = Some(
            prepared
                .ntp
                .start(prepared.dns.forbidden_ranges().to_vec().into())
                .await,
        );
        Ok(())
    }

    async fn start(&mut self, prepared: &mut PreparedServers) -> io::Result<()> {
        // Synchronize before retryable binds, including deferred HTTP-01 listeners.
        self.configure_runtime(prepared).await?;
        prepared.certificates.bind_pending().await?;
        self.reporter = Some(resources::ResourceReporter::start());
        self.dns_snapshots = Some(prepared.dns.snapshot_task());
        for config in &prepared.validated.configs {
            let dns_ref = match config {
                ResolvedConfig::Server(server) => server.dns.as_ref(),
                ResolvedConfig::TunServer(tun) => tun.dns.as_ref(),
            };
            let resolver = prepared.dns.get_for_server(dns_ref);
            #[cfg(feature = "tun")]
            if let ResolvedConfig::TunServer(config) = config {
                #[cfg(all(feature = "tun", target_os = "linux"))]
                if config.auto_route {
                    let ingress = prepared
                        .managed
                        .as_ref()
                        .ok_or_else(|| io::Error::other("managed TUN ingress is missing"))?;
                    let admission = crate::desktop::Ingress::tcp_admission(config);
                    ingress
                        .start(config, resolver, admission, &mut self.tun)
                        .await?;
                    continue;
                }
                if let Some(fd) = config.device_fd {
                    use std::os::fd::FromRawFd;
                    if let std::collections::hash_map::Entry::Vacant(entry) =
                        prepared.tun_fds.entry(fd)
                    {
                        if unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
                            return Err(io::Error::last_os_error());
                        }
                        entry.insert(std::sync::Arc::new(unsafe {
                            std::os::fd::OwnedFd::from_raw_fd(fd)
                        }));
                    }
                }
                // The registry retains the descriptor through rollback; each stack borrows a duplicate.
                match crate::tun::start_tun_server_with_fd_ownership(
                    config.clone(),
                    resolver,
                    false,
                )
                .await
                {
                    Ok(task) => self.tun.push(task),
                    Err(error) => {
                        self.stop().await;
                        return Err(error);
                    }
                }
                continue;
            }
            let startup = crate::tcp::tcp_server::start_servers_with_listeners(
                config.clone(),
                resolver,
                &mut prepared.tcp,
            );
            match self.quic_retirements.track(startup).await {
                Ok(tasks) => self.listeners.extend(tasks),
                Err(error) => {
                    self.stop().await;
                    return Err(error);
                }
            }
        }
        Ok(())
    }

    async fn start_retry(&mut self, prepared: &mut PreparedServers) -> io::Result<()> {
        // Initial synchronization must not consume the listener rebind budget.
        let mut deadline = None;
        loop {
            let error = match self.start(prepared).await {
                Ok(()) => return Ok(()),
                Err(error) => error,
            };
            self.stop().await;
            if error.kind() != io::ErrorKind::AddrInUse {
                return Err(error);
            }
            let now = tokio::time::Instant::now();
            let retry_deadline = *deadline
                .get_or_insert_with(|| tokio::time::Instant::now() + Duration::from_secs(3));
            if now >= retry_deadline {
                return Err(error);
            }
            self.quic_retirements.wait().await?;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn commit_activation(
        &self,
        prepared: &PreparedServers,
        control: Option<&crate::control::runtime::ControlService>,
    ) -> io::Result<()> {
        if let (Some(control), Some(generation)) = (control, &prepared.generation) {
            control.runtime.publish(generation.clone()).await?;
        }
        self.finish_activation(prepared, control).await
    }

    async fn finish_activation(
        &self,
        prepared: &PreparedServers,
        control: Option<&crate::control::runtime::ControlService>,
    ) -> io::Result<()> {
        if let Some(control) = control {
            control.runtime.resume().await?;
        }
        // Workers can update durable ACME state, so activation starts them last.
        prepared.certificates.start().await;
        prepared.tcp.activate();
        Ok(())
    }

    async fn discard_candidate(
        &mut self,
        previous: &mut PreparedServers,
        candidate: &mut PreparedServers,
    ) -> io::Result<()> {
        self.stop().await;
        candidate
            .certificates
            .retire_unused(&previous.certificates)
            .await;
        candidate.certificates.shutdown().await;
        // Candidate-only sockets can overlap addresses the previous listeners rebind.
        candidate.tcp = TcpListeners::default();
        // Rejected reloads retain inherited descriptors for a corrected configuration.
        #[cfg(feature = "tun")]
        for (fd, descriptor) in candidate.tun_fds.drain() {
            previous.tun_fds.entry(fd).or_insert(descriptor);
        }
        self.quic_retirements.wait().await?;
        // Pools may be shared with the live registry: rejection is not terminal shutdown.
        if let Err(error) = candidate.dns.checkpoint().await {
            log::warn!("Rejected candidate Fake DNS checkpoint failed: {error}");
        }
        previous.tcp.defer_admission();
        Ok(())
    }
}

impl Drop for RunningServers {
    fn drop(&mut self) {
        #[cfg(feature = "tun")]
        for task in &self.tun {
            task.abort();
        }
        for task in &self.listeners {
            task.abort();
        }
    }
}

struct ConfigWatches {
    cache_dir: Option<PathBuf>,
    configs: Vec<PathBuf>,
    active: Vec<PathBuf>,
    candidate: Vec<PathBuf>,
    recovery: Vec<PathBuf>,
    watcher: Option<RecommendedWatcher>,
    recovery_watcher: Option<RecommendedWatcher>,
    tx: mpsc::Sender<()>,
    recovery_tx: mpsc::Sender<()>,
    recovery_changes: mpsc::Receiver<()>,
    disabled: bool,
}

impl ConfigWatches {
    fn new(paths: &[String], tx: mpsc::Sender<()>, disabled: bool) -> io::Result<Self> {
        let (recovery_tx, recovery_changes) = mpsc::channel(1);
        let mut state = Self {
            cache_dir: None,
            configs: paths.iter().map(PathBuf::from).collect(),
            active: Vec::new(),
            candidate: Vec::new(),
            recovery: Vec::new(),
            watcher: None,
            recovery_watcher: None,
            tx,
            recovery_tx,
            recovery_changes,
            disabled,
        };
        state.refresh()?;
        Ok(state)
    }

    fn refresh(&mut self) -> io::Result<()> {
        if !self.disabled {
            let paths: Vec<_> = self
                .configs
                .iter()
                .chain(&self.active)
                .chain(&self.candidate)
                .collect();
            // Construct the replacement before dropping the old watches.
            self.watcher = Some(crate::file_watcher::watch_excluding(
                &paths,
                self.tx.clone(),
                self.cache_dir.as_deref(),
            )?);
            self.recovery_watcher = if self.recovery.is_empty() {
                None
            } else {
                Some(crate::file_watcher::watch_excluding(
                    &self.recovery,
                    self.recovery_tx.clone(),
                    self.cache_dir.as_deref(),
                )?)
            };
        }
        Ok(())
    }

    fn discovered(&mut self, paths: &[PathBuf], recovery: &[PathBuf], cache_dir: Option<&Path>) {
        self.cache_dir = cache_dir.map(Path::to_path_buf);
        self.candidate = paths.to_vec();
        self.recovery = recovery.to_vec();
        if let Err(error) = self.refresh() {
            log::warn!("Could not refresh config dependency watches: {error}");
        }
    }

    fn activated(&mut self, paths: &[PathBuf]) {
        self.active = paths.to_vec();
        self.candidate.clear();
        self.recovery.clear();
        self.recovery_watcher = None;
        // Late callbacks and queued identity-only events belong to the candidate,
        // not the active generation. Preserve the separate config/reload queue.
        (self.recovery_tx, self.recovery_changes) = mpsc::channel(1);
        if let Err(error) = self.refresh() {
            log::warn!("Could not refresh config dependency watches: {error}");
        }
    }

    async fn changed(&mut self, changes: &mut mpsc::Receiver<()>) {
        tokio::select! {
            _ = changes.recv() => {},
            _ = self.recovery_changes.recv() => {},
        }
    }

    async fn debounce(&mut self, changes: &mut mpsc::Receiver<()>) {
        loop {
            tokio::select! {
                biased;
                _ = self.changed(changes) => {},
                _ = tokio::time::sleep(RELOAD_DEBOUNCE) => return,
            }
        }
    }
}

struct ShutdownSignals {
    interrupt: tokio::signal::unix::Signal,
    terminate: tokio::signal::unix::Signal,
}

impl ShutdownSignals {
    fn new() -> io::Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        Ok(Self {
            interrupt: signal(SignalKind::interrupt())?,
            terminate: signal(SignalKind::terminate())?,
        })
    }

    async fn recv(&mut self) {
        tokio::select! {
            _ = self.interrupt.recv() => {},
            _ = self.terminate.recv() => {},
        }
    }
}

struct ReloadSignal {
    signal: tokio::signal::unix::Signal,
}

impl ReloadSignal {
    fn new() -> io::Result<Self> {
        Ok(Self {
            signal: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?,
        })
    }

    async fn recv(&mut self) {
        self.signal.recv().await;
    }
}

pub async fn run(paths: Vec<String>, dry_run: bool, no_reload: bool) -> io::Result<()> {
    if dry_run {
        let configs = config::load_config_files(&paths).await?;
        validate_configs(&paths, configs, &mut |_, _, _| {}).await?;
        println!("Configuration valid");
        return Ok(());
    }
    let mut shutdown = ShutdownSignals::new()?;
    let mut reload = ReloadSignal::new()?;
    let mut network = crate::desktop::NetworkSession::default();
    let mut control = None;
    let mut api = None;
    let result = run_inner(
        paths,
        no_reload,
        &mut control,
        &mut api,
        &mut network,
        &mut shutdown,
        &mut reload,
    )
    .await;
    let cleanup = network.close().await;
    if let Some(api) = &mut api {
        api.shutdown().await;
    }
    drop(api);
    if let Some(control) = &mut control {
        control.shutdown().await;
    }
    drop(control);
    match (result, cleanup) {
        (result, Ok(())) => result,
        (result, Err(error)) => Err(io::Error::other(format!(
            "managed TUN cleanup failed: {error}; process: {result:?}"
        ))),
    }
}

async fn run_inner(
    paths: Vec<String>,
    no_reload: bool,
    control: &mut Option<crate::control::runtime::ControlService>,
    api: &mut Option<crate::clash_api::ApiService>,
    network: &mut crate::desktop::NetworkSession,
    shutdown: &mut ShutdownSignals,
    reload: &mut ReloadSignal,
) -> io::Result<()> {
    let (change_tx, mut changes) = mpsc::channel(1);
    let mut watches = ConfigWatches::new(&paths, change_tx, no_reload)?;
    let configs = tokio::select! {
        biased;
        _ = shutdown.recv() => return Ok(()),
        result = config::load_config_files(&paths) => result?,
    };
    let mut lifetime = crate::network_tasks::NetworkLifetime::default();
    *network = lifetime
        .scope(crate::desktop::NetworkSession::prepare(&configs))
        .await?;
    if !network.monitors_underlay() {
        lifetime = crate::network_tasks::NetworkLifetime::untracked();
    }
    let mut discovered = |paths: &[PathBuf], recovery: &[PathBuf], root: Option<&Path>| {
        watches.discovered(paths, recovery, root)
    };
    let topology = network.topology();
    let mut prepared = tokio::select! {
        biased;
        _ = shutdown.recv() => return Ok(()),
        result = Box::pin(lifetime.scope(prepare_tracking(&paths, configs, None, None, &mut discovered, control, &topology))) => result?,
    };
    network.prepare_network().await?;
    #[cfg(all(feature = "tun", target_os = "linux"))]
    {
        prepared.managed = network.ingress();
    }
    prepared.tcp =
        TcpListeners::prepare(&prepared.validated.configs, &TcpListeners::default(), &[])?;
    watches.activated(&prepared.validated.reload_files);
    let mut running = RunningServers::default();
    if let (Some(control), Some(generation)) = (control.as_ref(), prepared.generation.as_ref()) {
        control.runtime.begin_activation(generation).await?;
        control.runtime.publish(generation.clone()).await?;
        if !control.runtime.config.listeners.is_empty() {
            *api = Some(crate::clash_api::ApiService::start(control.runtime.clone()).await?);
        }
    }
    tokio::select! {
        biased;
        _ = shutdown.recv() => return running.shutdown_network(&[&prepared], network).await,
        result = Box::pin(lifetime.scope(running.start(&mut prepared))) => if let Err(error) = result {
            let _ = running.shutdown_network(&[&prepared], network).await;
            return Err(error);
        },
    }
    tokio::select! {
        biased;
        _ = shutdown.recv() => return running.shutdown_network(&[&prepared], network).await,
        result = Box::pin(lifetime.scope(running.finish_activation(&prepared, control.as_ref()))) => if let Err(error) = result {
            let cleanup = running.shutdown_network(&[&prepared], network).await;
            return Err(io::Error::other(format!(
                "controller activation failed: {error}; shutdown: {cleanup:?}"
            )));
        },
    }
    if let Err(error) = network.activate().await {
        let cleanup = running.shutdown_network(&[&prepared], network).await;
        return Err(io::Error::other(format!(
            "managed network activation failed: {error}; shutdown: {cleanup:?}"
        )));
    }
    println!("Servers ready");
    let mut reconnecting = false;
    let mut pending_reload = false;
    let mut force_network_reset = false;
    let mut retry_at = tokio::time::Instant::now();
    loop {
        let can_retry = reconnecting && network.available();
        enum Change {
            Shutdown,
            TunFailure(io::Error),
            Reload { debounce: bool },
            Reconnect,
        }
        let change = wait_with_reconciliation(
            async {
                tokio::select! {
                    biased;
                    _ = shutdown.recv() => Change::Shutdown,
                    error = running.tun_failure() => Change::TunFailure(error),
                    _ = std::future::ready(()), if force_network_reset => Change::Reconnect,
                    _ = reload.recv() => Change::Reload { debounce: false },
                    _ = lifetime.scope(remote_rule_change(&mut prepared)), if !reconnecting => Change::Reload { debounce: false },
                    _ = watches.changed(&mut changes) => Change::Reload { debounce: true },
                    _ = tokio::time::sleep_until(retry_at), if can_retry => Change::Reconnect,
                }
            },
            network,
        )
        .await;
        let debounce = match change {
            Ok(Some(Change::Shutdown)) => {
                return running.shutdown_network(&[&prepared], network).await;
            }
            Ok(Some(Change::TunFailure(error))) => {
                let _ = running.shutdown_network(&[&prepared], network).await;
                return Err(error);
            }
            Ok(Some(Change::Reload { debounce })) => {
                if reconnecting {
                    pending_reload = true;
                    force_network_reset = network.available();
                    continue;
                }
                debounce
            }
            Ok(None) | Ok(Some(Change::Reconnect)) => {
                force_network_reset = false;
                if !reconnecting {
                    log::info!("Underlay changed; retiring network workers");
                }
                // Rejected repair preparation can leave work in the current lifetime.
                if let Err(error) = running
                    .pause_network(&mut prepared, control.as_ref(), &lifetime)
                    .await
                {
                    let _ = running.shutdown_network(&[&prepared], network).await;
                    return Err(error);
                }
                if !reconnecting && !network.available() {
                    println!("Network unavailable; waiting for underlay");
                }
                reconnecting = true;
                if !network.available() {
                    continue;
                }
                lifetime = crate::network_tasks::NetworkLifetime::default();
                let mut result = tokio::select! {
                    biased;
                    _ = shutdown.recv() => return running.shutdown_network(&[&prepared], network).await,
                    result = Box::pin(lifetime.scope(async {
                        if pending_reload {
                            // Repair must not depend on the accepted DNS configuration recovering.
                            running.configure_runtime(&prepared).await?;
                            network.refresh_bootstrap()
                        } else {
                            running.refresh_network(&mut prepared, network).await?;
                            running.start_retry(&mut prepared).await
                        }
                    })) => result,
                };
                // Ownership failures remain terminal, unlike transient worker startup errors.
                match network.reconcile().await {
                    Err(error) => {
                        let _ = running.shutdown_network(&[&prepared], network).await;
                        return Err(error);
                    }
                    Ok(changed) if changed || !network.available() => {
                        result = Err(io::Error::new(
                            io::ErrorKind::Interrupted,
                            "underlay changed during recovery",
                        ));
                    }
                    Ok(_) => {}
                }
                match result {
                    Ok(()) if pending_reload => {
                        pending_reload = false;
                        false
                    }
                    Ok(()) => {
                        tokio::select! {
                            biased;
                            _ = shutdown.recv() => return running.shutdown_network(&[&prepared], network).await,
                            result = Box::pin(lifetime.scope(running.finish_activation(&prepared, control.as_ref()))) => if let Err(error) = result {
                                let _ = running.shutdown_network(&[&prepared], network).await;
                                return Err(error);
                            },
                        }
                        reconnecting = false;
                        println!("Network reconnected");
                        continue;
                    }
                    Err(error) => {
                        log::warn!("Network recovery deferred: {error}");
                        if let Err(error) = running
                            .pause_network(&mut prepared, control.as_ref(), &lifetime)
                            .await
                        {
                            let _ = running.shutdown_network(&[&prepared], network).await;
                            return Err(error);
                        }
                        retry_at = tokio::time::Instant::now() + Duration::from_secs(2);
                        continue;
                    }
                }
            }
            Err(error) => {
                let cleanup = running.shutdown_network(&[&prepared], network).await;
                return Err(io::Error::other(format!(
                    "managed network changed: {error}; shutdown: {cleanup:?}"
                )));
            }
        };
        if debounce {
            let settled = tokio::select! {
                biased;
                _ = shutdown.recv() => return running.shutdown_network(&[&prepared], network).await,
                error = running.tun_failure() => {
                    let _ = running.shutdown_network(&[&prepared], network).await;
                    return Err(error);
                },
                result = wait_with_reconciliation(async {
                    tokio::select! {
                        _ = reload.recv() => {},
                        _ = watches.debounce(&mut changes) => {},
                    }
                }, network) => result,
            };
            match settled {
                Ok(Some(())) => {}
                Ok(None) => {
                    pending_reload = true;
                    force_network_reset = true;
                    continue;
                }
                Err(error) => {
                    let _ = running.shutdown_network(&[&prepared], network).await;
                    return Err(error);
                }
            }
        }
        while changes.try_recv().is_ok() {}
        while watches.recovery_changes.try_recv().is_ok() {}
        // Refresh symlink targets even when the candidate's YAML is invalid.
        if let Err(error) = watches.refresh() {
            log::warn!("Could not refresh config watches: {error}");
        }
        let mut discovered = |paths: &[PathBuf], recovery: &[PathBuf], root: Option<&Path>| {
            watches.discovered(paths, recovery, root)
        };
        let topology = network.topology();
        let candidate = tokio::select! {
            biased;
            _ = shutdown.recv() => return running.shutdown_network(&[&prepared], network).await,
            error = running.tun_failure() => {
                let _ = running.shutdown_network(&[&prepared], network).await;
                return Err(error);
            },
            result = wait_with_reconciliation(async {
                let configs = config::load_config_files(&paths).await?;
                lifetime.scope(prepare_tracking(&paths, configs, Some(&prepared.dns), Some(&prepared), &mut discovered, control, &topology)).await
            }, network) => result,
        };
        let mut candidate = match candidate {
            Ok(Some(Ok(candidate))) => candidate,
            Ok(Some(Err(error))) => {
                report_reload_rejection(&error, reconnecting);
                continue;
            }
            Ok(None) => {
                pending_reload = true;
                force_network_reset = true;
                continue;
            }
            Err(error) => {
                let _ = running.shutdown_network(&[&prepared], network).await;
                return Err(error);
            }
        };
        candidate.tcp = match TcpListeners::prepare(
            &candidate.validated.configs,
            &prepared.tcp,
            &prepared.certificates.listener_addresses(),
        ) {
            Ok(listeners) => listeners,
            Err(error) => {
                report_reload_rejection(&error, reconnecting);
                continue;
            }
        };
        if let (Some(control), Some(generation)) = (control.as_ref(), candidate.generation.as_ref())
            && let Err(error) = control.runtime.begin_activation(generation).await
        {
            report_reload_rejection(&error, reconnecting);
            continue;
        }
        let retirement = async {
            running.stop().await;
            prepared.tcp.retain_shared(&candidate.tcp);
            prepared
                .certificates
                .retire_unused(&candidate.certificates)
                .await;
            if let Err(error) = prepared.dns.checkpoint().await {
                log::warn!("Reload Fake DNS checkpoint failed; continuing reload: {error}");
            }
            running.quic_retirements.wait().await
        };
        tokio::select! {
            biased;
            _ = shutdown.recv() => return running.shutdown_network(&[&prepared, &candidate], network).await,
            result = retirement => if let Err(error) = result {
                let _ = running.shutdown_network(&[&prepared, &candidate], network).await;
                return Err(error);
            },
        }
        let mut result = tokio::select! {
            biased;
            _ = shutdown.recv() => return running.shutdown_network(&[&prepared, &candidate], network).await,
            result = Box::pin(lifetime.scope(running.start_retry(&mut candidate))) => result,
        };
        if reconnecting {
            // A repair candidate must not publish before ownership is checked again.
            match network.reconcile().await {
                Err(error) => {
                    let _ = running
                        .shutdown_network(&[&prepared, &candidate], network)
                        .await;
                    return Err(error);
                }
                Ok(changed) if changed || !network.available() => {
                    pending_reload = true;
                    result = Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "underlay changed during reload recovery",
                    ));
                }
                Ok(_) => {}
            }
        }
        if result.is_ok() {
            result = tokio::select! {
                biased;
                _ = shutdown.recv() => return running.shutdown_network(&[&prepared, &candidate], network).await,
                result = Box::pin(lifetime.scope(running.commit_activation(&candidate, control.as_ref()))) => result,
            };
        }
        if let Err(error) = result {
            let fallback = async {
                running
                    .discard_candidate(&mut prepared, &mut candidate)
                    .await?;
                if reconnecting {
                    running
                        .pause_network(&mut prepared, control.as_ref(), &lifetime)
                        .await
                } else {
                    running.start_retry(&mut prepared).await?;
                    running.commit_activation(&prepared, control.as_ref()).await
                }
            };
            let fallback_result = tokio::select! {
                biased;
                _ = shutdown.recv() => return running.shutdown_network(&[&prepared, &candidate], network).await,
                result = Box::pin(lifetime.scope(fallback)) => result,
            };
            if let Err(fallback_error) = fallback_result {
                let operation = if reconnecting {
                    "recovery cleanup"
                } else {
                    "rollback"
                };
                let cleanup = running
                    .shutdown_network(&[&prepared, &candidate], network)
                    .await;
                return Err(io::Error::other(format!(
                    "Reload activation failed: {error}; {operation} failed: {fallback_error}; shutdown: {cleanup:?}"
                )));
            }
            if reconnecting {
                if pending_reload {
                    eprintln!("Reload deferred until network recovery: {error}");
                } else {
                    eprintln!(
                        "Reload rejected; recovery will retry previous configuration: {error}"
                    );
                }
                retry_at = tokio::time::Instant::now() + Duration::from_secs(2);
            } else {
                eprintln!("Reload rejected; previous servers restored: {error}");
            }
            continue;
        }
        watches.activated(&candidate.validated.reload_files);
        let mut retired = std::mem::replace(&mut prepared, candidate);
        retired.certificates.shutdown().await;
        if reconnecting {
            reconnecting = false;
            println!("Network reconnected");
        }
        println!("Servers ready");
    }
}

fn report_reload_rejection(error: &io::Error, reconnecting: bool) {
    let status = if reconnecting {
        "workers unavailable, recovery continues"
    } else {
        "current servers retained"
    };
    eprintln!("Reload rejected; {status}: {error}");
}

fn wait_with_reconciliation<'a, T: 'a>(
    change: impl std::future::Future<Output = T> + 'a,
    network: &'a mut crate::desktop::NetworkSession,
) -> impl std::future::Future<Output = io::Result<Option<T>>> + 'a {
    // Recovery and reload futures contain large configuration state. Keep that
    // state off the caller's select/worker stack, including debug Android builds.
    let mut change = Box::pin(change);
    async move {
        loop {
            tokio::select! {
                biased;
                result = &mut change => return Ok(Some(result)),
                _ = network.changed() => {
                    // Retain in-flight refreshes and finish network mutations before handling reload/shutdown.
                    if network.reconcile().await? {
                        return Ok(None);
                    }
                }
            }
        }
    }
}
async fn remote_rule_change(prepared: &mut PreparedServers) {
    prepared
        .remote_rules
        .changed(&prepared.dns, prepared.validated.global_limits)
        .await;
}

pub(crate) async fn check_embedded(configs: Vec<Config>) -> io::Result<()> {
    validate_configs(&[], configs, &mut |_, _, _| {})
        .await
        .map(|_| ())
}

/// Validate an application document before its remote rules have been fetched.
/// The returned identifiers make content validation deferred to start explicit.
pub(crate) async fn check_embedded_document(configs: Vec<Config>) -> io::Result<Vec<String>> {
    let (mut configs, _) = config::convert_cert_paths(configs).await?;
    let (configs, memory) = config::blocking_compile(move || {
        crate::rule_set::validate_remote_paths(&mut configs, &[])?;
        let memory = crate::rule_set::validation_sources(&mut configs)?;
        Ok((configs, memory))
    })
    .await?;
    let deferred = memory
        .keys()
        .map(|path| path.display().to_string())
        .collect();
    let validated = config::compile_configs_with_memory(configs, Some(memory)).await?;
    config::blocking_compile(move || {
        if validated.catalog.is_some() {
            crate::control::validation::validate_resources(&validated)?;
        }
        Ok(())
    })
    .await?;
    Ok(deferred)
}

/// The embedding actor uses the same preparation, admission and retirement
/// machinery as the CLI, while keeping every spawned connection in a tracked
/// lifetime even on platforms without an OS underlay monitor.
pub(crate) struct EmbeddedProcess {
    configs: Vec<Config>,
    prepared: PreparedServers,
    running: RunningServers,
    lifetime: crate::network_tasks::NetworkLifetime,
    network: crate::desktop::NetworkSession,
    control: Option<crate::control::runtime::ControlService>,
    api: Option<crate::clash_api::ApiService>,
    track_connections: bool,
    reconnecting: bool,
    failed: bool,
}

impl EmbeddedProcess {
    pub(crate) async fn start(
        configs: Vec<Config>,
        platform: &crate::embedding::PlatformContext,
        cancellation: &crate::embedding::StartCancellation,
        track_connections: bool,
    ) -> io::Result<Self> {
        let cancelled = || io::Error::new(io::ErrorKind::Interrupted, "embedded startup cancelled");
        if cancellation.is_cancelled() {
            return Err(cancelled());
        }
        #[cfg(feature = "tun")]
        let mut configs = configs;
        #[cfg(feature = "tun")]
        let descriptors = duplicate_embedded_tun_fds(&mut configs)?;
        let lifetime = crate::network_tasks::NetworkLifetime::default();
        let prepared_network = tokio::select! {
            biased;
            _ = cancellation.cancelled() => Err(cancelled()),
            result = Box::pin(lifetime.scope(crate::desktop::NetworkSession::prepare(&configs))) => result,
        };
        let mut network = match prepared_network {
            Ok(network) => network,
            Err(error) => {
                lifetime.cancel();
                lifetime.wait().await;
                return Err(error);
            }
        };
        let mut control = None;
        let setup = tokio::select! {
            biased;
            _ = cancellation.cancelled() => Err(cancelled()),
            result = Box::pin(lifetime.scope(async {
                platform.refresh_dns()?;
                let mut prepared = prepare_tracking_mode(
                    &[],
                    configs.clone(),
                    None,
                    None,
                    &mut |_, _, _| {},
                    &mut control,
                    &network.topology(),
                    track_connections,
                )
                .await?;
                #[cfg(feature = "tun")]
                prepared.tun_fds.extend(descriptors);
                network.prepare_network().await?;
                #[cfg(all(feature = "tun", target_os = "linux"))]
                {
                    prepared.managed = network.ingress();
                }
                prepared.tcp = TcpListeners::prepare(
                    &prepared.validated.configs,
                    &TcpListeners::default(),
                    &[],
                )?;
                Ok::<_, io::Error>(prepared)
            })) => result,
        };
        let prepared = match setup {
            Ok(prepared) => prepared,
            Err(error) => {
                lifetime.cancel();
                let _ = network.close().await;
                if let Some(control) = &mut control {
                    control.shutdown().await;
                }
                lifetime.wait().await;
                return Err(error);
            }
        };
        let mut process = Self {
            configs,
            prepared,
            running: RunningServers::default(),
            lifetime,
            network,
            control,
            api: None,
            track_connections,
            reconnecting: false,
            failed: false,
        };
        let activate = tokio::select! {
            biased;
            _ = cancellation.cancelled() => Err(cancelled()),
            result = Box::pin(process.lifetime.scope(async {
                if let (Some(control), Some(generation)) =
                    (&process.control, &process.prepared.generation)
                {
                    control.runtime.begin_activation(generation).await?;
                    control.runtime.publish(generation.clone()).await?;
                    if !control.runtime.config.listeners.is_empty() {
                        process.api = Some(
                            crate::clash_api::ApiService::start(control.runtime.clone()).await?,
                        );
                    }
                }
                process.running.start(&mut process.prepared).await?;
                process
                    .running
                    .finish_activation(&process.prepared, process.control.as_ref())
                    .await?;
                process.network.activate().await
            })) => result,
        };
        if let Err(error) = activate {
            let cleanup = process.shutdown().await;
            return Err(io::Error::new(
                error.kind(),
                format!("embedded startup failed: {error}; cleanup: {cleanup:?}"),
            ));
        }
        Ok(process)
    }

    async fn reload(&mut self, configs: Vec<Config>, _duplicate_tun_fds: bool) -> io::Result<()> {
        #[cfg(feature = "tun")]
        let mut configs = configs;
        #[cfg(feature = "tun")]
        let descriptors = if _duplicate_tun_fds {
            duplicate_embedded_tun_fds(&mut configs)?
        } else {
            self.prepared.tun_fds.clone()
        };
        let mut candidate = self
            .lifetime
            .scope(prepare_tracking_mode(
                &[],
                configs.clone(),
                Some(&self.prepared.dns),
                Some(&self.prepared),
                &mut |_, _, _| {},
                &mut self.control,
                &self.network.topology(),
                self.track_connections,
            ))
            .await?;
        #[cfg(feature = "tun")]
        candidate.tun_fds.extend(descriptors);
        candidate.tcp = TcpListeners::prepare(
            &candidate.validated.configs,
            &self.prepared.tcp,
            &self.prepared.certificates.listener_addresses(),
        )?;
        if let (Some(control), Some(generation)) = (&self.control, &candidate.generation) {
            control.runtime.begin_activation(generation).await?;
        }
        self.running.stop().await;
        self.prepared.tcp.retain_shared(&candidate.tcp);
        self.prepared
            .certificates
            .retire_unused(&candidate.certificates)
            .await;
        if let Err(error) = self.prepared.dns.checkpoint().await {
            log::warn!("Embedded reload DNS checkpoint: {error}");
        }
        let result = self
            .lifetime
            .scope(async {
                self.running.quic_retirements.wait().await?;
                self.running.start_retry(&mut candidate).await?;
                self.running
                    .commit_activation(&candidate, self.control.as_ref())
                    .await
            })
            .await;
        if let Err(error) = result {
            let fallback = self
                .lifetime
                .scope(async {
                    self.running
                        .discard_candidate(&mut self.prepared, &mut candidate)
                        .await?;
                    self.running.start_retry(&mut self.prepared).await?;
                    self.running
                        .commit_activation(&self.prepared, self.control.as_ref())
                        .await
                })
                .await;
            if let Err(fallback) = fallback {
                self.failed = true;
                return Err(io::Error::other(format!(
                    "reload failed: {error}; rollback failed: {fallback}"
                )));
            }
            return Err(error);
        }
        let mut retired = std::mem::replace(&mut self.prepared, candidate);
        retired.certificates.shutdown().await;
        self.configs = configs;
        Ok(())
    }

    async fn network_changed(
        &mut self,
        platform: &crate::embedding::PlatformContext,
    ) -> io::Result<()> {
        if let Err(error) = self
            .running
            .pause_network(&mut self.prepared, self.control.as_ref(), &self.lifetime)
            .await
        {
            self.failed = true;
            return Err(error);
        }
        self.reconnecting = true;
        self.lifetime = crate::network_tasks::NetworkLifetime::default();
        let result = self
            .lifetime
            .scope(async {
                platform.refresh_dns()?;
                self.running
                    .refresh_network(&mut self.prepared, &self.network)
                    .await?;
                self.running.start_retry(&mut self.prepared).await?;
                self.running
                    .finish_activation(&self.prepared, self.control.as_ref())
                    .await
            })
            .await;
        if result.is_ok() {
            self.reconnecting = false;
        } else {
            if let Err(error) = self
                .running
                .pause_network(&mut self.prepared, self.control.as_ref(), &self.lifetime)
                .await
            {
                self.failed = true;
                return Err(error);
            }
        }
        result
    }

    fn flows(&self) -> io::Result<&crate::control::flows::FlowRegistry> {
        let control = self
            .control
            .as_ref()
            .ok_or_else(|| io::Error::other("embedded flow registry missing"))?;
        Ok(&control.runtime.flows)
    }

    async fn shutdown(&mut self) -> io::Result<()> {
        self.lifetime.cancel();
        if let Some(control) = &self.control {
            control.runtime.flows.cancel_all();
        }
        let stopped = self
            .running
            .shutdown_network(&[&self.prepared], &mut self.network)
            .await;
        self.prepared.certificates.shutdown().await;
        self.lifetime.wait().await;
        if let Some(api) = &mut self.api {
            api.shutdown().await;
        }
        self.api = None;
        if let Some(control) = &mut self.control {
            control.shutdown().await;
        }
        let network = self.network.close().await;
        stopped.and(network)
    }

    pub(crate) async fn run(
        mut self,
        mut commands: mpsc::Receiver<crate::embedding::Command>,
        platform: crate::embedding::PlatformContext,
    ) -> io::Result<()> {
        use crate::embedding::Command;
        enum Event {
            Command(Option<Command>),
            Rules,
            Retry,
            Failed(io::Error),
        }
        let mut shutdown_reply = None;
        let mut terminal = None;
        loop {
            let event = tokio::select! {
                biased;
                command = commands.recv() => Event::Command(command),
                error = self.running.tun_failure(), if !self.reconnecting => Event::Failed(error),
                _ = self.lifetime.scope(remote_rule_change(&mut self.prepared)), if !self.reconnecting => Event::Rules,
                _ = tokio::time::sleep(Duration::from_secs(2)), if self.reconnecting => Event::Retry,
            };
            match event {
                Event::Command(None) => break,
                Event::Command(Some(Command::Shutdown(reply))) => {
                    shutdown_reply = Some(reply);
                    break;
                }
                Event::Failed(error) => {
                    terminal = Some(error);
                    break;
                }
                Event::Rules => {
                    if let Err(error) = self.reload(self.configs.clone(), false).await {
                        log::warn!("Embedded remote rule reload rejected: {error}");
                    }
                }
                Event::Retry => {
                    if let Err(error) = self.network_changed(&platform).await {
                        log::warn!("Embedded network recovery deferred: {error}");
                    }
                }
                Event::Command(Some(Command::Reload(configs, reply))) => {
                    let result = if self.reconnecting {
                        Err(io::Error::new(
                            io::ErrorKind::WouldBlock,
                            "physical network is reconnecting",
                        ))
                    } else {
                        self.reload(configs, true).await
                    };
                    let _ = reply.send(result);
                }
                Event::Command(Some(Command::NetworkChanged(reply))) => {
                    let _ = reply.send(self.network_changed(&platform).await);
                }
                Event::Command(Some(Command::Stats(reply))) => {
                    let _ = reply.send(self.flows().map(|flows| flows.stats()));
                }
                Event::Command(Some(Command::Connections(reply))) => {
                    let result = self.flows().map(|flows| flows.snapshot_limited(0, 500));
                    let _ = reply.send(result);
                }
                Event::Command(Some(Command::Close(id, reply))) => {
                    let _ = reply.send(self.flows().map(|flows| flows.cancel(&id)));
                }
                Event::Command(Some(Command::CloseAll(reply))) => {
                    let _ = reply.send(self.flows().map(|flows| flows.cancel_all()));
                }
                Event::Command(Some(Command::UrlTest {
                    name,
                    url,
                    timeout_ms,
                    reply,
                })) => {
                    let inputs = (|| {
                        let control = self
                            .control
                            .as_ref()
                            .ok_or_else(|| io::Error::other("controller unavailable"))?;
                        let generation = control.runtime.generation()?;
                        let query = crate::control::probes::ProbeQuery::parse(
                            &std::collections::HashMap::from([
                                ("url".into(), url),
                                ("timeout".into(), timeout_ms.to_string()),
                            ]),
                            false,
                        )?;
                        Ok::<_, io::Error>((control.runtime.clone(), generation, query))
                    })();
                    match inputs {
                        Ok((runtime, generation, query)) => {
                            // The probe belongs to the active physical network;
                            // stopping or changing that network cancels it and
                            // releases its reply without blocking this actor.
                            self.lifetime.spawn(async move {
                                let result = crate::control::probes::probe(
                                    &runtime,
                                    &generation,
                                    &name,
                                    &query,
                                )
                                .await;
                                let _ = reply.send(result);
                            });
                        }
                        Err(error) => {
                            let _ = reply.send(Err(error));
                        }
                    }
                }
                Event::Command(Some(Command::ProbeDocument {
                    configs,
                    name,
                    url,
                    timeout_ms,
                    mut reply,
                })) => {
                    self.lifetime.spawn(async move {
                        let result = tokio::select! {
                            biased;
                            _ = reply.closed() => return,
                            result = crate::embedding::run_probe_document(configs, name, url, timeout_ms) => result,
                        };
                        let _ = reply.send(result);
                    });
                }
            }
            if self.failed {
                terminal = Some(io::Error::other("embedded configuration rollback failed"));
                break;
            }
        }
        commands.close();
        let cleanup = self.shutdown().await;
        let result = terminal.map_or(cleanup, Err);
        if let Some(reply) = shutdown_reply {
            let copy = result
                .as_ref()
                .map(|_| ())
                .map_err(|error| io::Error::new(error.kind(), error.to_string()));
            let _ = reply.send(copy);
        }
        // Platform callbacks remain installed until all tracked connections and
        // cleanup drivers have finished. Drop releases the process-wide lease.
        drop(platform);
        result
    }
}

#[cfg(feature = "tun")]
fn duplicate_embedded_tun_fds(
    configs: &mut [Config],
) -> io::Result<std::collections::HashMap<std::os::fd::RawFd, std::sync::Arc<std::os::fd::OwnedFd>>>
{
    use std::os::fd::FromRawFd;
    let mut descriptors = std::collections::HashMap::new();
    for config in configs {
        let Config::TunServer(tun) = config else {
            continue;
        };
        let Some(fd) = tun.device_fd else {
            continue;
        };
        // fcntl validates the caller's raw descriptor without constructing a
        // Rust BorrowedFd whose safety contract an invalid input could violate.
        let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
        if duplicate < 0 {
            return Err(io::Error::last_os_error());
        }
        let owned = unsafe { std::os::fd::OwnedFd::from_raw_fd(duplicate) };
        tun.device_fd = Some(duplicate);
        descriptors.insert(duplicate, std::sync::Arc::new(owned));
    }
    Ok(descriptors)
}

#[cfg(test)]
#[path = "../tests/cases/retention/process.rs"]
mod retention_tests;

#[cfg(test)]
mod tests;

pub(crate) async fn check_session(configs: Vec<Config>) -> io::Result<()> {
    validate_configs(&[], configs, &mut |_, _, _| {})
        .await
        .map(|_| ())
}

#[derive(Default)]
pub(crate) struct ConfigSource {
    paths: Vec<String>,
    #[cfg(any(test, feature = "network-fixtures"))]
    watches: Option<std::sync::Arc<parking_lot::Mutex<ConfigWatches>>>,
    #[cfg(any(test, feature = "network-fixtures"))]
    events: Option<mpsc::UnboundedSender<ConfigEvent>>,
}

#[cfg(any(test, feature = "network-fixtures"))]
enum ConfigEvent {
    Activated,
    Waiting,
    Rejected(String),
    Recovered,
}

impl ConfigSource {
    async fn refreshed(&self, configs: &[Config]) -> io::Result<(Vec<Config>, bool)> {
        if self.paths.is_empty() {
            Ok((configs.to_vec(), false))
        } else {
            Ok((config::load_config_files(&self.paths).await?, true))
        }
    }

    fn discovered(&self, paths: &[PathBuf], recovery: &[PathBuf], root: Option<&Path>) {
        #[cfg(any(test, feature = "network-fixtures"))]
        if let Some(watches) = &self.watches {
            watches.lock().discovered(paths, recovery, root);
        }
        let _ = (paths, recovery, root);
    }

    fn activated(&self, paths: &[PathBuf]) {
        #[cfg(any(test, feature = "network-fixtures"))]
        {
            if let Some(watches) = &self.watches {
                watches.lock().activated(paths);
            }
            if let Some(events) = &self.events {
                let _ = events.send(ConfigEvent::Activated);
            }
        }
        let _ = paths;
    }

    fn waiting(&self) {
        #[cfg(any(test, feature = "network-fixtures"))]
        if let Some(events) = &self.events {
            let _ = events.send(ConfigEvent::Waiting);
        }
    }

    fn rejected(&self, error: &io::Error, status: &str) {
        log::warn!(target: "aerobox::network", "Reload rejected; {status}: {error}");
        #[cfg(any(test, feature = "network-fixtures"))]
        if let Some(events) = &self.events {
            let _ = events.send(ConfigEvent::Rejected(format!(
                "Reload rejected; {status}: {error}"
            )));
        }
    }

    fn recovered(&self) {
        #[cfg(any(test, feature = "network-fixtures"))]
        if let Some(events) = &self.events {
            let _ = events.send(ConfigEvent::Recovered);
        }
    }
}

#[cfg(test)]
tokio::task_local! {
    static TEST_CONTROL: std::cell::RefCell<Option<crate::control::runtime::ControlService>>;
}

struct PendingReload {
    configs: Vec<Config>,
    dependencies: Vec<PathBuf>,
    selection: Option<std::sync::Arc<crate::control::selection::SelectionView>>,
    #[cfg(feature = "tun")]
    descriptors:
        std::collections::HashMap<std::os::fd::RawFd, std::sync::Arc<std::os::fd::OwnedFd>>,
}

/// The application-owned desktop network actor. Owns preparation, admission
/// and retirement; every spawned connection belongs to the active lifetime.
pub(crate) struct NetworkProcess {
    source: ConfigSource,
    pending_reload: Option<PendingReload>,
    cancelled: tokio_util::sync::CancellationToken,
    configs: Vec<Config>,
    prepared: PreparedServers,
    running: RunningServers,
    lifetime: crate::network_tasks::NetworkLifetime,
    network: crate::desktop::NetworkSession,
    control: Option<crate::control::runtime::ControlService>,
    api: Option<crate::clash_api::ApiService>,
    reconnecting: bool,
    network_state: tokio::sync::watch::Sender<crate::session::NetworkState>,
    recovery_started: Option<std::time::Instant>,
    failed: bool,
}

impl NetworkProcess {
    pub(crate) async fn start(
        #[cfg_attr(not(feature = "tun"), allow(unused_mut))] mut configs: Vec<Config>,
        cancelled: &tokio_util::sync::CancellationToken,
        network_state: tokio::sync::watch::Sender<crate::session::NetworkState>,
        source: ConfigSource,
    ) -> io::Result<Self> {
        #[cfg(feature = "tun")]
        let descriptors = duplicate_embedded_tun_fds(&mut configs)?;
        let lifetime = crate::network_tasks::NetworkLifetime::default();
        let prepared_network = lifetime
            .scope(crate::desktop::NetworkSession::prepare_monitored(&configs))
            .await;
        let mut network = match prepared_network {
            Ok(network) => network,
            Err(error) => {
                lifetime.cancel();
                lifetime.wait().await;
                return Err(error);
            }
        };
        let mut control = None;
        #[cfg(test)]
        if let Ok(injected) = TEST_CONTROL.try_with(|control| control.borrow_mut().take()) {
            control = injected;
        }
        let setup = lifetime
            .scope(Box::pin(async {
                let mut discovered =
                    |paths: &[PathBuf], recovery: &[PathBuf], root: Option<&Path>| {
                        source.discovered(paths, recovery, root)
                    };
                let topology = network.topology();
                let preparation = prepare_tracking_mode(
                    &source.paths,
                    configs.clone(),
                    None,
                    None,
                    &mut discovered,
                    &mut control,
                    &topology,
                    true,
                );
                let mut prepared = tokio::select! {
                    biased;
                    _ = cancelled.cancelled() => return Err(io::Error::new(io::ErrorKind::Interrupted, "startup cancelled")),
                    result = preparation => result?,
                };
                #[cfg(feature = "tun")]
                prepared.tun_fds.extend(descriptors);
                network.prepare_network().await?;
                #[cfg(all(feature = "tun", target_os = "linux"))]
                {
                    prepared.managed = network.ingress();
                }
                prepared.tcp = TcpListeners::prepare(
                    &prepared.validated.configs,
                    &TcpListeners::default(),
                    &[],
                )?;
                Ok::<_, io::Error>(prepared)
            }))
            .await;
        let prepared = match setup {
            Ok(prepared) => prepared,
            Err(error) => {
                lifetime.cancel();
                let _ = network.close().await;
                if let Some(control) = &mut control {
                    control.shutdown().await;
                }
                lifetime.wait().await;
                return Err(error);
            }
        };
        let mut process = Self {
            source,
            pending_reload: None,
            cancelled: cancelled.clone(),
            configs,
            prepared,
            running: RunningServers::default(),
            lifetime,
            network,
            control,
            api: None,
            reconnecting: false,
            network_state,
            recovery_started: None,
            failed: false,
        };
        if cancelled.is_cancelled() {
            process.shutdown().await?;
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "startup cancelled",
            ));
        }
        let activate = {
            let starting = process.lifetime.scope(Box::pin(async {
                if let (Some(control), Some(generation)) =
                    (&process.control, &process.prepared.generation)
                {
                    control.runtime.begin_activation(generation).await?;
                    control.runtime.publish(generation.clone()).await?;
                    if !control.runtime.config.listeners.is_empty() {
                        process.api = Some(
                            crate::clash_api::ApiService::start(control.runtime.clone()).await?,
                        );
                    }
                }
                process.running.start(&mut process.prepared).await?;
                process
                    .running
                    .finish_activation(&process.prepared, process.control.as_ref())
                    .await?;
                Ok::<_, io::Error>(())
            }));
            tokio::select! {
                biased;
                _ = cancelled.cancelled() => Err(io::Error::new(io::ErrorKind::Interrupted, "startup cancelled")),
                result = starting => result,
            }
        };
        let activate = match activate {
            Ok(()) => process.network.activate().await,
            error => error,
        };
        if let Err(error) = activate {
            let cleanup = process.shutdown().await;
            return Err(io::Error::new(
                error.kind(),
                format!("network startup failed: {error}; cleanup: {cleanup:?}"),
            ));
        }
        if process.network.available() {
            process.set_network_state(crate::session::NetworkState::Running);
        } else if let Err(error) = Box::pin(process.network_changed()).await {
            let cleanup = process.shutdown().await;
            return Err(io::Error::new(
                error.kind(),
                format!("network pause failed: {error}; cleanup: {cleanup:?}"),
            ));
        }
        process
            .source
            .activated(&process.prepared.validated.reload_files);
        Ok(process)
    }

    fn set_network_state(&self, state: crate::session::NetworkState) {
        self.network_state.send_if_modified(|current| {
            if *current == state {
                false
            } else {
                *current = state;
                true
            }
        });
    }

    async fn reload(
        &mut self,
        #[cfg_attr(not(feature = "tun"), allow(unused_mut))] mut configs: Vec<Config>,
        _duplicate: bool,
    ) -> io::Result<()> {
        #[cfg(feature = "tun")]
        let descriptors = if _duplicate {
            duplicate_embedded_tun_fds(&mut configs)?
        } else {
            self.prepared.tun_fds.clone()
        };
        let mut pending = PendingReload {
            configs,
            dependencies: Vec::new(),
            selection: None,
            #[cfg(feature = "tun")]
            descriptors,
        };
        if self.reconnecting {
            let source = &self.source;
            let (mut validated, _, _) = load_candidate(
                &source.paths,
                pending.configs.clone(),
                &mut |paths, recovery, root| source.discovered(paths, recovery, root),
                false,
                Some(&self.prepared),
                &mut None,
                self.prepared.dns.forbidden_ranges(),
            )
            .await?;
            self.network.topology().validate(&validated.configs)?;
            validated.validate_network_endpoints(self.prepared.dns.forbidden_ranges())?;
            if self
                .control
                .as_ref()
                .is_some_and(|control| control.runtime.config != validated.control)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "controller listeners, credentials, origins, and cache_file_path require a restart",
                ));
            }
            pending.dependencies = validated.reload_files;
            pending
                .dependencies
                .extend(validated.remote_rules.iter().map(|rule| rule.path.clone()));
            pending.selection = validated.catalog.map(|catalog| catalog.selection);
            self.pending_reload = Some(pending);
            return Ok(());
        }
        Box::pin(self.apply_reload(pending)).await
    }

    async fn apply_reload(&mut self, pending: PendingReload) -> io::Result<()> {
        let PendingReload {
            configs,
            #[cfg(feature = "tun")]
            descriptors,
            ..
        } = pending;
        let source = &self.source;
        let topology = self.network.topology();
        let mut discovered = |paths: &[PathBuf], recovery: &[PathBuf], root: Option<&Path>| {
            source.discovered(paths, recovery, root)
        };
        let preparation = self.lifetime.scope(prepare_tracking_mode(
            &source.paths,
            configs.clone(),
            Some(&self.prepared.dns),
            Some(&self.prepared),
            &mut discovered,
            &mut self.control,
            &topology,
            true,
        ));
        let candidate = wait_with_reconciliation(preparation, &mut self.network).await;
        let mut candidate = match candidate {
            Ok(Some(result)) => result?,
            Ok(None) => {
                self.pause_for_recovery().await?;
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "underlay changed during reload preparation",
                ));
            }
            Err(error) => {
                self.failed = true;
                return Err(error);
            }
        };
        #[cfg(feature = "tun")]
        candidate.tun_fds.extend(descriptors);
        candidate.tcp = TcpListeners::prepare(
            &candidate.validated.configs,
            &self.prepared.tcp,
            &self.prepared.certificates.listener_addresses(),
        )?;
        if let (Some(control), Some(generation)) = (&self.control, &candidate.generation) {
            control.runtime.begin_activation(generation).await?;
        }
        self.running.stop().await;
        self.prepared.tcp.retain_shared(&candidate.tcp);
        self.prepared
            .certificates
            .retire_unused(&candidate.certificates)
            .await;
        if let Err(error) = self.prepared.dns.checkpoint().await {
            log::warn!("Network reload DNS checkpoint: {error}");
        }
        let result = self
            .lifetime
            .scope(async {
                self.running.quic_retirements.wait().await?;
                self.running.start_retry(&mut candidate).await?;
                match self.network.reconcile().await {
                    Ok(false) if self.network.available() => {}
                    Ok(_) => {
                        self.reconnecting = true;
                        self.recovery_started
                            .get_or_insert_with(std::time::Instant::now);
                        self.network_state
                            .send_replace(if self.network.available() {
                                crate::session::NetworkState::Reconnecting
                            } else {
                                crate::session::NetworkState::WaitingForNetwork
                            });
                        return Err(io::Error::new(
                            io::ErrorKind::Interrupted,
                            "underlay changed during reload recovery",
                        ));
                    }
                    Err(error) => {
                        self.failed = true;
                        return Err(error);
                    }
                }
                self.running
                    .commit_activation(&candidate, self.control.as_ref())
                    .await
            })
            .await;
        if let Err(error) = result {
            let fallback = self
                .lifetime
                .scope(async {
                    self.running
                        .discard_candidate(&mut self.prepared, &mut candidate)
                        .await?;
                    if self.reconnecting {
                        self.running
                            .pause_network(
                                &mut self.prepared,
                                self.control.as_ref(),
                                &self.lifetime,
                            )
                            .await
                    } else {
                        self.running.start_retry(&mut self.prepared).await?;
                        self.running
                            .commit_activation(&self.prepared, self.control.as_ref())
                            .await
                    }
                })
                .await;
            if let Err(fallback) = fallback {
                self.failed = true;
                return Err(io::Error::other(format!(
                    "reload failed: {error}; rollback failed: {fallback}"
                )));
            }
            if !self.reconnecting {
                self.source.rejected(&error, "previous servers restored");
            }
            return Err(error);
        }
        self.source.activated(&candidate.validated.reload_files);
        let mut retired = std::mem::replace(&mut self.prepared, candidate);
        retired.certificates.shutdown().await;
        self.configs = configs;
        Ok(())
    }

    async fn pause_for_recovery(&mut self) -> io::Result<()> {
        use crate::session::NetworkState;
        self.recovery_started
            .get_or_insert_with(std::time::Instant::now);
        if !self.reconnecting && !self.network.available() {
            self.source.waiting();
        }
        self.set_network_state(if self.network.available() {
            NetworkState::Reconnecting
        } else {
            NetworkState::WaitingForNetwork
        });
        if let Err(error) = self
            .running
            .pause_network(&mut self.prepared, self.control.as_ref(), &self.lifetime)
            .await
        {
            self.failed = true;
            return Err(error);
        }
        self.reconnecting = true;
        Ok(())
    }

    async fn network_changed(&mut self) -> io::Result<()> {
        use crate::session::NetworkState;
        self.pause_for_recovery().await?;
        if !self.network.available() {
            log::info!(target: "aerobox::network", "Network recovery waiting for a physical route");
            return Ok(());
        }
        self.lifetime = crate::network_tasks::NetworkLifetime::default();
        let lifetime = (*self.lifetime).clone();
        let pending = self.pending_reload.take();
        let repairing = pending.is_some();
        let retry = pending.as_ref().map(|pending| PendingReload {
            configs: pending.configs.clone(),
            dependencies: pending.dependencies.clone(),
            selection: pending.selection.clone(),
            #[cfg(feature = "tun")]
            descriptors: pending.descriptors.clone(),
        });
        let result = lifetime
            .scope(async {
                if let Some(pending) = pending {
                    self.running.configure_runtime(&self.prepared).await?;
                    self.network.refresh_bootstrap()?;
                    Box::pin(self.apply_reload(pending)).await
                } else {
                    self.running
                        .refresh_network(&mut self.prepared, &self.network)
                        .await?;
                    self.running.start_retry(&mut self.prepared).await?;
                    match self.network.reconcile().await {
                        Ok(false) if self.network.available() => {}
                        Ok(_) => {
                            return Err(io::Error::new(
                                io::ErrorKind::Interrupted,
                                "underlay changed during recovery",
                            ));
                        }
                        Err(error) => {
                            self.failed = true;
                            return Err(error);
                        }
                    }
                    self.running
                        .finish_activation(&self.prepared, self.control.as_ref())
                        .await
                }
            })
            .await;
        if result.is_err() {
            self.pending_reload = retry;
        }
        if result.is_ok() {
            self.reconnecting = false;
            self.set_network_state(NetworkState::Running);
            self.source.recovered();
            let elapsed = self.recovery_started.take().unwrap().elapsed();
            log::info!(target: "aerobox::network", "Network recovery completed elapsed_ms={}", elapsed.as_millis());
        } else {
            if repairing && let Err(error) = &result {
                self.source
                    .rejected(error, "accepted configuration remains pending for recovery");
            }
            if !self.network.available() {
                self.set_network_state(NetworkState::WaitingForNetwork);
            }
            if let Err(error) = self
                .running
                .pause_network(&mut self.prepared, self.control.as_ref(), &self.lifetime)
                .await
            {
                self.failed = true;
                return Err(error);
            }
        }
        result
    }

    async fn shutdown(&mut self) -> io::Result<()> {
        self.set_network_state(crate::session::NetworkState::Stopped);
        self.lifetime.cancel();
        if let Some(control) = &self.control {
            control.runtime.flows.cancel_all();
        }
        let stopped = self
            .running
            .shutdown_network(&[&self.prepared], &mut self.network)
            .await;
        self.prepared.certificates.shutdown().await;
        self.lifetime.wait().await;
        if let Some(api) = &mut self.api {
            api.shutdown().await;
        }
        self.api = None;
        if let Some(control) = &mut self.control {
            control.shutdown().await;
        }
        let network = self.network.close().await;
        stopped.and(network)
    }

    fn rule_cache_state(&self) -> crate::session::RuleCacheState {
        let mut paths = self.prepared.validated.reload_files.clone();
        paths.extend(
            self.prepared
                .validated
                .remote_rules
                .iter()
                .map(|rule| rule.path.clone()),
        );
        if let Some(pending) = &self.pending_reload {
            paths.extend(pending.dependencies.iter().cloned());
        }
        paths.sort();
        paths.dedup();
        crate::session::RuleCacheState {
            lease: self.prepared.cache_lease.clone(),
            paths,
        }
    }

    fn query(
        command: crate::session::Command,
        control: Option<&crate::control::runtime::ControlService>,
        lifetime: &crate::network_tasks::NetworkLifetime,
        cache: &crate::session::RuleCacheState,
    ) -> Option<crate::session::Command> {
        use crate::session::Command;
        let command = requests::query(command, control.map(|control| &control.runtime))?;
        match command {
            Command::RuleCacheState(reply) => {
                let _ = reply.send(Ok(cache.clone()));
            }
            Command::UrlTest {
                name,
                url,
                timeout_ms,
                mut reply,
            } => {
                let inputs = (|| {
                    let control =
                        control.ok_or_else(|| io::Error::other("controller unavailable"))?;
                    let generation = control.runtime.generation()?;
                    let query = crate::control::probes::ProbeQuery::parse(
                        &std::collections::HashMap::from([
                            ("url".into(), url),
                            ("timeout".into(), timeout_ms.to_string()),
                        ]),
                        false,
                    )?
                    .with_unified_delay();
                    Ok::<_, io::Error>((control.runtime.clone(), generation, query))
                })();
                match inputs {
                    Ok((runtime, generation, query)) => {
                        lifetime.spawn(async move {
                            let result = tokio::select! {
                                biased;
                                _ = reply.closed() => return,
                                result = crate::control::probes::probe(
                                    &runtime, &generation, &name, &query,
                                ) => result,
                            };
                            let _ = reply.send(result);
                        });
                    }
                    Err(error) => {
                        let _ = reply.send(Err(error));
                    }
                }
            }
            command => return Some(command),
        }
        None
    }

    pub(crate) async fn run(
        mut self,
        mut commands: mpsc::Receiver<crate::session::Command>,
        _lease: crate::session::SessionLease,
    ) -> io::Result<()> {
        use crate::session::Command;
        enum Event {
            Command(Option<Command>),
            Rules,
            Network,
            Retry,
            Failed(io::Error),
        }
        let mut shutdown_reply = None;
        let mut terminal = None;
        let mut deferred = requests::DeferredCommands::new(commands.max_capacity());
        let cancelled = self.cancelled.clone();
        let serving = Box::pin(async {
            let mut retry_at = tokio::time::Instant::now() + Duration::from_secs(2);
            loop {
                let event = {
                    let cache = self.rule_cache_state();
                    let refresh = self.lifetime.scope(remote_rule_change(&mut self.prepared));
                    tokio::pin!(refresh);
                    loop {
                        let event = tokio::select! {
                            biased;
                            error = self.running.tun_failure(), if !self.reconnecting => Event::Failed(error),
                            _ = self.network.changed() => Event::Network,
                            _ = tokio::time::sleep_until(retry_at), if self.reconnecting && self.network.available() => Event::Retry,
                            _ = &mut refresh, if !self.reconnecting => Event::Rules,
                            command = async {
                                match deferred.pop() {
                                    Some(command) => Some(command),
                                    None => commands.recv().await,
                                }
                            } => Event::Command(command),
                        };
                        match event {
                            Event::Command(Some(command)) => {
                                if let Some(command) = Self::query(
                                    command,
                                    self.control.as_ref(),
                                    &self.lifetime,
                                    &cache,
                                ) {
                                    break Event::Command(Some(command));
                                }
                            }
                            Event::Network => match self.network.reconcile().await {
                                Ok(false) => {}
                                Ok(true) => break Event::Network,
                                Err(error) => break Event::Failed(error),
                            },
                            event => break event,
                        }
                    }
                };
                match event {
                    Event::Command(None) => break,
                    Event::Command(Some(Command::Shutdown(reply))) => {
                        shutdown_reply = Some(reply);
                        break;
                    }
                    Event::Failed(error) => {
                        terminal = Some(error);
                        break;
                    }
                    Event::Network | Event::Retry => {
                        let runtime = self.control.as_ref().map(|control| control.runtime.clone());
                        let Some(result) = requests::drive(
                            Box::pin(self.network_changed()),
                            runtime,
                            &mut commands,
                            &mut deferred,
                            &mut shutdown_reply,
                        )
                        .await
                        else {
                            break;
                        };
                        if let Err(error) = result {
                            log::warn!(target: "aerobox::network", "Network recovery deferred: {error}");
                        }
                        retry_at = tokio::time::Instant::now() + Duration::from_secs(2);
                    }
                    Event::Rules => {
                        let runtime = self.control.as_ref().map(|control| control.runtime.clone());
                        let operation = async {
                            let (configs, duplicate) = self.source.refreshed(&self.configs).await?;
                            self.reload(configs, duplicate).await
                        };
                        let Some(result) = requests::drive(
                            Box::pin(operation),
                            runtime,
                            &mut commands,
                            &mut deferred,
                            &mut shutdown_reply,
                        )
                        .await
                        else {
                            break;
                        };
                        if let Err(error) = result {
                            self.source.rejected(&error, "current servers retained");
                        }
                    }
                    Event::Command(Some(Command::Reload(configs, reply))) => {
                        let runtime = self.control.as_ref().map(|control| control.runtime.clone());
                        let Some(result) = requests::drive(
                            Box::pin(self.reload(configs, true)),
                            runtime,
                            &mut commands,
                            &mut deferred,
                            &mut shutdown_reply,
                        )
                        .await
                        else {
                            break;
                        };
                        if self.reconnecting && self.network.available() {
                            retry_at = tokio::time::Instant::now();
                        }
                        let _ = reply.send(result);
                    }
                    Event::Command(Some(Command::Select(group, member, reply))) => {
                        let runtime = self.control.as_ref().map(|control| control.runtime.clone());
                        let operation = async {
                            let control = self
                                .control
                                .as_ref()
                                .ok_or_else(|| io::Error::other("controller unavailable"))?;
                            let generation = control.runtime.generation()?;
                            if self.reconnecting {
                                let selection = match &self.pending_reload {
                                    Some(pending) => {
                                        pending.selection.clone().ok_or_else(|| {
                                            io::Error::new(
                                                io::ErrorKind::NotFound,
                                                "pending configuration has no selectors",
                                            )
                                        })?
                                    }
                                    None => generation.catalog.selection.clone(),
                                };
                                control
                                    .runtime
                                    .select_pending(selection, group, member)
                                    .await
                            } else {
                                control.runtime.select(generation.id, group, member).await
                            }
                        };
                        let Some(result) = requests::drive(
                            Box::pin(operation),
                            runtime,
                            &mut commands,
                            &mut deferred,
                            &mut shutdown_reply,
                        )
                        .await
                        else {
                            break;
                        };
                        let _ = reply.send(result);
                    }
                    Event::Command(Some(_)) => unreachable!("query commands handled while polling"),
                }
                if self.failed {
                    terminal = Some(io::Error::other("session configuration rollback failed"));
                    break;
                }
            }
        });
        tokio::select! {
            biased;
            _ = cancelled.cancelled() => {},
            _ = serving => {},
        }
        commands.close();
        let cleanup = self.shutdown().await;
        let result = terminal.map_or(cleanup, Err);
        if let Some(reply) = shutdown_reply {
            let copy = result
                .as_ref()
                .map(|_| ())
                .map_err(|error| io::Error::new(error.kind(), error.to_string()));
            let _ = reply.send(copy);
        }
        drop(_lease);
        result
    }
}

#[cfg(test)]
mod session_tests;
