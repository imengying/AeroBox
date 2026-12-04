use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[cfg(any(test, feature = "network-fixtures"))]
use notify::RecommendedWatcher;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::net::address::NetLocation;
use crate::net::config::ResolvedConfig;
use crate::net::config::{self, BindLocation, Config, ValidatedConfigs};
use crate::net::dns::{self, DnsRegistry};
use crate::net::option_util::OneOrSome;
use crate::net::resources;
use crate::net::tcp::tcp_server::TcpListeners;

mod requests;

#[cfg(unix)]
use crate::net::rule_updater::CacheLease;
#[cfg(not(unix))]
type CacheLease = std::fs::File;

#[cfg(any(test, feature = "network-fixtures"))]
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
    crate::net::rule_set::MemorySources,
)> {
    async {
        let expected_cache_dir =
            previous_servers.map(|previous| &previous.validated.rule_cache_dir);
        let cache_dir = crate::net::rule_set::cache_directory(&configs)?;
        let persistent_cache = cache_dir.is_some();
        let mut dependencies = crate::net::rule_set::dependencies(&mut configs)?;
        let mut recovery_dependencies = config::pem_candidate_dependencies(&mut configs)?;
        dependencies.extend(config::pem_reload_dependencies(&mut configs)?);
        recovery_dependencies.retain(|path| !dependencies.contains(path));
        discovered(
            &dependencies,
            &recovery_dependencies,
            expected_cache_dir.unwrap_or(&cache_dir).as_deref(),
        );
        let config_files: Vec<_> = paths.iter().map(PathBuf::from).collect();
        crate::net::rule_set::validate_remote_paths(&mut configs, &config_files)?;
        if let Some(expected) = expected_cache_dir
            && &cache_dir != expected
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "changing rule_cache_dir requires a restart",
            ));
        }
        #[cfg(unix)]
        if for_runtime
            && cache_lease.is_none()
            && let Some(directory) = cache_dir
        {
            *cache_lease = Some(std::sync::Arc::new(
                tokio::task::spawn_blocking(move || {
                    crate::net::rule_updater::create_cache_directory(&directory)?;
                    crate::net::rule_updater::cache_lease(&directory)
                })
                .await
                .map_err(io::Error::other)??,
            ));
        }
        #[cfg(not(unix))]
        let _ = (cache_lease, retained_ranges);
        let (mut configs, _) = config::convert_cert_paths(configs).await?;
        let mut memory = crate::net::rule_set::MemorySources::new();
        #[cfg(unix)]
        if !for_runtime
            && !persistent_cache
            && let Some(previous) = previous_servers
        {
            // Offline validation reuses immutable downloaded rules and never
            // attempts bootstrap, transport setup or network fetches.
            memory = previous.remote_rules.memory.clone();
        }
        #[cfg(unix)]
        if for_runtime {
            (configs, memory) = crate::net::rule_updater::bootstrap(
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
                crate::net::control::validation::validate_resources(&validated)?;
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
    ntp: crate::net::ntp::Prepared,
    #[cfg(target_os = "linux")]
    managed: Option<std::sync::Arc<crate::net::desktop::Ingress>>,
    cache_lease: Option<std::sync::Arc<CacheLease>>,
    #[cfg(unix)]
    remote_rules: crate::net::rule_updater::Refresh,
    generation: Option<std::sync::Arc<crate::net::control::runtime::Generation>>,
    certificates: crate::net::certificates::Registry,
    validated: ValidatedConfigs,
    dns: DnsRegistry,
    tcp: TcpListeners,
    #[cfg(unix)]
    wireguard: crate::net::wireguard::Prepared,
    #[cfg(unix)]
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
        &crate::net::desktop::NetworkSession::default().topology(),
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

#[cfg(test)]
async fn prepare_tracking(
    paths: &[String],
    configs: Vec<Config>,
    previous: Option<&DnsRegistry>,
    previous_servers: Option<&PreparedServers>,
    discovered: &mut DiscoverDependencies<'_>,
    control: &mut Option<crate::net::control::runtime::ControlService>,
    network: &crate::net::desktop::NetworkTopology,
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

#[allow(
    clippy::too_many_arguments,
    reason = "Shared preparation boundary keeps reload state and borrowed services explicit"
)]
async fn prepare_tracking_mode(
    paths: &[String],
    configs: Vec<Config>,
    previous: Option<&DnsRegistry>,
    previous_servers: Option<&PreparedServers>,
    discovered: &mut DiscoverDependencies<'_>,
    control: &mut Option<crate::net::control::runtime::ControlService>,
    network: &crate::net::desktop::NetworkTopology,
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
        *control = Some(crate::net::control::runtime::ControlService::new(
            validated.control.clone(),
        )?);
    }
    let control_generation = match control {
        Some(control) => {
            let (id, mut rules) = control.runtime.prepare(&mut validated).await?;
            if track_connections {
                rules = crate::net::control::rules::attach(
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
    #[cfg(unix)]
    let wireguard = if let Some(previous) = previous {
        crate::net::wireguard::Prepared::with_forbidden(&mut validated, previous.forbidden_ranges())
            .await?
    } else {
        crate::net::wireguard::Prepared::new(&mut validated).await?
    };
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
    let mut dns = build_runtime_dns(&validated, previous).await?;
    let certificates = crate::net::certificates::Registry::prepare(
        &mut validated,
        previous_servers.map(|previous| &previous.certificates),
    )
    .await?;
    let generation = if let (Some((id, rules)), Some(catalog)) =
        (control_generation, validated.catalog.take())
    {
        let leaf_udp_support = crate::net::clash_api::dto::leaf_udp_support(&catalog)?;
        let generation = std::sync::Arc::new(crate::net::control::runtime::Generation {
            id,
            catalog,
            rules,
            leaf_udp_support,
            probes: crate::net::control::probes::ProbeState::new(
                dns.get_or_create_default(),
                dns.forbidden_ranges().to_vec(),
            ),
        });
        crate::net::clash_api::json_bytes(&crate::net::clash_api::dto::proxies(&generation))?;
        Some(generation)
    } else {
        None
    };
    #[cfg(unix)]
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
        ntp: crate::net::ntp::Prepared::new(
            validated.ntp.clone(),
            previous_servers.map(|previous| &previous.ntp),
        ),
        #[cfg(target_os = "linux")]
        managed: network.ingress(),
        cache_lease: cache_lease.clone(),
        #[cfg(unix)]
        remote_rules: crate::net::rule_updater::Refresh::new(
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
        #[cfg(unix)]
        wireguard,
        #[cfg(unix)]
        tun_fds,
    })
}

#[derive(Default)]
struct RunningServers {
    ntp: Option<crate::net::ntp::Running>,
    listeners: Vec<JoinHandle<()>>,
    #[cfg(unix)]
    tun: Vec<JoinHandle<io::Result<()>>>,
    reporter: Option<resources::ResourceReporter>,
    dns_snapshots: Option<dns::DnsSnapshotTask>,
    quic_retirements: crate::net::listener_tasks::QuicRetirements,
    #[cfg(unix)]
    wireguard: crate::net::wireguard::Running,
}

impl RunningServers {
    async fn pause_network(
        &mut self,
        prepared: &mut PreparedServers,
        control: Option<&crate::net::control::runtime::ControlService>,
        lifetime: &crate::net::network_tasks::NetworkTasks,
    ) -> io::Result<()> {
        if let (Some(control), Some(generation)) = (control, &prepared.generation) {
            control.runtime.begin_activation(generation).await?;
        }
        #[cfg(unix)]
        self.wireguard.cancel();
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
        network: &crate::net::desktop::NetworkSession,
    ) -> io::Result<()> {
        // Rejected activation may have published candidate limits and clock.
        self.configure_runtime(prepared).await?;
        network.refresh_bootstrap()?;
        prepared.dns = build_runtime_dns(&prepared.validated, Some(&prepared.dns)).await?;
        #[cfg(unix)]
        match tokio::time::timeout(Duration::from_secs(3), prepared.wireguard.refresh_peers()).await
        {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                log::warn!(
                    "WireGuard peer refresh incomplete; retaining unresolved peer endpoints: {error}"
                )
            }
            Err(_) => {
                log::warn!("WireGuard peer refresh timed out; retaining unresolved peer endpoints")
            }
        }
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
        network: &mut crate::net::desktop::NetworkSession,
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
        #[cfg(unix)]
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
        #[cfg(unix)]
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
        #[cfg(unix)]
        self.wireguard.stop().await;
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
        // Synchronize before binding listeners.
        self.configure_runtime(prepared).await?;
        self.reporter = Some(resources::ResourceReporter::start());
        self.dns_snapshots = Some(prepared.dns.snapshot_task());
        #[cfg(unix)]
        if let Err(error) = prepared
            .wireguard
            .start(&mut prepared.dns, &mut self.wireguard)
            .await
        {
            self.stop().await;
            return Err(error);
        }
        for config in &prepared.validated.configs {
            let dns_ref = match config {
                ResolvedConfig::Server(server) => server.dns.as_ref(),
                ResolvedConfig::TunServer(tun) => tun.dns.as_ref(),
            };
            let resolver = prepared.dns.get_for_server(dns_ref);
            #[cfg(unix)]
            if let ResolvedConfig::TunServer(config) = config {
                #[cfg(target_os = "linux")]
                if config.auto_route {
                    let ingress = prepared
                        .managed
                        .as_ref()
                        .ok_or_else(|| io::Error::other("managed TUN ingress is missing"))?;
                    let admission = crate::net::desktop::Ingress::tcp_admission(config);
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
                match crate::net::tun::start_tun_server_with_fd_ownership(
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
            let startup = crate::net::tcp::tcp_server::start_servers_with_listeners(
                config.clone(),
                resolver,
                &mut prepared.tcp,
            );
            match self.quic_retirements.track(Box::pin(startup)).await {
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
        control: Option<&crate::net::control::runtime::ControlService>,
    ) -> io::Result<()> {
        if let (Some(control), Some(generation)) = (control, &prepared.generation) {
            control.runtime.publish(generation.clone()).await?;
        }
        self.finish_activation(prepared, control).await
    }

    async fn finish_activation(
        &self,
        prepared: &PreparedServers,
        control: Option<&crate::net::control::runtime::ControlService>,
    ) -> io::Result<()> {
        if let Some(control) = control {
            control.runtime.resume().await?;
        }
        // Activate certificate watchers after the listeners are ready.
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
        #[cfg(unix)]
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
        #[cfg(unix)]
        for task in &self.tun {
            task.abort();
        }
        for task in &self.listeners {
            task.abort();
        }
    }
}

#[cfg(any(test, feature = "network-fixtures"))]
struct ConfigWatches {
    cache_dir: Option<PathBuf>,
    configs: Vec<PathBuf>,
    active: Vec<PathBuf>,
    candidate: Vec<PathBuf>,
    recovery: Vec<PathBuf>,
    watcher: Option<RecommendedWatcher>,
    recovery_watcher: Option<RecommendedWatcher>,
    events: crate::net::file_watcher::EventFilter,
    recovery_events: crate::net::file_watcher::EventFilter,
    tx: mpsc::Sender<()>,
    recovery_tx: mpsc::Sender<()>,
    recovery_changes: mpsc::Receiver<()>,
    disabled: bool,
}

#[cfg(any(test, feature = "network-fixtures"))]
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
            events: crate::net::file_watcher::EventFilter::default(),
            recovery_events: crate::net::file_watcher::EventFilter::default(),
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
            self.watcher = Some(crate::net::file_watcher::watch_excluding(
                &paths,
                self.tx.clone(),
                self.cache_dir.as_deref(),
                cfg!(target_os = "macos").then_some(&self.events),
            )?);
            self.recovery_watcher = if self.recovery.is_empty() {
                None
            } else {
                Some(crate::net::file_watcher::watch_excluding(
                    &self.recovery,
                    self.recovery_tx.clone(),
                    self.cache_dir.as_deref(),
                    cfg!(target_os = "macos").then_some(&self.recovery_events),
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
        self.recovery_events = crate::net::file_watcher::EventFilter::default();
        if let Err(error) = self.refresh() {
            log::warn!("Could not refresh config dependency watches: {error}");
        }
    }

    #[cfg(all(test, feature = "network-fixtures"))]
    async fn changed(&mut self, changes: &mut mpsc::Receiver<()>) {
        tokio::select! {
            _ = changes.recv() => {},
            _ = self.recovery_changes.recv() => {},
        }
    }

    #[cfg(all(test, feature = "network-fixtures"))]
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

#[cfg(unix)]
#[cfg(any(test, feature = "network-fixtures"))]
struct ShutdownSignals {
    interrupt: tokio::signal::unix::Signal,
    terminate: tokio::signal::unix::Signal,
}

#[cfg(unix)]
#[cfg(any(test, feature = "network-fixtures"))]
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

#[cfg(windows)]
#[cfg(any(test, feature = "network-fixtures"))]
struct ShutdownSignals(tokio::signal::windows::CtrlC);

#[cfg(windows)]
#[cfg(any(test, feature = "network-fixtures"))]
impl ShutdownSignals {
    fn new() -> io::Result<Self> {
        tokio::signal::windows::ctrl_c().map(Self)
    }
    async fn recv(&mut self) {
        self.0.recv().await;
    }
}

#[cfg(any(test, feature = "network-fixtures"))]
struct ReloadSignal {
    #[cfg(unix)]
    signal: tokio::signal::unix::Signal,
}

#[cfg(any(test, feature = "network-fixtures"))]
impl ReloadSignal {
    fn new() -> io::Result<Self> {
        Ok(Self {
            #[cfg(unix)]
            signal: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?,
        })
    }

    async fn recv(&mut self) {
        #[cfg(unix)]
        {
            self.signal.recv().await;
        }
        #[cfg(not(unix))]
        std::future::pending::<()>().await;
    }
}

#[cfg(any(test, feature = "network-fixtures"))]
#[path = "process/fixture.rs"]
mod fixture;
#[cfg(any(test, feature = "network-fixtures"))]
pub(crate) use fixture::run;

async fn wait_with_reconciliation<T>(
    change: impl std::future::Future<Output = T>,
    network: &mut crate::net::desktop::NetworkSession,
) -> io::Result<Option<T>> {
    tokio::pin!(change);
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

async fn remote_rule_change(prepared: &mut PreparedServers) {
    #[cfg(unix)]
    prepared
        .remote_rules
        .changed(&prepared.dns, prepared.validated.global_limits)
        .await;
    #[cfg(not(unix))]
    {
        let _ = prepared;
        std::future::pending::<()>().await;
    }
}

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
            // Desktop configuration is owned by the application transaction.
            Ok((configs.to_vec(), false))
        } else {
            // File drivers also observe edits when a remote rule refresh triggers
            // a reload. Only the data source differs; activation stays in this actor.
            Ok((config::load_config_files(&self.paths).await?, true))
        }
    }

    fn discovered(&self, paths: &[PathBuf], recovery: &[PathBuf], root: Option<&Path>) {
        #[cfg(any(test, feature = "network-fixtures"))]
        if let Some(watches) = &self.watches {
            // Install recovery watches before reading candidate dependencies.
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
    static TEST_CONTROL: std::cell::RefCell<Option<crate::net::control::runtime::ControlService>>;
}

struct PendingReload {
    configs: Vec<Config>,
    dependencies: Vec<PathBuf>,
    selection: Option<std::sync::Arc<crate::net::control::selection::SelectionView>>,
    #[cfg(unix)]
    descriptors:
        std::collections::HashMap<std::os::fd::RawFd, std::sync::Arc<std::os::fd::OwnedFd>>,
}

/// The network actor owns preparation, admission and retirement. Every spawned
/// connection belongs to the active session lifetime.
pub(crate) struct NetworkProcess {
    source: ConfigSource,
    pending_reload: Option<PendingReload>,
    cancelled: tokio_util::sync::CancellationToken,
    configs: Vec<Config>,
    prepared: PreparedServers,
    running: RunningServers,
    lifetime: crate::net::network_tasks::NetworkLifetime,
    network: crate::net::desktop::NetworkSession,
    control: Option<crate::net::control::runtime::ControlService>,
    api: Option<crate::net::clash_api::ApiService>,
    reconnecting: bool,
    network_state: tokio::sync::watch::Sender<crate::net::session::NetworkState>,
    recovery_started: Option<std::time::Instant>,
    failed: bool,
}

impl NetworkProcess {
    pub(crate) async fn start(
        mut configs: Vec<Config>,
        cancelled: &tokio_util::sync::CancellationToken,
        network_state: tokio::sync::watch::Sender<crate::net::session::NetworkState>,
        source: ConfigSource,
    ) -> io::Result<Self> {
        #[cfg(unix)]
        let descriptors = duplicate_tun_fds(&mut configs)?;
        let lifetime = crate::net::network_tasks::NetworkLifetime::default();
        let prepared_network = lifetime
            .scope(crate::net::desktop::NetworkSession::prepare(&configs))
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
                let mut discovered = |paths: &[PathBuf], recovery: &[PathBuf], root: Option<&Path>| {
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
                    _ = cancelled.cancelled() => return Err(io::Error::new(io::ErrorKind::Interrupted,"startup cancelled")),
                    result = preparation => result?,
                };
                #[cfg(unix)]
                prepared.tun_fds.extend(descriptors);
                network.prepare_network().await?;
                #[cfg(target_os = "linux")]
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
                            crate::net::clash_api::ApiService::start(control.runtime.clone())
                                .await?,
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
            process.set_network_state(crate::net::session::NetworkState::Running);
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

    fn set_network_state(&self, state: crate::net::session::NetworkState) {
        self.network_state.send_if_modified(|current| {
            if *current == state {
                false
            } else {
                *current = state;
                true
            }
        });
    }

    async fn reload(&mut self, mut configs: Vec<Config>, duplicate: bool) -> io::Result<()> {
        #[cfg(unix)]
        let descriptors = if duplicate {
            duplicate_tun_fds(&mut configs)?
        } else {
            self.prepared.tun_fds.clone()
        };
        #[cfg(not(unix))]
        let _ = duplicate;
        let mut pending = PendingReload {
            configs,
            dependencies: Vec::new(),
            selection: None,
            #[cfg(unix)]
            descriptors,
        };
        if self.reconnecting {
            // No bootstrap or listener activation is attempted while offline. A bad
            // candidate cannot overwrite either the accepted or last queued config.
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
            #[cfg(unix)]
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
        #[cfg(unix)]
        candidate.tun_fds.extend(descriptors);
        candidate.tcp =
            TcpListeners::prepare(&candidate.validated.configs, &self.prepared.tcp, &[])?;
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
                                crate::net::session::NetworkState::Reconnecting
                            } else {
                                crate::net::session::NetworkState::WaitingForNetwork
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
        use crate::net::session::NetworkState;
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
        use crate::net::session::NetworkState;
        self.pause_for_recovery().await?;
        // Keep capture installed while the physical network is absent. Starting
        // listeners here would publish an active generation before connectivity
        // returns and repeatedly rebuild its DNS/transport pools while offline.
        if !self.network.available() {
            log::info!(target: "aerobox::network", "Network recovery waiting for a physical route");
            return Ok(());
        }
        self.lifetime = crate::net::network_tasks::NetworkLifetime::default();
        let lifetime = (*self.lifetime).clone();
        let pending = self.pending_reload.take();
        let repairing = pending.is_some();
        // A successful offline reload has already been accepted by the caller.
        // Keep that candidate until it activates or a later accepted reload replaces
        // it; reporting Running with the previous configuration would be misleading.
        let retry = pending.as_ref().map(|pending| PendingReload {
            configs: pending.configs.clone(),
            dependencies: pending.dependencies.clone(),
            selection: pending.selection.clone(),
            #[cfg(unix)]
            descriptors: pending.descriptors.clone(),
        });
        let result = lifetime
            .scope(async {
                if let Some(pending) = pending {
                    // Repair must not require the previous DNS bootstrap to recover.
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
        self.set_network_state(crate::net::session::NetworkState::Stopped);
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

    #[cfg(unix)]
    fn rule_cache_state(&self) -> crate::net::session::RuleCacheState {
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
        crate::net::session::RuleCacheState {
            lease: self.prepared.cache_lease.clone(),
            paths,
        }
    }

    /// Queries must not cancel an in-flight remote rule refresh. Commands that
    /// replace its configuration or physical network are returned to the actor.
    fn query(
        command: crate::net::session::Command,
        control: Option<&crate::net::control::runtime::ControlService>,
        lifetime: &crate::net::network_tasks::NetworkLifetime,
        #[cfg(unix)] cache: &crate::net::session::RuleCacheState,
    ) -> Option<crate::net::session::Command> {
        use crate::net::session::Command;
        let command = requests::query(command, control.map(|control| &control.runtime))?;
        match command {
            #[cfg(unix)]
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
                    let query = crate::net::control::probes::ProbeQuery::parse(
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
                        // The probe belongs to the active physical network;
                        // stopping or changing that network cancels it and
                        // releases its reply without blocking this actor.
                        lifetime.spawn(async move {
                            let result = tokio::select! {
                                biased;
                                _ = reply.closed() => return,
                                result = crate::net::control::probes::probe(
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
        mut commands: mpsc::Receiver<crate::net::session::Command>,
        _lease: crate::net::session::SessionLease,
    ) -> io::Result<()> {
        use crate::net::session::Command;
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
            // Stats/connection polling must not restart the recovery delay each
            // time it wins select. Only completed recovery attempts move this date.
            let mut retry_at = tokio::time::Instant::now() + Duration::from_secs(2);
            loop {
                let event = {
                    #[cfg(unix)]
                    let cache = self.rule_cache_state();
                    // Keep the same download future across dashboard queries and
                    // irrelevant network notifications. Recreating it on every
                    // poll starves any download slower than the polling interval.
                    let refresh = self.lifetime.scope(remote_rule_change(&mut self.prepared));
                    tokio::pin!(refresh);
                    loop {
                        let event = tokio::select! {
                            biased;
                            error = self.running.tun_failure(), if !self.reconnecting => Event::Failed(error),
                            _ = self.network.changed() => Event::Network,
                            _ = tokio::time::sleep_until(retry_at), if self.reconnecting && self.network.available() => Event::Retry,
                            _ = &mut refresh, if !self.reconnecting => Event::Rules,
                            // Check network work between queued transactions as well.
                            // New mutations received during a slow transaction must
                            // not keep an earlier physical network change waiting.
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
                                    #[cfg(unix)]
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
        // Keep exclusive session ownership until connections and cleanup drivers
        // have finished.
        drop(_lease);
        result
    }
}

#[cfg(unix)]
fn duplicate_tun_fds(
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
#[path = "../../tests/network/cases/retention/process.rs"]
mod retention_tests;

#[cfg(all(test, feature = "network-fixtures"))]
mod tests;

#[cfg(test)]
mod session_tests;
