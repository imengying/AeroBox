use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[cfg(any(test, feature = "network-fixtures"))]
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

mod cli;
mod embedded;
mod network;
mod requests;

#[cfg(feature = "network-fixtures")]
#[path = "process/fixture.rs"]
mod fixture;

pub use cli::run;
pub(crate) use embedded::{EmbeddedProcess, check_embedded, check_embedded_document};
#[cfg(feature = "network-fixtures")]
pub(crate) use fixture::run_fixture;
pub(crate) use network::{ConfigSource, NetworkProcess, check_session};

#[cfg(test)]
use cli::run_inner;
#[cfg(any(test, feature = "network-fixtures"))]
use cli::{ConfigWatches, ReloadSignal, ShutdownSignals};
#[cfg(feature = "network-fixtures")]
use network::ConfigEvent;
#[cfg(test)]
use network::TEST_CONTROL;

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
    #[cfg(all(feature = "desktop-linux", target_os = "linux"))]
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
    let generation = if let (Some((id, _rules)), Some(catalog)) =
        (control_generation, validated.catalog.take())
    {
        let _leaf_udp_support = crate::control::catalog::leaf_udp_support(&catalog)?;
        let generation = std::sync::Arc::new(crate::control::runtime::Generation {
            id,
            catalog,
            #[cfg(any(test, feature = "clash-api"))]
            rules: _rules,
            #[cfg(any(test, feature = "clash-api"))]
            leaf_udp_support: _leaf_udp_support,
            probes: crate::control::probes::ProbeState::new(
                dns.get_or_create_default(),
                dns.forbidden_ranges().to_vec(),
            ),
        });
        #[cfg(feature = "clash-api")]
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
        #[cfg(all(feature = "desktop-linux", target_os = "linux"))]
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
                #[cfg(all(feature = "desktop-linux", target_os = "linux"))]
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

#[cfg(test)]
mod session_tests;
