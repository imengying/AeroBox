//! Desktop/session-owned network process actor (`NetworkProcess`).

use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::sync::mpsc;

use crate::config::{self, Config};
use crate::transport::tcp::tcp_server::TcpListeners;

#[cfg(any(test, feature = "network-fixtures"))]
use super::ConfigWatches;
#[cfg(feature = "tun")]
use super::duplicate_embedded_tun_fds;
use super::{
    PreparedServers, RunningServers, load_candidate, prepare_tracking, remote_rule_change,
    requests, validate_configs, wait_with_reconciliation,
};

pub(crate) async fn check_session(configs: Vec<Config>) -> io::Result<()> {
    validate_configs(&[], configs, &mut |_, _, _| {})
        .await
        .map(|_| ())
}

#[derive(Default)]
pub(crate) struct ConfigSource {
    pub(super) paths: Vec<String>,
    #[cfg(any(test, feature = "network-fixtures"))]
    pub(super) watches: Option<std::sync::Arc<parking_lot::Mutex<ConfigWatches>>>,
    #[cfg(feature = "network-fixtures")]
    pub(super) events: Option<mpsc::UnboundedSender<ConfigEvent>>,
}

#[cfg(feature = "network-fixtures")]
pub(super) enum ConfigEvent {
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
        if let Some(watches) = &self.watches {
            watches.lock().activated(paths);
        }
        #[cfg(feature = "network-fixtures")]
        if let Some(events) = &self.events {
            let _ = events.send(ConfigEvent::Activated);
        }
        let _ = paths;
    }

    fn waiting(&self) {
        #[cfg(feature = "network-fixtures")]
        if let Some(events) = &self.events {
            let _ = events.send(ConfigEvent::Waiting);
        }
    }

    fn rejected(&self, error: &io::Error, status: &str) {
        log::warn!(target: "aerobox::network", "Reload rejected; {status}: {error}");
        #[cfg(feature = "network-fixtures")]
        if let Some(events) = &self.events {
            let _ = events.send(ConfigEvent::Rejected(format!(
                "Reload rejected; {status}: {error}"
            )));
        }
    }

    fn recovered(&self) {
        #[cfg(feature = "network-fixtures")]
        if let Some(events) = &self.events {
            let _ = events.send(ConfigEvent::Recovered);
        }
    }
}

#[cfg(test)]
tokio::task_local! {
    pub(super) static TEST_CONTROL: std::cell::RefCell<Option<crate::runtime::control::runtime::ControlService>>;
}

struct PendingReload {
    configs: Vec<Config>,
    dependencies: Vec<PathBuf>,
    selection: Option<std::sync::Arc<crate::runtime::control::selection::SelectionView>>,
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
    lifetime: crate::runtime::network_tasks::NetworkLifetime,
    network: crate::platform::desktop::NetworkSession,
    control: Option<crate::runtime::control::runtime::ControlService>,
    api: Option<crate::clash_api::ApiService>,
    reconnecting: bool,
    network_state: tokio::sync::watch::Sender<crate::runtime::session::NetworkState>,
    recovery_started: Option<std::time::Instant>,
    failed: bool,
}

impl NetworkProcess {
    pub(crate) async fn start(
        #[cfg_attr(not(feature = "tun"), allow(unused_mut))] mut configs: Vec<Config>,
        cancelled: &tokio_util::sync::CancellationToken,
        network_state: tokio::sync::watch::Sender<crate::runtime::session::NetworkState>,
        source: ConfigSource,
    ) -> io::Result<Self> {
        #[cfg(feature = "tun")]
        let descriptors = duplicate_embedded_tun_fds(&mut configs)?;
        let lifetime = crate::runtime::network_tasks::NetworkLifetime::default();
        let prepared_network = lifetime
            .scope(crate::platform::desktop::NetworkSession::prepare_monitored(
                &configs,
            ))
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
                let preparation = prepare_tracking(
                    &source.paths,
                    configs.clone(),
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
                #[cfg(all(feature = "desktop-linux", target_os = "linux"))]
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
            process.set_network_state(crate::runtime::session::NetworkState::Running);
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

    fn set_network_state(&self, state: crate::runtime::session::NetworkState) {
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
        let preparation = self.lifetime.scope(prepare_tracking(
            &source.paths,
            configs.clone(),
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
                                crate::runtime::session::NetworkState::Reconnecting
                            } else {
                                crate::runtime::session::NetworkState::WaitingForNetwork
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
        use crate::runtime::session::NetworkState;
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
        use crate::runtime::session::NetworkState;
        self.pause_for_recovery().await?;
        if !self.network.available() {
            log::info!(target: "aerobox::network", "Network recovery waiting for a physical route");
            return Ok(());
        }
        self.lifetime = crate::runtime::network_tasks::NetworkLifetime::default();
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
        self.set_network_state(crate::runtime::session::NetworkState::Stopped);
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

    fn rule_cache_state(&self) -> crate::runtime::session::RuleCacheState {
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
        crate::runtime::session::RuleCacheState {
            lease: self.prepared.cache_lease.clone(),
            paths,
        }
    }

    fn query(
        command: crate::runtime::session::Command,
        control: Option<&crate::runtime::control::runtime::ControlService>,
        lifetime: &crate::runtime::network_tasks::NetworkLifetime,
        cache: &crate::runtime::session::RuleCacheState,
    ) -> Option<crate::runtime::session::Command> {
        use crate::runtime::session::Command;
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
                    let query = crate::runtime::control::probes::ProbeQuery::parse(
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
                                result = crate::runtime::control::probes::probe(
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
        mut commands: mpsc::Receiver<crate::runtime::session::Command>,
        _lease: crate::runtime::session::SessionLease,
    ) -> io::Result<()> {
        use crate::runtime::session::Command;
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
