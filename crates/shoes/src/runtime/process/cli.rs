//! CLI process driver, config file watches, and UNIX signal handling.

use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use notify::RecommendedWatcher;
use tokio::sync::mpsc;

use crate::config;
use crate::transport::tcp::tcp_server::TcpListeners;

use super::{
    RELOAD_DEBOUNCE, RunningServers, prepare_tracking, remote_rule_change, wait_with_reconciliation,
};

pub(super) struct ConfigWatches {
    cache_dir: Option<PathBuf>,
    configs: Vec<PathBuf>,
    active: Vec<PathBuf>,
    candidate: Vec<PathBuf>,
    recovery: Vec<PathBuf>,
    watcher: Option<RecommendedWatcher>,
    recovery_watcher: Option<RecommendedWatcher>,
    tx: mpsc::Sender<()>,
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) recovery_tx: mpsc::Sender<()>,
    pub(super) recovery_changes: mpsc::Receiver<()>,
    disabled: bool,
}

impl ConfigWatches {
    pub(super) fn new(paths: &[String], tx: mpsc::Sender<()>, disabled: bool) -> io::Result<Self> {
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

    pub(super) fn refresh(&mut self) -> io::Result<()> {
        if !self.disabled {
            let paths: Vec<_> = self
                .configs
                .iter()
                .chain(&self.active)
                .chain(&self.candidate)
                .collect();
            // Construct the replacement before dropping the old watches.
            self.watcher = Some(crate::runtime::file_watcher::watch_excluding(
                &paths,
                self.tx.clone(),
                self.cache_dir.as_deref(),
            )?);
            self.recovery_watcher = if self.recovery.is_empty() {
                None
            } else {
                Some(crate::runtime::file_watcher::watch_excluding(
                    &self.recovery,
                    self.recovery_tx.clone(),
                    self.cache_dir.as_deref(),
                )?)
            };
        }
        Ok(())
    }

    pub(super) fn discovered(
        &mut self,
        paths: &[PathBuf],
        recovery: &[PathBuf],
        cache_dir: Option<&Path>,
    ) {
        self.cache_dir = cache_dir.map(Path::to_path_buf);
        self.candidate = paths.to_vec();
        self.recovery = recovery.to_vec();
        if let Err(error) = self.refresh() {
            log::warn!("Could not refresh config dependency watches: {error}");
        }
    }

    pub(super) fn activated(&mut self, paths: &[PathBuf]) {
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

    pub(super) async fn changed(&mut self, changes: &mut mpsc::Receiver<()>) {
        tokio::select! {
            _ = changes.recv() => {},
            _ = self.recovery_changes.recv() => {},
        }
    }

    pub(super) async fn debounce(&mut self, changes: &mut mpsc::Receiver<()>) {
        loop {
            tokio::select! {
                biased;
                _ = self.changed(changes) => {},
                _ = tokio::time::sleep(RELOAD_DEBOUNCE) => return,
            }
        }
    }
}

pub(super) struct ShutdownSignals {
    interrupt: tokio::signal::unix::Signal,
    terminate: tokio::signal::unix::Signal,
}

impl ShutdownSignals {
    pub(super) fn new() -> io::Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        Ok(Self {
            interrupt: signal(SignalKind::interrupt())?,
            terminate: signal(SignalKind::terminate())?,
        })
    }

    pub(super) async fn recv(&mut self) {
        tokio::select! {
            _ = self.interrupt.recv() => {},
            _ = self.terminate.recv() => {},
        }
    }
}

pub(super) struct ReloadSignal {
    signal: tokio::signal::unix::Signal,
}

impl ReloadSignal {
    pub(super) fn new() -> io::Result<Self> {
        Ok(Self {
            signal: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?,
        })
    }

    pub(super) async fn recv(&mut self) {
        self.signal.recv().await;
    }
}

#[cfg(any(test, feature = "standalone"))]
pub async fn run(paths: Vec<String>, dry_run: bool, no_reload: bool) -> io::Result<()> {
    if dry_run {
        let configs = config::load_config_files(&paths).await?;
        super::validate_configs(&paths, configs, &mut |_, _, _| {}).await?;
        println!("Configuration valid");
        return Ok(());
    }
    let mut shutdown = ShutdownSignals::new()?;
    let mut reload = ReloadSignal::new()?;
    let mut network = crate::platform::desktop::NetworkSession::default();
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

pub(super) async fn run_inner(
    paths: Vec<String>,
    no_reload: bool,
    control: &mut Option<crate::runtime::control::runtime::ControlService>,
    api: &mut Option<crate::clash_api::ApiService>,
    network: &mut crate::platform::desktop::NetworkSession,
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
    let mut lifetime = crate::runtime::network_tasks::NetworkLifetime::default();
    *network = lifetime
        .scope(crate::platform::desktop::NetworkSession::prepare(&configs))
        .await?;
    if !network.monitors_underlay() {
        lifetime = crate::runtime::network_tasks::NetworkLifetime::untracked();
    }
    let mut discovered = |paths: &[PathBuf], recovery: &[PathBuf], root: Option<&Path>| {
        watches.discovered(paths, recovery, root)
    };
    let topology = network.topology();
    let mut prepared = tokio::select! {
        biased;
        _ = shutdown.recv() => return Ok(()),
        result = Box::pin(lifetime.scope(prepare_tracking(&paths, configs, None, &mut discovered, control, &topology, false))) => result?,
    };
    network.prepare_network().await?;
    #[cfg(all(feature = "desktop-linux", target_os = "linux"))]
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
                lifetime = crate::runtime::network_tasks::NetworkLifetime::default();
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
                lifetime.scope(prepare_tracking(&paths, configs, Some(&prepared), &mut discovered, control, &topology, false)).await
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
