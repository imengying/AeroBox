//! Embedded process actor (Android/in-process host).

use std::io;
use std::time::Duration;

use tokio::sync::mpsc;

use crate::config::{self, Config};
use crate::transport::tcp::tcp_server::TcpListeners;

#[cfg(feature = "tun")]
use super::duplicate_embedded_tun_fds;
use super::{
    PreparedServers, RunningServers, prepare_tracking, remote_rule_change, validate_configs,
};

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
        crate::network::rule_set::validate_remote_paths(&mut configs, &[])?;
        let memory = crate::network::rule_set::validation_sources(&mut configs)?;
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
            crate::runtime::control::validation::validate_resources(&validated)?;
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
    lifetime: crate::runtime::network_tasks::NetworkLifetime,
    network: crate::platform::desktop::NetworkSession,
    control: Option<crate::runtime::control::runtime::ControlService>,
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
        let lifetime = crate::runtime::network_tasks::NetworkLifetime::default();
        let prepared_network = tokio::select! {
            biased;
            _ = cancellation.cancelled() => Err(cancelled()),
            result = Box::pin(lifetime.scope(crate::platform::desktop::NetworkSession::prepare(&configs))) => result,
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
                let mut prepared = prepare_tracking(
                    &[],
                    configs.clone(),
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
            .scope(prepare_tracking(
                &[],
                configs.clone(),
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
        self.lifetime = crate::runtime::network_tasks::NetworkLifetime::default();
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

    fn flows(&self) -> io::Result<&crate::runtime::control::flows::FlowRegistry> {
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
                        let query = crate::runtime::control::probes::ProbeQuery::parse(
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
                                let result = crate::runtime::control::probes::probe(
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
