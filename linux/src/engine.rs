mod backup;
mod commit;
mod connections;
mod desktop;
mod lifecycle;
mod probes;
mod rules;
mod settings;
mod subscriptions;
#[cfg(test)]
mod tests;
mod tun;
pub use crate::net::runtime::session::ConnectionSnapshot;
use crate::{
    model::{self, NodeSelection, RoutingMode, Settings, State, Store},
    network, platform,
    runtime::{self, Prepared, Session},
};
use anyhow::{Context, Result, bail, ensure};
pub use desktop::{DashboardSample, HomeState, WindowGeometry};
pub use probes::{NodeTestBatch, NodeTestResult};
use reqwest::blocking::Client;
use serde_json::Value;
use std::{
    collections::HashMap,
    fs,
    io::Read,
    mem::DropGuard,
    num::NonZeroU16,
    path::{Path, PathBuf},
    process::Child,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

#[derive(Clone, Debug, Default)]
pub struct NetworkStatus {
    pub running: bool,
    pub network_state: crate::net::runtime::session::NetworkState,
    pub generation: Option<u64>,
    pub uptime: u64,
    pub proxy: bool,
}
#[derive(Clone, Debug)]
pub struct SubscriptionNode {
    pub subscription_id: String,
    pub node_tag: String,
    pub protocol: String,
    pub selected: bool,
    pub delay_ms: Option<u64>,
}
#[derive(Default)]
struct Running {
    session: Option<Arc<Session>>,
    prepared: Option<Prepared>,
    started: Option<Instant>,
    generation: Option<u64>,
    delays: HashMap<NodeSelection, u64>,
}
pub struct Service {
    this: Weak<Self>,
    changes: tokio::sync::watch::Sender<u64>,
    store: Mutex<Store>,
    local_port: NonZeroU16,
    desktop: desktop::DesktopState,
    running: Mutex<Running>,
    operation: Mutex<()>,
    logs: Arc<crate::logs::Logs>,
    proxy: Mutex<Option<platform::ProxySnapshot>>,
    proxy_active: AtomicBool,
    closing: AtomicBool,
    authorization: Mutex<Option<Child>>,
    authorization_operation: Mutex<()>,
    desired_running: AtomicBool,
    subscriptions: Mutex<HashMap<String, SubscriptionAttempt>>,
    subscription_revision: AtomicU64,
    next_generation: AtomicU64,
    starting: Mutex<Option<crate::net::runtime::session::CancellationToken>>,
    probes: Arc<Mutex<probes::ProbeRegistry>>,
}
#[derive(Default)]
struct SubscriptionAttempt {
    pending: bool,
    failed_at: Option<Instant>,
}
impl Service {
    pub fn new(store: Store) -> Arc<Self> {
        Self::with_local_port(store, NonZeroU16::new(2080).unwrap())
    }
    /// Isolated service instances and benchmarks can select a private local
    /// endpoint. This is not a persisted preference or an application option.
    pub fn with_local_port(store: Store, local_port: NonZeroU16) -> Arc<Self> {
        network::ensure_tls_provider();
        let logs = Arc::new(crate::logs::Logs::new(
            &store.dir,
            store.state.settings.log_level.as_filter(),
        ));
        runtime::configure_logging(&store.state.settings, &logs);
        let desktop = desktop::DesktopState::new(&store.dir, logs.clone());
        Arc::new_cyclic(|this| Self {
            this: this.clone(),
            changes: tokio::sync::watch::channel(0).0,
            store: Mutex::new(store),
            local_port,
            desktop,
            running: Mutex::new(Running::default()),
            operation: Mutex::new(()),
            logs,
            proxy: Mutex::new(None),
            proxy_active: AtomicBool::new(false),
            closing: AtomicBool::new(false),
            authorization: Mutex::new(None),
            authorization_operation: Mutex::new(()),
            desired_running: AtomicBool::new(false),
            subscriptions: Mutex::new(HashMap::new()),
            subscription_revision: AtomicU64::new(0),
            next_generation: AtomicU64::new(1),
            starting: Mutex::new(None),
            probes: Arc::new(Mutex::new(probes::ProbeRegistry::default())),
        })
    }
    pub fn local_proxy_port(&self) -> u16 {
        self.local_port.get()
    }
    pub fn shutdown(&self) -> Result<()> {
        self.closing.store(true, Ordering::SeqCst);
        self.cancel_authorization();
        self.stop()
    }
    pub fn dir(&self) -> PathBuf {
        self.store.lock().unwrap().dir.clone()
    }
    /// Readers keep a consistent view without copying node data or holding the store lock.
    pub fn snapshot(&self) -> Arc<State> {
        self.store.lock().unwrap().state.clone()
    }
    pub fn update(&self, edit: impl FnOnce(&mut State) -> Result<()>) -> Result<()> {
        self.write_store(|store| store.update(edit))
    }

    fn write_store(&self, write: impl FnOnce(&mut Store) -> Result<()>) -> Result<()> {
        let settings = {
            let mut store = self.store.lock().unwrap();
            write(&mut store)?;
            store.state.settings.clone()
        };
        runtime::configure_logging(&settings, &self.logs);
        self.cancel_node_tests();
        self.changed();
        Ok(())
    }
    /// Coalesced notifications: slow views read the latest state without building
    /// an unbounded queue of obsolete snapshots.
    pub fn subscribe_changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.changes.subscribe()
    }
    fn changed(&self) {
        self.changes
            .send_modify(|revision| *revision = revision.wrapping_add(1));
    }
    pub fn log(&self, line: impl Into<String>) {
        self.logs.push(log::Level::Info, &line.into());
    }
    pub fn log_error(&self, line: impl Into<String>) {
        self.logs.push(log::Level::Error, &line.into());
    }
    pub fn logs(&self) -> String {
        self.logs.text()
    }
    pub fn logs_revision(&self) -> u64 {
        self.logs.revision()
    }
    pub fn clear_logs(&self) {
        self.logs.clear();
    }
    fn network_state_dir(&self) -> PathBuf {
        self.dir().join("network")
    }
    pub fn status(&self) -> NetworkStatus {
        let run = self.running.lock().unwrap();
        let running = run
            .session
            .as_ref()
            .is_some_and(|session| session.is_running());
        NetworkStatus {
            running,
            network_state: run
                .session
                .as_ref()
                .map_or_default(|session| session.network_state()),
            generation: run.generation.filter(|_| running),
            uptime: run
                .started
                .filter(|_| running)
                .map_or(0, |at| at.elapsed().as_secs()),
            proxy: self.proxy_active.load(Ordering::SeqCst),
        }
    }
    pub fn generate_current(&self) -> Result<Value> {
        serde_json::to_value(self.prepare_current(&self.snapshot())?.config)
            .context("导出运行配置失败")
    }
    fn prepare_current(&self, state: &State) -> Result<Prepared> {
        runtime::prepare(state, &self.dir(), self.local_port)
    }
    pub fn check_current(&self) -> Result<()> {
        let _op = self.operation.lock().unwrap();
        let prepared = self.prepare_current(&self.snapshot())?;
        let cancelled = crate::net::runtime::session::CancellationToken::new();
        *self.starting.lock().unwrap() = Some(cancelled.clone());
        let _clear = DropGuard::new((), |()| {
            self.starting.lock().unwrap().take();
        });
        runtime::executor().block_on(self.fetch_missing_rules(&prepared, &cancelled))?;
        ensure!(!cancelled.is_cancelled(), "检查已取消");
        runtime::executor()
            .block_on(Session::check(prepared.config))
            .context("运行配置检查失败")
    }
    pub fn check(&self, config: &Value) -> Result<()> {
        runtime::executor()
            .block_on(Session::check(runtime::parse(config)?))
            .context("运行配置检查失败")
    }
    pub fn runtime_mode(&self) -> RoutingMode {
        self.running
            .lock()
            .unwrap()
            .prepared
            .as_ref()
            .map(|p| p.settings.routing_mode)
            .unwrap_or_else(|| self.settings().routing_mode)
    }
    pub fn set_routing_mode(&self, mode: &str) -> Result<()> {
        let mode: RoutingMode = mode.parse()?;
        let _op = self.operation.lock().unwrap();
        let before = self.snapshot();
        let mut candidate = (*before).clone();
        candidate.settings.routing_mode = mode;
        self.commit_state(&before, candidate)
    }
    fn client_with_timeout(&self, timeout: Duration) -> Result<Client> {
        network::client(self.download_proxy_port(), timeout)
    }
    fn download_proxy_port(&self) -> Option<NonZeroU16> {
        // A runtime that has not been cleaned up keeps downloads on its proxy;
        // a failed listener must not silently send a request directly.
        self.running
            .lock()
            .unwrap()
            .prepared
            .as_ref()
            .map(|_| self.local_port)
    }
    fn client(&self) -> Result<Client> {
        self.client_with_timeout(Duration::from_secs(60))
    }
    fn download(
        &self,
        url: &str,
        user_agent: &str,
    ) -> Result<(Vec<u8>, reqwest::header::HeaderMap)> {
        let parsed = url::Url::parse(url)?;
        ensure!(
            ["http", "https"].contains(&parsed.scheme()),
            "仅支持 HTTP / HTTPS 地址"
        );
        let r = self
            .client()?
            .get(url)
            .header(reqwest::header::USER_AGENT, user_agent)
            .send()
            .map_err(|error| anyhow::anyhow!(network::request_failure(&error)))?
            .error_for_status()
            .map_err(|error| anyhow::anyhow!(network::request_failure(&error)))?;
        let headers = r.headers().clone();
        let mut bytes = vec![];
        const MAX_DOWNLOAD_BYTES: usize = 32 * 1024 * 1024;
        r.take(MAX_DOWNLOAD_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= MAX_DOWNLOAD_BYTES, "下载超过 32 MiB");
        Ok((bytes, headers))
    }

    pub fn subscription_revision(&self) -> u64 {
        self.subscription_revision.load(Ordering::SeqCst)
    }
}
impl Drop for Service {
    fn drop(&mut self) {
        self.probes.lock().unwrap().cancel();
        if let Some(session) = self.running.get_mut().unwrap().session.take() {
            let _ = runtime::executor().block_on(session.shutdown());
        }
        if let Some(snapshot) = self.proxy.get_mut().unwrap().take() {
            let _ = snapshot.restore();
        }
    }
}

pub(crate) fn read_bounded_local_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    ensure!(file.metadata()?.is_file(), "来源必须是普通文件");
    let mut bytes = Vec::new();
    file.take(max_bytes as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= max_bytes,
        "文件超过 {} MiB 大小限制",
        max_bytes / (1024 * 1024)
    );
    Ok(bytes)
}
