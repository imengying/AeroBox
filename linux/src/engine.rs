mod desktop;
mod probes;
pub use crate::net::session::ConnectionSnapshot;
use crate::{
    model::{self, NodeSelection, RuleSet, Settings, State, Store, atomic_write, now, pretty},
    network, platform,
    runtime::{self, Prepared, Session},
    subscription,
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
    process::{Child, Command},
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

#[derive(Clone, Debug, Default)]
pub struct NetworkStatus {
    pub running: bool,
    pub network_state: crate::net::session::NetworkState,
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
    starting: Mutex<Option<crate::net::session::CancellationToken>>,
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
        let logs = Arc::new(crate::logs::Logs::new(
            &store.dir,
            store
                .state
                .settings
                .log_level
                .parse()
                .unwrap_or(log::LevelFilter::Error),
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
    pub fn snapshot(&self) -> State {
        self.store.lock().unwrap().state.clone()
    }
    pub fn update(&self, edit: impl FnOnce(&mut State) -> Result<()>) -> Result<()> {
        let settings = {
            let mut store = self.store.lock().unwrap();
            store.update(edit)?;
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
    pub fn recover_tun_state(&self) -> Result<()> {
        let _op = self.operation.lock().unwrap();
        // Startup recovery can finish after the user has already started a session.
        if self.running.lock().unwrap().session.is_some() || !self.tun_available()? {
            return Ok(());
        }
        let directory = self.network_state_dir();
        runtime::executor()
            .block_on(crate::net::desktop::linux::cleanup_in(&directory))
            .with_context(|| format!("恢复虚拟网卡状态失败（{}）", directory.display()))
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
        let cancelled = crate::net::session::CancellationToken::new();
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
    pub fn start(&self) -> Result<()> {
        ensure!(!self.closing.load(Ordering::SeqCst), "应用正在退出");
        self.desired_running.store(true, Ordering::SeqCst);
        let _op = self.operation.lock().unwrap();
        if self.status().running {
            return Ok(());
        }
        let state = self.snapshot();
        let prepared = self.prepare_current(&state)?;
        self.start_config_locked(prepared, state.settings.system_proxy)?;
        self.collect_rules();
        Ok(())
    }
    fn start_config_locked(&self, prepared: Prepared, proxy: bool) -> Result<()> {
        self.cancel_node_tests();
        ensure!(
            self.desired_running.load(Ordering::SeqCst) && !self.closing.load(Ordering::SeqCst),
            "启动已取消"
        );
        self.ensure_tun_available(&prepared.settings)?;
        crate::net::session::set_state_directory(self.network_state_dir())?;
        runtime::configure(&prepared.settings, &self.logs);
        let cancelled = crate::net::session::CancellationToken::new();
        *self.starting.lock().unwrap() = Some(cancelled.clone());
        if !self.desired_running.load(Ordering::SeqCst) {
            cancelled.cancel();
        }
        let started = runtime::executor().block_on(async {
            self.fetch_missing_rules(&prepared, &cancelled).await?;
            Ok::<_, anyhow::Error>(
                Session::start_cancellable(prepared.config.clone(), cancelled).await?,
            )
        });
        self.starting.lock().unwrap().take();
        let session = Arc::new(started.context("启动失败")?);
        if !self.desired_running.load(Ordering::SeqCst) || self.closing.load(Ordering::SeqCst) {
            runtime::executor().block_on(session.shutdown())?;
            bail!("启动已取消");
        }
        let generation = self.next_generation.fetch_add(1, Ordering::SeqCst);
        let stopped = session.stopped();
        let mut network_changes = session.subscribe_network_state();
        *self.running.lock().unwrap() = Running {
            session: Some(session),
            prepared: Some(prepared),
            started: Some(Instant::now()),
            generation: Some(generation),
            delays: HashMap::new(),
        };
        if let Err(error) = self.set_proxy(proxy) {
            let cleanup = self.stop_locked();
            return Err(error.context(format!("设置系统代理失败；清理结果：{cleanup:?}")));
        }
        let service = self.this.clone();
        let observer = service.clone();
        runtime::executor().spawn(async move {
            while network_changes.changed().await.is_ok() {
                let state = *network_changes.borrow_and_update();
                let Some(service) = observer.upgrade() else {
                    break;
                };
                if service.running.lock().unwrap().generation != Some(generation) {
                    break;
                }
                service.changed();
                if state == crate::net::session::NetworkState::Stopped {
                    break;
                }
            }
        });
        runtime::executor().spawn(async move {
            stopped.await;
            let _ = tokio::task::spawn_blocking(move || {
                let Some(service) = service.upgrade() else {
                    return;
                };
                let _op = service.operation.lock().unwrap();
                // A delayed exit from the old session must not stop its replacement.
                if service.running.lock().unwrap().generation != Some(generation) {
                    return;
                }
                if let Err(error) = service.stop_locked() {
                    service.log_error(format!("清理连接失败：{error:#}"));
                }
            })
            .await;
        });
        self.changed();
        Ok(())
    }
    pub fn stop(&self) -> Result<()> {
        self.desired_running.store(false, Ordering::SeqCst);
        self.cancel_node_tests();
        if let Some(cancelled) = self.starting.lock().unwrap().as_ref() {
            cancelled.cancel();
        }
        let _op = self.operation.lock().unwrap();
        self.stop_locked()?;
        self.collect_rules();
        Ok(())
    }
    fn stop_locked(&self) -> Result<()> {
        self.cancel_node_tests();
        let restore = self.restore_proxy();
        let session = self.running.lock().unwrap().session.clone();
        let stopped = session.map_or(Ok(()), |session| {
            runtime::executor().block_on(session.shutdown())
        });
        *self.running.lock().unwrap() = Running::default();
        self.changed();
        stopped?;
        restore
    }
    fn session(&self) -> Result<Arc<Session>> {
        self.running
            .lock()
            .unwrap()
            .session
            .clone()
            .filter(|session| session.is_running())
            .context("请先启动连接")
    }
    fn running_config(&self) -> Result<Prepared> {
        self.running
            .lock()
            .unwrap()
            .prepared
            .clone()
            .context("请先启动连接")
    }
    pub fn set_proxy(&self, enabled: bool) -> Result<()> {
        if !enabled {
            return self.restore_proxy();
        }
        let mut saved = self.proxy.lock().unwrap();
        ensure!(self.status().running, "请先启动连接");
        if saved.is_some() && platform::verify_proxy(self.local_port)? {
            return Ok(());
        }
        if let Some(snapshot) = saved.as_ref() {
            snapshot.restore()?;
        }
        *saved = None;
        self.proxy_active.store(false, Ordering::SeqCst);
        let snapshot = platform::enable_proxy(self.local_port)?;
        *saved = Some(snapshot);
        self.proxy_active.store(true, Ordering::SeqCst);
        self.changed();
        Ok(())
    }
    fn restore_proxy(&self) -> Result<()> {
        let mut saved = self.proxy.lock().unwrap();
        if let Some(snapshot) = &*saved {
            snapshot.restore()?;
            *saved = None;
            self.proxy_active.store(false, Ordering::SeqCst);
            self.changed();
        }
        Ok(())
    }
    pub fn set_system_proxy_enabled(&self, enabled: bool) -> Result<()> {
        let _op = self.operation.lock().unwrap();
        let before = self.snapshot();
        let mut candidate = before.clone();
        candidate.settings.system_proxy = enabled;
        self.commit_state(&before, candidate)
    }
    pub fn runtime_mode(&self) -> String {
        self.running
            .lock()
            .unwrap()
            .prepared
            .as_ref()
            .map(|p| p.settings.routing_mode.clone())
            .unwrap_or_else(|| self.settings().routing_mode)
    }
    pub fn set_routing_mode(&self, mode: &str) -> Result<()> {
        ensure!(matches!(mode, "rule" | "global"), "无效的出站模式");
        let _op = self.operation.lock().unwrap();
        let before = self.snapshot();
        let mut candidate = before.clone();
        candidate.settings.routing_mode = mode.into();
        self.commit_state(&before, candidate)
    }
    pub fn connections(&self) -> Result<Vec<ConnectionSnapshot>> {
        let _op = self.operation.lock().unwrap();
        let prepared = self.running_config()?;
        let mut connections = runtime::executor()
            .block_on(self.session()?.connections())?
            .connections;
        let mut names = HashMap::from([
            ("proxy".to_owned(), "代理".to_owned()),
            ("direct".to_owned(), "直连".to_owned()),
            ("DIRECT".to_owned(), "直连".to_owned()),
        ]);
        for (selection, node) in &prepared.nodes {
            names.insert(node.tag.clone(), selection.node_tag.clone());
            names.insert(
                format!("{}-transport", node.tag),
                selection.node_tag.clone(),
            );
        }
        for connection in &mut connections {
            for chain in &mut connection.chains {
                if let Some(name) = names.get(chain) {
                    chain.clone_from(name);
                }
            }
        }
        Ok(connections)
    }
    pub fn close_connection(&self, id: &str) -> Result<()> {
        runtime::executor().block_on(self.session()?.close_connection(id.into()))?;
        Ok(())
    }
    pub fn close_all_connections(&self) -> Result<()> {
        runtime::executor().block_on(self.session()?.close_all())?;
        Ok(())
    }
    pub fn traffic(&self) -> Result<crate::traffic::Counters> {
        let stats = runtime::executor().block_on(self.session()?.stats())?;
        Ok(crate::traffic::Counters {
            download: stats.download_total,
            upload: stats.upload_total,
            connections: stats.active_connections,
        })
    }
    pub fn subscription_nodes(&self, id: &str) -> Result<Vec<SubscriptionNode>> {
        let state = self.snapshot();
        let sub = state
            .subscriptions
            .iter()
            .find(|s| s.id == id)
            .context("订阅不存在")?;
        let run = self.running.lock().unwrap();
        let prepared = run
            .prepared
            .as_ref()
            .filter(|_| run.session.as_ref().is_some_and(|c| c.is_running()));
        Ok(model::selectable_nodes(&sub.nodes)
            .map(|source| {
                let tag = source["tag"].as_str().unwrap_or_default();
                let key = NodeSelection {
                    subscription_id: id.into(),
                    node_tag: tag.into(),
                };
                let available = prepared
                    .is_some_and(|p| p.nodes.get(&key).is_some_and(|n| n.source == *source));
                let selected = prepared.map_or(
                    state.settings.active_subscription == id
                        && sub.selected_node.as_deref() == Some(tag),
                    |p| available && p.selected_node.as_ref() == Some(&key),
                );
                SubscriptionNode {
                    subscription_id: id.into(),
                    node_tag: tag.into(),
                    protocol: source["type"].as_str().unwrap_or_default().into(),
                    selected,
                    delay_ms: run.delays.get(&key).copied(),
                }
            })
            .collect())
    }
    pub fn select_subscription(&self, id: &str) -> Result<()> {
        let _op = self.operation.lock().unwrap();
        let before = self.snapshot();
        let mut candidate = before.clone();
        ensure!(
            candidate
                .subscriptions
                .iter()
                .any(|s| s.id == id && model::has_selectable_node(&s.nodes)),
            "此订阅没有可连接节点"
        );
        candidate.settings.active_subscription = id.into();
        self.commit_state(&before, candidate)
    }
    pub fn select_subscription_node(&self, id: &str, tag: &str) -> Result<()> {
        let _op = self.operation.lock().unwrap();
        let before = self.snapshot();
        let mut candidate = before.clone();
        let sub = candidate
            .subscriptions
            .iter_mut()
            .find(|s| s.id == id)
            .context("订阅不存在")?;
        ensure!(
            model::selectable_nodes(&sub.nodes).any(|n| n["tag"] == tag),
            "节点不存在"
        );
        sub.selected_node = Some(tag.into());
        candidate.settings.active_subscription = id.into();
        self.commit_state(&before, candidate)
    }
    pub fn apply_settings(&self, settings: Settings) -> Result<()> {
        settings.validate()?;
        let _op = self.operation.lock().unwrap();
        let before = self.snapshot();
        let mut candidate = before.clone();
        candidate.settings = settings;
        self.commit_state(&before, candidate)
    }

    pub fn export_backup(&self, path: &Path) -> Result<()> {
        let _op = self.operation.lock().unwrap();
        let mut state = self.snapshot();
        for rule in &mut state.rulesets {
            if !rule.binary && rule.is_remote() {
                rule.content = serde_json::from_slice(&self.rule_bytes(rule)?)?;
            }
        }
        crate::backup::export(path, &state, |rule| self.rule_bytes(rule).ok())
    }

    pub fn restore_backup(&self, path: &Path) -> Result<(usize, usize)> {
        let (imported, files) = crate::backup::read(path)?;
        let _op = self.operation.lock().unwrap();
        self.restore_backup_locked(imported, files)
    }

    fn restore_backup_locked(
        &self,
        imported: State,
        files: HashMap<String, Vec<u8>>,
    ) -> Result<(usize, usize)> {
        let before = self.snapshot();
        let (candidate, files) = crate::backup::merge(&before, imported, files)?;
        // Only new IDs are written during a merge; rollback can safely remove
        // these files without touching an existing resource's cached bytes.
        let store = self.store.lock().unwrap();
        let mut installed = DropGuard::new(Vec::<PathBuf>::new(), |paths| {
            for path in paths {
                let _ = fs::remove_file(path);
            }
        });
        for rule in &candidate.rulesets {
            if let Some(bytes) = files.get(&rule.id) {
                let path = store.rule_path(rule);
                ensure!(!path.exists(), "规则集缓存已存在：{}", rule.name);
                crate::model::atomic_write(&path, bytes, 0o600)
                    .with_context(|| format!("无法写入规则集「{}」", rule.name))?;
                installed.push(path);
            } else if rule.is_remote()
                && !rule.binary
                && !before.rulesets.iter().any(|current| current.id == rule.id)
            {
                // The backup contains a validated snapshot, including empty
                // JSON rules. Install it explicitly so updated=0 cannot turn
                // a restored empty snapshot into a first-download placeholder.
                let path = runtime::remote_rule_path(rule, &store.dir);
                ensure!(!path.exists(), "规则集缓存已存在：{}", rule.name);
                crate::model::atomic_write(&path, &serde_json::to_vec(&rule.content)?, 0o600)?;
                installed.push(path);
            }
        }
        drop(store);
        self.commit_state(&before, candidate)?;
        DropGuard::dismiss(installed);
        let counts = (
            self.snapshot().subscriptions.len() - before.subscriptions.len(),
            self.snapshot().rulesets.len() - before.rulesets.len(),
        );
        self.log("备份已合并恢复");
        Ok(counts)
    }

    pub fn apply_settings_form(&self, previous: Settings, settings: Settings) -> Result<()> {
        let _op = self.operation.lock().unwrap();
        self.apply_settings_form_locked(previous, settings)
    }

    fn apply_settings_form_locked(&self, previous: Settings, settings: Settings) -> Result<()> {
        settings.validate()?;
        let before = self.snapshot();
        ensure!(
            before.settings == previous,
            "其他操作已更改设置，请重新打开设置页后再保存"
        );
        let mut candidate = before.clone();
        candidate.settings = settings;
        self.commit_state(&before, candidate)
    }

    pub fn reset_settings(&self, previous: Settings) -> Result<()> {
        let _op = self.operation.lock().unwrap();
        self.reset_settings_locked(previous)
    }

    fn reset_settings_locked(&self, previous: Settings) -> Result<()> {
        let before = self.snapshot();
        ensure!(
            before.settings == previous,
            "其他操作已更改设置，请重新打开设置页后再保存"
        );
        let mut candidate = before.clone();
        candidate.settings = Settings {
            // These describe the local desktop and the live resource selection,
            // not preference defaults. Resources themselves remain untouched.
            active_subscription: before.settings.active_subscription.clone(),
            routing_mode: before.settings.routing_mode.clone(),
            ..Settings::default()
        };
        self.commit_state(&before, candidate)
    }

    pub fn autostart_enabled(&self) -> bool {
        platform::autostart_enabled()
    }

    pub fn save_form(&self, previous: Settings, settings: Settings, login: bool) -> Result<()> {
        let _op = self.operation.lock().unwrap();
        platform::with_autostart(login, || {
            self.apply_settings_form_locked(previous, settings)
        })
    }

    pub fn reset_form(&self, previous: Settings, login: bool) -> Result<()> {
        let _op = self.operation.lock().unwrap();
        platform::with_autostart(login, || self.reset_settings_locked(previous))
    }

    pub fn restore_backup_form(&self, path: &Path, login: bool) -> Result<(usize, usize)> {
        let (imported, files) = crate::backup::read(path)?;
        let _op = self.operation.lock().unwrap();
        platform::with_autostart(login, || self.restore_backup_locked(imported, files))
    }

    pub fn network_info_updates(
        &self,
        progress: impl Fn(&network::NetworkInfo),
    ) -> Result<network::NetworkInfo> {
        let generation = self.status().generation;
        let revision = self.subscription_revision();
        let settings = self.snapshot().settings;
        let client = network::exit_client(self.download_proxy_port())?;
        let info = network::detect(client, settings.ipv6, |info| {
            if self.status().generation == generation && self.subscription_revision() == revision {
                progress(info);
            }
        })?;
        ensure!(
            self.status().generation == generation && self.subscription_revision() == revision,
            "连接已变化，请重新检测"
        );
        Ok(info)
    }
    pub fn diagnose_connection(&self) -> Result<String> {
        let generation = self.status().generation.context("请先启动连接")?;
        let prepared = self.running_config()?;
        let server = format!("127.0.0.1:{}", self.local_port);
        let reachable =
            std::net::TcpStream::connect_timeout(&server.parse()?, Duration::from_secs(2)).is_ok();
        let mut lines = vec![
            format!(
                "本地入口：{}",
                if reachable {
                    "可连接"
                } else {
                    "连接失败"
                }
            ),
            format!("出站模式：{}", prepared.settings.routing_mode),
            format!(
                "系统代理：{}",
                if platform::verify_proxy(self.local_port)? {
                    "已指向 AeroBox"
                } else {
                    "未指向 AeroBox"
                }
            ),
        ];
        let client = self.client_with_timeout(Duration::from_secs(10))?;
        for (name, url) in [
            ("HTTP", "http://www.gstatic.com/generate_204"),
            ("HTTPS", prepared.settings.test_url.as_str()),
        ] {
            let start = Instant::now();
            let result = client
                .get(url)
                .send()
                .and_then(reqwest::blocking::Response::error_for_status);
            lines.push(match result {
                Ok(response) => format!(
                    "{name}：成功（{}，{} ms）",
                    response.status(),
                    start.elapsed().as_millis()
                ),
                Err(e) => format!("{name}：{}", network::request_failure(&e)),
            });
        }
        ensure!(
            self.status().generation == Some(generation),
            "检测期间连接已变化，请重试"
        );
        Ok(lines.join("\n"))
    }
    pub fn memory_usage(&self) -> network::MemoryUsage {
        network::memory_usage()
    }
    fn ensure_tun_available(&self, settings: &Settings) -> Result<()> {
        if settings.tun_enabled {
            ensure!(
                self.tun_available()?,
                "虚拟网卡需要网络管理权限，请从首页启用并授权"
            );
        }
        Ok(())
    }
    pub fn tun_available(&self) -> Result<bool> {
        Ok(crate::privileges::available()?)
    }
    pub fn authorize_tun(&self) -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        let executable = std::env::current_exe()?.canonicalize()?;
        let metadata = fs::metadata(&executable)?;
        ensure!(
            metadata.is_file() && metadata.mode() & 0o022 == 0,
            "应用文件不能由其他用户修改"
        );
        if let Some(parent) = executable.parent() {
            let parent_meta = fs::metadata(parent)?;
            ensure!(
                parent_meta.mode() & 0o022 == 0,
                "应用所在目录不能由其他用户修改"
            );
        }
        let pkexec = crate::net::desktop::linux::command::executable("pkexec")
            .context("请先安装 polkit 授权工具")?;
        let setcap = crate::net::desktop::linux::command::executable("setcap")
            .context("请先安装 libcap 工具")?;
        self.wait_for_authorization(
            Command::new(pkexec)
                .arg(setcap)
                .arg("cap_net_admin,cap_net_raw+ep")
                .arg(&executable),
        )?;
        ensure!(!self.closing.load(Ordering::SeqCst), "应用正在退出");
        crate::privileges::activate_desktop().context("启动网络权限助手失败")?;
        Ok(())
    }

    fn wait_for_authorization(&self, command: &mut Command) -> Result<()> {
        let _operation = self.authorization_operation.lock().unwrap();
        {
            let mut child = self.authorization.lock().unwrap();
            ensure!(!self.closing.load(Ordering::SeqCst), "应用正在退出");
            *child = Some(command.spawn().context("无法启动权限授权")?);
        }
        let _cleanup = DropGuard::new((), |()| self.cancel_authorization());
        loop {
            ensure!(!self.closing.load(Ordering::SeqCst), "应用正在退出");
            let status = self
                .authorization
                .lock()
                .unwrap()
                .as_mut()
                .context("虚拟网卡授权已取消")?
                .try_wait()
                .context("无法读取权限授权结果")?;
            if let Some(status) = status {
                ensure!(status.success(), "虚拟网卡授权未完成");
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn cancel_authorization(&self) {
        let child = self.authorization.lock().unwrap().take();
        if let Some(mut child) = child {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
    pub fn set_tun_enabled(&self, enabled: bool) -> Result<()> {
        let needs_authorization = enabled && !self.tun_available()?;
        self.change_tun(enabled, needs_authorization, || self.authorize_tun())
    }
    fn change_tun(
        &self,
        enabled: bool,
        needs_authorization: bool,
        authorize: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        ensure!(!self.closing.load(Ordering::SeqCst), "应用正在退出");
        if needs_authorization {
            authorize()?;
        }
        ensure!(!self.closing.load(Ordering::SeqCst), "应用正在退出");
        let _op = self.operation.lock().unwrap();
        let before = self.snapshot();
        let mut candidate = before.clone();
        candidate.settings.tun_enabled = enabled;
        candidate.settings.validate()?;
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
    async fn fetch_missing_rules(
        &self,
        prepared: &Prepared,
        cancelled: &crate::net::session::CancellationToken,
    ) -> Result<()> {
        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(60))
            .connect_timeout(Duration::from_secs(5))
            .user_agent(concat!("AeroBox/", env!("AEROBOX_VERSION")));
        if let Some(port) = self.download_proxy_port() {
            builder = builder.proxy(network::local_proxy(port)?);
        }
        let client = builder.build()?;
        for source in prepared
            .config
            .iter()
            .filter_map(|entry| match entry {
                crate::net::config::Config::RuleSourceGroup(group) => Some(&group.rules),
                _ => None,
            })
            .flatten()
            .filter_map(|entry| match entry {
                crate::net::rules::Expression::Source(source) if source.url.is_some() => {
                    Some(source)
                }
                _ => None,
            })
        {
            let path = &source.path;
            if path.exists() {
                continue;
            }
            let binary = source.format == Some(crate::net::rule_set::Format::Srs);
            let request = async {
                let mut response = client
                    .get(source.url.as_deref().unwrap())
                    .send()
                    .await
                    .and_then(reqwest::Response::error_for_status)
                    .map_err(|e| {
                        anyhow::anyhow!("规则下载失败：{}", network::request_failure(&e))
                    })?;
                let mut bytes = Vec::new();
                while let Some(chunk) = response.chunk().await.map_err(|e| {
                    anyhow::anyhow!("规则下载失败：{}", network::request_failure(&e))
                })? {
                    ensure!(
                        bytes.len() + chunk.len() <= 32 * 1024 * 1024,
                        "规则文件超过32 MiB"
                    );
                    bytes.extend_from_slice(&chunk);
                }
                crate::net::rule_set::validate_bytes(&bytes, binary)?;
                atomic_write(path, &bytes, 0o600)
            };
            tokio::select! {
                biased;
                _=cancelled.cancelled()=>bail!("启动已取消"),
                result=request=>result?,
            }
        }
        Ok(())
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
            .map_err(reqwest::Error::without_url)?
            .error_for_status()
            .map_err(reqwest::Error::without_url)?;
        let headers = r.headers().clone();
        let mut bytes = vec![];
        const MAX_DOWNLOAD_BYTES: usize = 32 * 1024 * 1024;
        r.take(MAX_DOWNLOAD_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= MAX_DOWNLOAD_BYTES, "下载超过 32 MiB");
        Ok((bytes, headers))
    }
    pub fn update_subscription(&self, id: &str) -> Result<()> {
        ensure!(self.begin_subscription_update(id, false)?, "订阅正在更新");
        self.finish_subscription_update(id)
    }

    pub fn save_subscription(
        &self,
        original: &model::Subscription,
        next: model::Subscription,
    ) -> Result<()> {
        let _op = self.operation.lock().unwrap();
        let before = self.snapshot();
        let current = before
            .subscriptions
            .iter()
            .find(|sub| sub.id == original.id)
            .context("订阅已被删除，请重新打开编辑器")?;
        // Downloaded nodes and quota are live data, not form fields. Preserve
        // them while still rejecting a source/settings edit from an old form.
        ensure!(
            current.name == original.name
                && current.source == original.source
                && current.auto_update == original.auto_update
                && current.update_interval_minutes == original.update_interval_minutes,
            "订阅在编辑期间已被修改，请重新打开编辑器"
        );
        let mut candidate = before.clone();
        let target = candidate
            .subscriptions
            .iter_mut()
            .find(|sub| sub.id == original.id)
            .context("订阅已被删除")?;
        let mut next = next;
        copy_subscription_data(&mut next, current);
        next.selected_node = current.selected_node.clone();
        if next.source != current.source {
            next.updated = 0;
        }
        *target = next;
        self.commit_state(&before, candidate)
    }

    pub fn save_subscription_nodes(
        &self,
        original: &model::Subscription,
        nodes: Vec<Value>,
    ) -> Result<()> {
        model::validate_nodes(&nodes)?;
        ensure!(model::has_selectable_node(&nodes), "订阅没有可连接节点");
        let mut next = original.clone();
        next.nodes = nodes;
        next.import_issues.clear();
        next.updated = now();
        self.apply_subscription_update(&original.id, original, &next)
    }

    pub fn import_subscription(&self, mut sub: model::Subscription) -> Result<()> {
        if !sub.source.trim().is_empty() {
            ensure!(
                !self
                    .snapshot()
                    .subscriptions
                    .iter()
                    .any(|existing| existing.source == sub.source),
                "此订阅已导入"
            );
            self.fetch_subscription(&mut sub, true)?;
        } else {
            ensure!(!sub.nodes.is_empty(), "订阅没有节点");
            model::validate_nodes(&sub.nodes)?;
            sub.updated = now();
        }
        ensure!(model::has_selectable_node(&sub.nodes), "订阅没有可连接节点");
        let name = sub.name.clone();
        let _op = self.operation.lock().unwrap();
        let before = self.snapshot();
        ensure!(
            sub.source.is_empty() || !before.subscriptions.iter().any(|s| s.source == sub.source),
            "此订阅已导入"
        );
        let mut candidate = before.clone();
        candidate.subscriptions.push(sub);
        self.commit_state(&before, candidate)?;
        self.log(format!("订阅「{name}」已导入"));
        Ok(())
    }

    /// Save an applied change only if its source state still matches.
    fn persist_if_current(&self, before: &State, candidate: State) -> Result<()> {
        self.update(|state| {
            ensure!(
                state.settings == before.settings
                    && state.subscriptions == before.subscriptions
                    && state.rulesets == before.rulesets,
                "数据在操作期间已改变，请重试"
            );
            *state = candidate;
            Ok(())
        })
    }

    /// Runtime changes and persistence form one transaction. Rollback restores
    /// both the effective route and the desktop proxy on any failed save.
    fn commit_state(&self, before: &State, mut candidate: State) -> Result<()> {
        candidate.normalize_selection();
        candidate.validate()?;
        let rules_changed = before.rulesets != candidate.rulesets;
        let old = self
            .status()
            .running
            .then(|| self.running_config())
            .transpose()?;
        let old_proxy = self.status().proxy;
        let new_proxy = if before.settings.system_proxy == candidate.settings.system_proxy {
            old_proxy
        } else {
            candidate.settings.system_proxy
        };
        let next = if old.is_some() && !candidate.settings.active_subscription.is_empty() {
            Some(
                match old
                    .as_ref()
                    .and_then(|previous| previous.with_selection(&candidate))
                {
                    Some(selected) => selected,
                    None => self.prepare_current(&candidate)?,
                },
            )
        } else {
            None
        };
        let mut changed = false;
        let apply = (|| -> Result<()> {
            if let Some(previous) = &old {
                if let Some(next) = &next {
                    self.ensure_tun_available(&next.settings)?;
                    if !next.same_config(previous)
                        || next.settings.dns_cache != previous.settings.dns_cache
                    {
                        let cancelled = crate::net::session::CancellationToken::new();
                        *self.starting.lock().unwrap() = Some(cancelled.clone());
                        let _clear = DropGuard::new((), |()| {
                            self.starting.lock().unwrap().take();
                        });
                        if !self.desired_running.load(Ordering::SeqCst) {
                            cancelled.cancel();
                        }
                        if !previous.same_transports(next) {
                            runtime::executor()
                                .block_on(self.fetch_missing_rules(next, &cancelled))?;
                        }
                        ensure!(self.desired_running.load(Ordering::SeqCst), "操作已取消");
                        // Reload validates and compiles once inside the session.
                        // A topology restart needs preflight before stopping the
                        // old listeners; a selector update needs neither.
                        if previous.requires_restart(next) {
                            runtime::executor().block_on(Session::check(next.config.clone()))?;
                        }
                        changed = true;
                        self.replace_running(next.clone())?;
                    } else {
                        runtime::configure(&next.settings, &self.logs);
                        self.running.lock().unwrap().prepared = Some(next.clone());
                    }
                    if changed || new_proxy != old_proxy {
                        self.set_proxy(new_proxy)?;
                    }
                } else {
                    changed = true;
                    self.stop_locked()?;
                }
            }
            self.persist_if_current(before, candidate)
        })();
        if let Err(error) = apply {
            if let Some(previous) = old {
                let restore = (|| -> Result<()> {
                    if changed {
                        if self.status().running {
                            self.replace_running(previous)?;
                        } else {
                            self.start_config_locked(previous, old_proxy)?;
                        }
                    } else {
                        runtime::configure(&previous.settings, &self.logs);
                        self.running.lock().unwrap().prepared = Some(previous);
                    }
                    self.set_proxy(old_proxy)
                })();
                if let Err(restore) = restore {
                    let _ = self.stop_locked();
                    return Err(error.context(format!("恢复原连接失败：{restore:#}")));
                }
            }
            return Err(error.context("未保存更改"));
        }
        if self.snapshot().settings.active_subscription.is_empty() {
            self.desired_running.store(false, Ordering::SeqCst);
        }
        self.subscription_revision.fetch_add(1, Ordering::SeqCst);
        if rules_changed {
            self.collect_rules();
        }
        self.changed();
        Ok(())
    }

    /// Called with the application operation lock, after rollback is no longer
    /// needed. A live session contributes its active and pending dependencies.
    fn collect_rules(&self) {
        let result = (|| -> Result<()> {
            let dir = self.dir();
            if !dir.join("rules").exists() {
                return Ok(());
            }
            let session = self.running.lock().unwrap().session.clone();
            let (lease, paths) = if let Some(session) = session {
                let state = runtime::executor().block_on(session.rule_cache_state())?;
                (state.lease.context("网络运行未持有规则缓存")?, state.paths)
            } else {
                let cache = dir.join("rules/cache");
                crate::net::rule_updater::create_cache_directory(&cache)?;
                (
                    Arc::new(crate::net::rule_updater::cache_lease(&cache)?),
                    vec![],
                )
            };
            runtime::collect_rules(&self.snapshot(), &dir, &lease, paths)
        })();
        if let Err(error) = result {
            self.log_error(format!("暂未清理闲置规则文件：{error:#}"));
        }
    }
    fn replace_running(&self, next: Prepared) -> Result<()> {
        let previous = self.running_config()?;
        if previous.requires_restart(&next) {
            let proxy = self.status().proxy;
            self.stop_locked()?;
            return self.start_config_locked(next, proxy);
        }
        let selected = next
            .selected_node
            .as_ref()
            .and_then(|key| next.nodes.get(key));
        let session = self.session()?;
        runtime::configure(&next.settings, &self.logs);
        let result = if previous.same_transports(&next)
            && previous.nodes == next.nodes
            && previous.settings.dns_cache == next.settings.dns_cache
        {
            runtime::executor().block_on(session.select(
                "proxy".into(),
                selected.context("缺少选中节点")?.tag.clone(),
            ))
        } else {
            runtime::executor().block_on(session.reload(next.config.clone()))
        };
        if let Err(error) = result {
            runtime::configure(&previous.settings, &self.logs);
            return Err(error.into());
        }
        runtime::executor().block_on(session.close_all())?;
        let mut run = self.running.lock().unwrap();
        run.prepared = Some(next);
        run.delays.clear();
        Ok(())
    }
    pub fn apply_ruleset_enabled(&self, id: &str, enabled: bool) -> Result<()> {
        let _op = self.operation.lock().unwrap();
        let before = self.snapshot();
        let mut candidate = before.clone();
        candidate
            .rulesets
            .iter_mut()
            .find(|r| r.id == id)
            .context("规则集不存在")?
            .enabled = enabled;
        self.commit_state(&before, candidate)
    }

    pub fn save_ruleset(&self, mut rule: RuleSet) -> Result<()> {
        let original = self
            .snapshot()
            .rulesets
            .into_iter()
            .find(|r| r.id == rule.id);
        // Editing a delivery address or format must validate that source now.
        // Seeding its new cache with the previous source's bytes would report
        // success while continuing to apply old rules until the next update.
        let downloaded = if !rule.source.is_empty()
            && original.as_ref().map_or(!rule.is_remote(), |r| {
                r.source != rule.source || r.binary != rule.binary
            }) {
            Some(self.download_rule(&mut rule)?)
        } else {
            None
        };
        let _op = self.operation.lock().unwrap();
        let before = self.snapshot();
        if downloaded.is_some() {
            ensure!(
                before.rulesets.iter().find(|r| r.id == rule.id) == original.as_ref(),
                "规则集下载期间被编辑，请重试"
            );
        }
        let mut candidate = before.clone();
        if let Some(existing) = candidate.rulesets.iter_mut().find(|r| r.id == rule.id) {
            if downloaded.is_some() || existing.content != rule.content {
                rule.updated = now().max(existing.updated.saturating_add(1));
            }
            *existing = rule.clone();
        } else {
            candidate.rulesets.push(rule.clone());
        }
        if let Some(bytes) = downloaded {
            self.commit_rule_download(&before, candidate, &rule, &bytes)
        } else {
            self.commit_state(&before, candidate)
        }
    }

    pub fn delete_resource(&self, kind: &str, id: &str) -> Result<()> {
        let _op = self.operation.lock().unwrap();
        let before = self.snapshot();
        let mut candidate = before.clone();
        model::remove_resource(&mut candidate, kind, id)?;
        self.commit_state(&before, candidate)
    }

    pub fn subscription_revision(&self) -> u64 {
        self.subscription_revision.load(Ordering::SeqCst)
    }

    pub fn update_due_subscriptions(&self) -> Result<usize> {
        let mut updated = 0;
        for subscription in self.snapshot().subscriptions {
            if self.begin_subscription_update(&subscription.id, true)?
                && self.finish_subscription_update(&subscription.id).is_ok()
            {
                updated += 1;
            }
        }
        Ok(updated)
    }

    fn begin_subscription_update(&self, id: &str, only_due: bool) -> Result<bool> {
        let mut attempts = self.subscriptions.lock().unwrap();
        let subscription = self
            .snapshot()
            .subscriptions
            .into_iter()
            .find(|sub| sub.id == id)
            .context("订阅不存在")?;
        let attempt = attempts.entry(id.into()).or_default();
        if attempt.pending {
            return Ok(false);
        }
        if only_due
            && (!subscription.auto_update
                || subscription.source.trim().is_empty()
                || now().saturating_sub(subscription.updated)
                    < u64::from(subscription.update_interval_minutes) * 60
                || attempt
                    .failed_at
                    .is_some_and(|at| at.elapsed() < Duration::from_secs(300)))
        {
            return Ok(false);
        }
        attempt.pending = true;
        Ok(true)
    }

    fn finish_subscription_update(&self, id: &str) -> Result<()> {
        let result = self.update_subscription_inner(id);
        let mut attempts = self.subscriptions.lock().unwrap();
        let attempt = attempts.entry(id.into()).or_default();
        attempt.pending = false;
        attempt.failed_at = result.as_ref().err().map(|_| Instant::now());
        drop(attempts);
        if let Err(error) = &result {
            let name = self
                .snapshot()
                .subscriptions
                .into_iter()
                .find(|sub| sub.id == id)
                .map(|sub| sub.name)
                .unwrap_or_else(|| id.to_owned());
            self.log_error(format!("订阅「{name}」更新失败：{error:#}"));
        }
        result
    }

    fn update_subscription_inner(&self, id: &str) -> Result<()> {
        let original = self
            .snapshot()
            .subscriptions
            .into_iter()
            .find(|s| s.id == id)
            .context("订阅不存在")?;
        let mut sub = original.clone();
        self.fetch_subscription(&mut sub, false)?;
        self.apply_subscription_update(id, &original, &sub)
    }

    fn fetch_subscription(&self, sub: &mut model::Subscription, importing: bool) -> Result<()> {
        ensure!(!sub.source.trim().is_empty(), "请填写订阅来源");
        (sub.upload, sub.download, sub.total, sub.expires) = (0, 0, 0, 0);
        let bytes = if model::is_online_source(&sub.source) {
            let (bytes, headers) = self.download(&sub.source, subscription::USER_AGENT)?;
            if importing {
                if sub.name == "新订阅"
                    && let Some(title) = headers
                        .get("profile-title")
                        .and_then(|value| value.to_str().ok())
                {
                    let decoded = title.strip_prefix("base64:").and_then(|encoded| {
                        use base64::Engine;
                        base64::engine::general_purpose::STANDARD
                            .decode(encoded)
                            .ok()
                            .and_then(|bytes| String::from_utf8(bytes).ok())
                    });
                    let title = decoded.as_deref().unwrap_or(title).trim();
                    if !title.is_empty() && !title.starts_with("base64:") {
                        sub.name = title.to_owned();
                    }
                }
                if sub.update_interval_minutes == model::UPDATE_INTERVAL_DEFAULT_MINUTES
                    && let Some(hours) = headers
                        .get("profile-update-interval")
                        .and_then(|value| value.to_str().ok())
                        .and_then(|value| value.parse::<u32>().ok())
                        .filter(|hours| (1..=168).contains(hours))
                {
                    sub.update_interval_minutes = hours * 60;
                }
            }
            if let Some(info) = headers
                .get("subscription-userinfo")
                .and_then(|h| h.to_str().ok())
            {
                for part in info.split(';') {
                    if let Some((k, v)) = part.trim().split_once('=') {
                        let n = v.parse().unwrap_or(0);
                        match k {
                            "upload" => sub.upload = n,
                            "download" => sub.download = n,
                            "total" => sub.total = n,
                            "expire" => sub.expires = n,
                            _ => {}
                        }
                    }
                }
            };
            bytes
        } else {
            read_bounded_local_file(Path::new(&sub.source), 32 * 1024 * 1024)
                .context("无法读取订阅文件")?
        };
        let (mut nodes, skipped) = subscription::parse_with_skips(std::str::from_utf8(&bytes)?)?;
        if model::is_online_source(&sub.source) {
            for node in &mut nodes {
                strip_untrusted_local_paths(node);
            }
        }
        if !skipped.is_empty() {
            self.log(format!(
                "订阅「{}」{}",
                sub.name,
                subscription::skipped_summary(&skipped)
            ));
        }
        sub.nodes = nodes;
        sub.import_issues = skipped;
        ensure!(!sub.nodes.is_empty(), "订阅没有节点");
        model::validate_nodes(&sub.nodes)?;
        sub.updated = now();
        Ok(())
    }

    fn apply_subscription_update(
        &self,
        id: &str,
        original: &model::Subscription,
        sub: &model::Subscription,
    ) -> Result<()> {
        let _op = self.operation.lock().unwrap();
        let before = self.snapshot();
        let current = before
            .subscriptions
            .iter()
            .find(|sub| sub.id == id)
            .context("订阅已被删除")?;
        ensure!(
            current.source == original.source
                && current.updated == original.updated
                && current.nodes == original.nodes,
            "订阅在更新期间已被编辑，请重试"
        );
        let mut candidate = before.clone();
        copy_subscription_data(
            candidate
                .subscriptions
                .iter_mut()
                .find(|sub| sub.id == id)
                .unwrap(),
            sub,
        );
        self.commit_state(&before, candidate)?;
        self.log(format!("订阅「{}」更新完成", sub.name));
        Ok(())
    }
    pub fn update_all_subscriptions(&self) -> Result<usize> {
        let mut updated = 0;
        let mut errors = Vec::new();
        for subscription in self.snapshot().subscriptions {
            if subscription.source.trim().is_empty() {
                continue;
            }
            match self.update_subscription(&subscription.id) {
                Ok(()) => updated += 1,
                Err(error) => errors.push(format!("{}：{error:#}", subscription.name)),
            }
        }
        ensure!(errors.is_empty(), "{}", errors.join("\n"));
        Ok(updated)
    }
    pub fn update_ruleset(&self, id: &str) -> Result<()> {
        let mut r = self
            .snapshot()
            .rulesets
            .into_iter()
            .find(|r| r.id == id)
            .context("规则集不存在")?;
        let original_content = r.content.clone();
        let bytes = self.download_rule(&mut r)?;
        let _op = self.operation.lock().unwrap();
        let before = self.snapshot();
        let current = before
            .rulesets
            .iter()
            .find(|rule| rule.id == id)
            .context("规则集已被删除")?;
        ensure!(
            current.source == r.source
                && current.binary == r.binary
                && current.content == original_content
                && current.updated == r.updated,
            "规则集更新期间被编辑，请重试"
        );
        let mut candidate = before.clone();
        let target = candidate
            .rulesets
            .iter_mut()
            .find(|rule| rule.id == id)
            .context("规则集已被删除")?;
        target.content.clone_from(&r.content);
        // Each manual download owns a distinct immutable runtime cache, even
        // when two updates finish within the same clock second.
        target.updated = now().max(current.updated.saturating_add(1));
        let target = target.clone();
        self.commit_rule_download(&before, candidate, &target, &bytes)?;
        self.log(format!("规则集「{}」更新完成", r.name));
        Ok(())
    }

    fn download_rule(&self, rule: &mut RuleSet) -> Result<Vec<u8>> {
        ensure!(!rule.source.is_empty(), "请填写规则集来源");
        let bytes = if rule.is_remote() {
            self.download(&rule.source, concat!("AeroBox/", env!("AEROBOX_VERSION")))?
                .0
        } else {
            read_bounded_local_file(Path::new(&rule.source), 32 * 1024 * 1024)
                .context("无法读取规则文件")?
        };
        crate::net::rule_set::validate_bytes(&bytes, rule.binary)?;
        if !rule.binary {
            rule.content = serde_json::from_slice(&bytes)?;
            ensure!(rule.content["rules"].is_array(), "规则集缺少 rules 数组");
        }
        Ok(bytes)
    }

    fn commit_rule_download(
        &self,
        before: &State,
        candidate: State,
        rule: &RuleSet,
        bytes: &[u8],
    ) -> Result<()> {
        candidate.validate()?;
        let mut paths = vec![self.rule_path(rule)];
        if rule.is_remote() {
            paths.push(runtime::remote_rule_path(rule, &self.dir()));
        }
        let mut replaced = Vec::new();
        let result = (|| -> Result<()> {
            for path in paths {
                let previous = match fs::read(&path) {
                    Ok(bytes) => Some(bytes),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                    Err(error) => return Err(error.into()),
                };
                atomic_write(&path, bytes, 0o600)?;
                replaced.push((path, previous));
            }
            self.commit_state(before, candidate)
        })();
        if let Err(error) = result {
            let mut errors = Vec::new();
            for (path, previous) in replaced.into_iter().rev() {
                let restore = if let Some(bytes) = previous {
                    atomic_write(&path, &bytes, 0o600)
                } else {
                    fs::remove_file(&path).map_err(Into::into)
                };
                if let Err(restore) = restore {
                    errors.push(format!("{restore:#}"));
                }
            }
            if !errors.is_empty() {
                return Err(error.context(format!("恢复规则文件失败：{}", errors.join("; "))));
            }
            return Err(error);
        }
        Ok(())
    }
    fn rule_path(&self, r: &RuleSet) -> PathBuf {
        self.store.lock().unwrap().rule_path(r)
    }
    fn rule_bytes(&self, rule: &RuleSet) -> Result<Vec<u8>> {
        if rule.is_remote() {
            let cached = runtime::remote_rule_path(rule, &self.dir());
            if cached.exists() {
                return Ok(fs::read(cached)?);
            }
        }
        if !rule.binary {
            return Ok(serde_json::to_vec(&rule.content)?);
        }
        Ok(fs::read(self.rule_path(rule)).or_else(|_| {
            model::builtin_seed(&rule.id)
                .map(<[u8]>::to_vec)
                .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))
        })?)
    }
    pub fn rule_source(&self, id: &str) -> Result<String> {
        let rule = self
            .snapshot()
            .rulesets
            .into_iter()
            .find(|r| r.id == id)
            .context("规则集不存在")?;
        let bytes = self.rule_bytes(&rule)?;
        if !rule.binary {
            return Ok(pretty(&serde_json::from_slice::<Value>(&bytes)?));
        }
        Ok(pretty(&crate::net::rule_set::decompile_srs(&bytes)?))
    }
    pub fn save_rule_source(&self, id: &str, text: &str) -> Result<()> {
        let value: Value = serde_json::from_str(text)?;
        crate::net::rule_set::validate_bytes(text.as_bytes(), false)?;
        let _op = self.operation.lock().unwrap();
        let before = self.snapshot();
        let mut candidate = before.clone();
        let rule = candidate
            .rulesets
            .iter_mut()
            .find(|r| r.id == id)
            .context("规则集不存在")?;
        rule.binary = false;
        rule.source.clear();
        rule.content = value;
        rule.updated = now();
        self.commit_state(&before, candidate)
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
fn copy_subscription_data(target: &mut model::Subscription, source: &model::Subscription) {
    target.nodes.clone_from(&source.nodes);
    target.import_issues.clone_from(&source.import_issues);
    target.updated = source.updated;
    target.upload = source.upload;
    target.download = source.download;
    target.total = source.total;
    target.expires = source.expires;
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

fn strip_untrusted_local_paths(node: &mut Value) {
    let Some(obj) = node.as_object_mut() else {
        return;
    };
    if let Some(tls) = obj.get_mut("tls").and_then(Value::as_object_mut) {
        tls.remove("certificate_path");
        tls.remove("client_certificate_path");
        tls.remove("client_key_path");
        if let Some(ech) = tls.get_mut("ech").and_then(Value::as_object_mut) {
            ech.remove("config_path");
        }
    }
    let is_v2ray_plugin = obj
        .get("plugin")
        .and_then(Value::as_str)
        .is_some_and(|p| p.eq_ignore_ascii_case("v2ray-plugin"));
    if is_v2ray_plugin && let Some(opts) = obj.get("plugin_opts").and_then(Value::as_str) {
        let mut entries = Vec::new();
        let mut current = String::new();
        let mut escaped = false;
        for ch in opts.chars() {
            if escaped {
                current.push('\\');
                current.push(ch);
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == ';' {
                entries.push(std::mem::take(&mut current));
            } else {
                current.push(ch);
            }
        }
        if escaped {
            current.push('\\');
        }
        if !current.is_empty() {
            entries.push(current);
        }
        let filtered: Vec<_> = entries
            .into_iter()
            .filter(|entry| {
                let key = entry.split('=').next().unwrap_or("").trim();
                !key.eq_ignore_ascii_case("cert")
            })
            .collect();
        if filtered.is_empty() {
            obj.remove("plugin_opts");
        } else {
            obj.insert("plugin_opts".into(), Value::String(filtered.join(";")));
        }
    }
}

#[cfg(test)]
mod tun_activation_tests {
    use super::*;

    #[test]
    fn closing_cancels_and_reaps_pending_authorization() {
        const CHILD: &str = "AEROBOX_AUTHORIZATION_CLOSE_TEST";
        if std::env::var_os(CHILD).is_none() {
            aerobox_test_support::isolated::run_isolated(
                "engine::tun_activation_tests::closing_cancels_and_reaps_pending_authorization",
                CHILD,
                "1",
            );
            return;
        }
        let directory = tempfile::tempdir().unwrap();
        let service = Service::new(Store::open(Some(directory.path().into())).unwrap());
        let pending = service.clone();
        let worker = std::thread::spawn(move || {
            pending.wait_for_authorization(Command::new("sleep").arg("30"))
        });
        let deadline = Instant::now() + Duration::from_secs(2);
        let process = loop {
            if let Some(child) = service.authorization.lock().unwrap().as_ref() {
                break child.id();
            }
            assert!(
                Instant::now() < deadline,
                "authorization process did not start"
            );
            std::thread::sleep(Duration::from_millis(10));
        };
        service.shutdown().unwrap();
        assert!(worker.join().unwrap().is_err());
        assert!(service.authorization.lock().unwrap().is_none());
        let mut status = 0;
        assert_eq!(
            unsafe { libc::waitpid(process as i32, &mut status, libc::WNOHANG) },
            -1
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ECHILD)
        );
    }

    #[test]
    fn authorization_cancellation_and_activation_failure_keep_live_connection() {
        const CHILD: &str = "AEROBOX_AUTHORIZATION_LIFECYCLE_TEST";
        if std::env::var_os(CHILD).is_none() {
            aerobox_test_support::isolated::run_isolated(
                "engine::tun_activation_tests::authorization_cancellation_and_activation_failure_keep_live_connection",
                CHILD,
                "1",
            );
            return;
        }
        let directory = tempfile::tempdir().unwrap();
        let mut store = Store::open(Some(directory.path().into())).unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        store
            .update(|state| {
                state.settings.system_proxy = false;
                state.settings.ipv6 = false;
                state.settings.routing_mode = "global".into();
                state.settings.direct_dns = "udp://127.0.0.1:9".into();
                state.settings.remote_dns = "tcp://127.0.0.1:9".into();
                state.rulesets.clear();
                Ok(())
            })
            .unwrap();
        let service = Service::with_local_port(store, NonZeroU16::new(port).unwrap());
        service.import_subscription(model::Subscription {
            nodes: vec![serde_json::json!({"type":"socks", "tag":"test", "server":"127.0.0.1", "server_port":9})],
            ..Default::default()
        }).unwrap();
        let id = service.snapshot().subscriptions[0].id.clone();
        service.select_subscription(&id).unwrap();
        service.start().unwrap();
        let generation = service.status().generation;
        let state = serde_json::to_value(service.snapshot()).unwrap();
        assert!(
            service
                .change_tun(true, true, || bail!("cancelled"))
                .is_err()
        );
        assert_eq!(service.status().generation, generation);
        assert_eq!(serde_json::to_value(service.snapshot()).unwrap(), state);
        // A successful dialog without a usable helper fails preflight. It must
        // preserve both the current proxy and settings instead of closing the app.
        assert!(service.change_tun(true, true, || Ok(())).is_err());
        assert_eq!(service.status().generation, generation);
        assert_eq!(serde_json::to_value(service.snapshot()).unwrap(), state);
        service.set_tun_enabled(false).unwrap();
        assert_eq!(service.status().generation, generation);
        service.shutdown().unwrap();
    }
}
