//! AeroBox's synchronous host facade and Android JNI adapter.

use shoes::embedding::{EmbeddedCore, Platform, StandaloneProbes, StartCancellation};
use std::{
    collections::{HashMap, VecDeque},
    io,
    path::PathBuf,
    sync::{Arc, Condvar, Mutex, OnceLock},
};

mod configuration;
mod connections;
mod jni_bridge;
mod system_dns;
mod tun;
pub use connections::TrackedConnection;
pub use tun::TunOptions;

/// Validate a canonical sing-box outbound against `aerobox-config` and `shoes`.
/// Keeps Android import validation identical to Linux.
pub fn validate_subscription_outbound(node: &serde_json::Value) -> anyhow::Result<()> {
    anyhow::ensure!(
        node.get("domain_resolver").is_none(),
        "节点域名解析由设置中的直连 DNS 控制，不支持单节点 domain_resolver"
    );
    let name = node["tag"].as_str().unwrap_or("未命名节点");
    let value = aerobox_config::convert_outbound(node.clone(), &format!("节点「{name}」"))?;
    shoes::config::validate_single_client_group(value)
        .map_err(|error| anyhow::anyhow!("节点「{name}」参数无效：{error}"))?;
    Ok(())
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ParsedSubscriptionResult {
    pub nodes: Vec<serde_json::Value>,
    pub flat_nodes: Vec<aerobox_config::flat_node::FlatNode>,
    pub flat_ignored: std::collections::BTreeMap<String, usize>,
    pub skipped: Vec<aerobox_subscription::SkippedNode>,
    pub informational: Vec<String>,
    pub traffic_bytes: Option<u64>,
    pub expire_timestamp_millis: Option<i64>,
}

/// Parse any supported subscription format (Clash YAML, sing-box JSON, SIP008,
/// Base64, or share URIs) into validated canonical sing-box outbounds with
/// informational banner filtering and fallback quota/expiry extraction.
pub fn parse_subscription(
    content: &str,
    strip_local_paths: bool,
    now_millis: i64,
    tz_offset_secs: i32,
) -> io::Result<ParsedSubscriptionResult> {
    let mut outcome = aerobox_subscription::parse_tolerant(content, validate_subscription_outbound)
        .map_err(io::Error::other)?;
    if strip_local_paths {
        for node in &mut outcome.nodes {
            aerobox_subscription::strip_untrusted_local_paths(node);
        }
    }
    let filtered = aerobox_subscription::info::filter_informational_nodes(
        outcome.nodes,
        now_millis,
        tz_offset_secs,
    );
    let mut flat_nodes = Vec::with_capacity(filtered.nodes.len());
    let mut flat_ignored = std::collections::BTreeMap::new();
    for node in &filtered.nodes {
        match aerobox_config::flat_node::canonical_outbound_to_flat(node) {
            Ok(flat) => flat_nodes.push(flat),
            Err(reason) => *flat_ignored.entry(reason).or_insert(0) += 1,
        }
    }
    Ok(ParsedSubscriptionResult {
        nodes: filtered.nodes,
        flat_nodes,
        flat_ignored,
        skipped: outcome.skipped,
        informational: filtered.informational_names,
        traffic_bytes: filtered.traffic_bytes,
        expire_timestamp_millis: filtered.expire_timestamp_millis,
    })
}

/// Build a canonical sing-box outbound JSON object from Android's flat node DTO.
pub fn build_proxy_outbound(
    flat_node_json: &str,
    dns_direct_tag: &str,
) -> io::Result<serde_json::Value> {
    let node: aerobox_config::flat_node::FlatNode = serde_json::from_str(flat_node_json)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    aerobox_config::flat_node::build_proxy_outbound(&node, dns_direct_tag).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("[{}] {}", err.code, err.message),
        )
    })
}

/// Parse canonical sing-box JSON outbound(s) into Android's flat node DTOs + diagnostics.
pub fn parse_canonical_outbounds(content: &str) -> aerobox_config::flat_node::FlatNodeBatch {
    aerobox_config::flat_node::parse_canonical_outbounds(content)
}

/// Parse subscription response/comment metadata via the shared Rust parser.
pub fn parse_subscription_metadata(
    source: &str,
    source_url: Option<&str>,
    headers_json: Option<&str>,
) -> io::Result<aerobox_subscription::metadata::ImportMetadata> {
    let headers: Vec<(String, String)> = match headers_json {
        Some(json) if !json.trim().is_empty() => serde_json::from_str(json)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?,
        _ => Vec::new(),
    };
    Ok(aerobox_subscription::metadata::parse_metadata(
        source, source_url, &headers,
    ))
}

/// Parse and optionally normalize a DNS server endpoint via `aerobox-config`.
pub fn parse_dns_server(address: &str, mode: &str) -> io::Result<serde_json::Value> {
    let spec = match mode {
        "raw" => aerobox_config::parse_dns_server(address),
        "remote" => aerobox_config::normalize_remote_dns(address),
        "direct" => aerobox_config::normalize_direct_dns(address),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid DNS parse mode",
            ));
        }
    }
    .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
    Ok(serde_json::json!({
        "type": spec.kind,
        "server": spec.server,
        "server_port": spec.port,
        "path": spec.path,
    }))
}

/// Parse and canonicalize XHTTP extra options JSON via `aerobox-config`.
pub fn parse_xhttp_extra(raw: &str, strict: bool) -> io::Result<Option<String>> {
    let parsed = aerobox_config::xhttp::parse_extra_json(raw, strict)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
    parsed
        .map(|value| serde_json::to_string(&value).map_err(io::Error::other))
        .transpose()
}

/// Parse a Go-style or whole-second duration string via `aerobox-config`.
pub fn parse_duration(raw: &str, mode: &str) -> io::Result<i64> {
    let value = match mode {
        "nanos" => aerobox_config::parse_duration_nanos(raw),
        "seconds" => aerobox_config::parse_whole_seconds(raw, false),
        "seconds_bare" => aerobox_config::parse_whole_seconds(raw, true),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid duration parse mode",
            ));
        }
    }
    .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
    i64::try_from(value)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "duration exceeds signed range"))
}

/// Validate a client-side VLESS `encryption` credential string via `shoes`.
pub fn validate_vless_encryption(raw: &str) -> io::Result<()> {
    shoes::config::vless::validate_client_encryption(raw)
}

/// Look up a single SIP003 option from a Shadowsocks `plugin_opts` string via `aerobox-config`.
pub fn parse_sip003_option(raw: &str, name: &str) -> io::Result<Option<String>> {
    aerobox_config::parse_ss_plugin_option(raw, name)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))
}

/// Owns the executor and the embedded service. Lifecycle transitions are
/// serialized; statistics and probes can run concurrently with shutdown.
pub struct AndroidRuntime {
    executor: tokio::runtime::Runtime,
    state: Mutex<HostState>,
    changed: Condvar,
    probe_requests: Mutex<ProbeRequests>,
    storage_directory: OnceLock<PathBuf>,
}

#[derive(Default)]
struct ProbeRequests {
    next_id: u64,
    requests: HashMap<u64, (StartCancellation, bool)>,
}

#[derive(Default)]
struct HostState {
    core: Option<Arc<EmbeddedCore>>,
    starting: Option<StartCancellation>,
    stopping: bool,
    probes: Option<Arc<StandaloneProbes>>,
    probe_initializing: bool,
    probe_users: usize,
    probe_closing: bool,
}

impl AndroidRuntime {
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            executor: tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_name("aerobox")
                .enable_all()
                .build()?,
            state: Mutex::new(HostState::default()),
            changed: Condvar::new(),
            probe_requests: Mutex::new(ProbeRequests::default()),
            storage_directory: OnceLock::new(),
        })
    }

    /// Parse the current document once and borrow the supplied TUN descriptor
    /// until the embedded service duplicates it during startup.
    pub fn start(
        &self,
        json: &str,
        tun_fd: Option<i32>,
        platform: Option<Arc<dyn Platform>>,
    ) -> io::Result<()> {
        self.check_call_context()?;
        let configs = self.parse_config(serde_json::from_str(json)?, tun_fd)?;
        let cancellation = StartCancellation::new();
        {
            let mut state = self
                .state
                .lock()
                .map_err(|_| io::Error::other("core state lock poisoned"))?;
            while state.stopping || state.probe_closing || state.probe_initializing {
                state = self
                    .changed
                    .wait(state)
                    .map_err(|_| io::Error::other("core state lock poisoned"))?;
            }
            if state.core.is_some() || state.starting.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "core already started or starting",
                ));
            }
            state.starting = Some(cancellation.clone());
            if let Some(probes) = &state.probes {
                probes.cancel();
            }
            while state.probe_users != 0 || state.probe_closing || state.probe_initializing {
                state = self
                    .changed
                    .wait(state)
                    .map_err(|_| io::Error::other("core state lock poisoned"))?;
            }
        }
        // Always release `starting` and wake waiters even if `shoes` unwinds on panic.
        let _starting_guard = std::mem::DropGuard::new((), |()| {
            if let Ok(mut state) = self.state.lock() {
                state.starting = None;
                self.changed.notify_all();
            }
        });
        let started = self.executor.block_on(EmbeddedCore::start_cancellable(
            configs,
            platform,
            cancellation.clone(),
        ));
        let mut state = self
            .state
            .lock()
            .map_err(|_| io::Error::other("core state lock poisoned"))?;
        // Publish or finish cancellation while stop waits for full cleanup.
        let result = match started {
            Ok(core) if cancellation.is_cancelled() => {
                drop(state);
                let cleanup = self.executor.block_on(core.shutdown());
                state = self
                    .state
                    .lock()
                    .map_err(|_| io::Error::other("core state lock poisoned"))?;
                cleanup.and(Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "startup cancelled",
                )))
            }
            Ok(core) => {
                state.core = Some(Arc::new(core));
                Ok(())
            }
            Err(error) => Err(error),
        };
        drop(state);
        drop(_starting_guard);
        result
    }

    /// May run concurrently with start; cancels startup before waiting for it.
    pub fn stop(&self) -> io::Result<()> {
        self.check_call_context()?;
        let service = {
            let mut state = self
                .state
                .lock()
                .map_err(|_| io::Error::other("core state lock poisoned"))?;
            if state.stopping {
                while state.stopping {
                    state = self
                        .changed
                        .wait(state)
                        .map_err(|_| io::Error::other("core state lock poisoned"))?;
                }
                return Ok(());
            }
            state.stopping = true;
            if let Some(cancellation) = &state.starting {
                cancellation.cancel();
            }
            if let Some(probes) = &state.probes {
                probes.cancel();
            }
            while state.starting.is_some()
                || state.probe_users != 0
                || state.probe_closing
                || state.probe_initializing
            {
                state = self
                    .changed
                    .wait(state)
                    .map_err(|_| io::Error::other("core state lock poisoned"))?;
            }
            state.core.take()
        };
        let _stopping_guard = std::mem::DropGuard::new((), |()| {
            if let Ok(mut state) = self.state.lock() {
                state.stopping = false;
                self.changed.notify_all();
            }
        });
        let result = match service {
            Some(service) => self.executor.block_on(service.shutdown()),
            None => Ok(()),
        };
        drop(_stopping_guard);
        result
    }

    pub fn network_changed(&self) -> io::Result<()> {
        self.with_core(|core| self.executor.block_on(core.network_changed()))
    }
    /// One typed sample replaces a separate running-state query and JSON stats.
    /// Shutdown and replacement races are normal absence, not query failures.
    pub fn traffic_counters(&self) -> io::Result<Option<[i64; 2]>> {
        self.check_call_context()?;
        let core = {
            let state = self
                .state
                .lock()
                .map_err(|_| io::Error::other("core state lock poisoned"))?;
            if state.stopping {
                return Ok(None);
            }
            state.core.clone()
        };
        let Some(core) = core.filter(|core| core.is_running()) else {
            return Ok(None);
        };
        let result = self.executor.block_on(core.stats());
        let state = self
            .state
            .lock()
            .map_err(|_| io::Error::other("core state lock poisoned"))?;
        if state.stopping
            || !core.is_running()
            || !state
                .core
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, &core))
        {
            return Ok(None);
        }
        let stats = result?;
        let count = |value| {
            i64::try_from(value).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "traffic counter exceeds Android range",
                )
            })
        };
        Ok(Some([
            count(stats.upload_total)?,
            count(stats.download_total)?,
        ]))
    }
    pub fn connections(&self) -> io::Result<Vec<TrackedConnection>> {
        self.with_core(|core| {
            Ok(self
                .executor
                .block_on(core.connections())?
                .connections
                .into_iter()
                .map(TrackedConnection::from)
                .collect())
        })
    }
    pub fn close_connection(&self, id: &str) -> io::Result<()> {
        self.with_core(|core| self.executor.block_on(core.close_connection(id.to_owned())))
    }
    pub fn close_all_connections(&self) -> io::Result<()> {
        self.with_core(|core| self.executor.block_on(core.close_all_connections()))
    }

    /// Register before dispatching JNI work so cancellation also covers a call
    /// that has not entered the executor yet. IDs are never reused.
    pub fn begin_probe(&self) -> io::Result<u64> {
        let mut probes = self
            .probe_requests
            .lock()
            .map_err(|_| io::Error::other("probe registry lock poisoned"))?;
        if probes.requests.len() >= 16 {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "probe concurrency limit reached",
            ));
        }
        let id = probes
            .next_id
            .checked_add(1)
            .filter(|id| *id <= i64::MAX as u64)
            .ok_or_else(|| io::Error::other("probe request IDs exhausted"))?;
        probes.next_id = id;
        probes
            .requests
            .insert(id, (StartCancellation::new(), false));
        Ok(id)
    }

    /// Signal only this probe; never stop the VPN or other concurrent probes.
    pub fn cancel_probe(&self, id: u64) -> io::Result<()> {
        let request = self
            .probe_requests
            .lock()
            .map_err(|_| io::Error::other("probe registry lock poisoned"))?
            .requests
            .remove(&id);
        if let Some((cancellation, _)) = request {
            cancellation.cancel();
            // Synchronize with the condition check before a caller enters wait.
            // The registry lock was released above; never invert that lock order.
            let _state = self
                .state
                .lock()
                .map_err(|_| io::Error::other("core state lock poisoned"))?;
            self.changed.notify_all();
        }
        Ok(())
    }

    pub fn urltest_config(
        &self,
        request_id: u64,
        json: &str,
        name: &str,
        url: &str,
        timeout_ms: u64,
        platform: Option<Arc<dyn Platform>>,
    ) -> io::Result<u16> {
        self.check_call_context()?;
        let cancellation = {
            let mut probes = self
                .probe_requests
                .lock()
                .map_err(|_| io::Error::other("probe registry lock poisoned"))?;
            let (cancellation, started) =
                probes.requests.get_mut(&request_id).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::Interrupted, "probe request cancelled")
                })?;
            if *started {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "probe request already started",
                ));
            }
            *started = true;
            cancellation.clone()
        };
        let _request = std::mem::DropGuard::new(request_id, |id| {
            let _ = self.cancel_probe(id);
        });
        let configs = self.parse_config(serde_json::from_str(json)?, None)?;
        let name = if name == "direct" && configs.iter().any(|entry| matches!(entry, shoes::config::Config::ClientConfigGroup(group) if group.client_group == "__aerobox_direct")) { "__aerobox_direct" } else { name };
        let probes = loop {
            let mut state = self
                .state
                .lock()
                .map_err(|_| io::Error::other("core state lock poisoned"))?;
            while (state.probe_closing || state.probe_initializing)
                && !state.stopping
                && state.starting.is_none()
                && !cancellation.is_cancelled()
            {
                state = self
                    .changed
                    .wait(state)
                    .map_err(|_| io::Error::other("core state lock poisoned"))?;
            }
            if cancellation.is_cancelled() {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "probe request cancelled",
                ));
            }
            if state.stopping || state.starting.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "core lifecycle transition in progress",
                ));
            }
            if let Some(core) = state.core.clone() {
                drop(state);
                return self.executor.block_on(async {
                    tokio::select! {
                        biased;
                        _ = cancellation.cancelled() => Err(io::Error::new(io::ErrorKind::Interrupted, "probe request cancelled")),
                        result = core.probe_document(configs, name.into(), url.into(), timeout_ms) => result,
                    }
                });
            }
            if state.probe_users >= 16 {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "probe concurrency limit reached",
                ));
            }
            if let Some(probes) = state.probes.clone() {
                state.probe_users += 1;
                break probes;
            }
            // Release `self.state` before constructing StandaloneProbes so JNI
            // network/DNS callbacks never run while holding the lifecycle mutex.
            state.probe_initializing = true;
            drop(state);
            let init_guard = std::mem::DropGuard::new((), |()| {
                if let Ok(mut state) = self.state.lock() {
                    state.probe_initializing = false;
                    self.changed.notify_all();
                }
            });
            let created = self
                .executor
                .block_on(async { StandaloneProbes::new(platform.clone()) })
                .map(Arc::new);
            let probes = match created {
                Ok(probes) => probes,
                Err(error) => {
                    drop(init_guard);
                    return Err(error);
                }
            };
            let mut state = self
                .state
                .lock()
                .map_err(|_| io::Error::other("core state lock poisoned"))?;
            if cancellation.is_cancelled()
                || state.stopping
                || state.starting.is_some()
                || state.core.is_some()
                || state.probe_users >= 16
            {
                drop(state);
                self.executor.block_on(probes.shutdown());
                drop(probes);
                drop(init_guard);
                continue;
            }
            state.probes = Some(probes.clone());
            state.probe_users += 1;
            state.probe_initializing = false;
            self.changed.notify_all();
            std::mem::forget(init_guard);
            break probes;
        };
        let _probe_user_guard = std::mem::DropGuard::new(Some(probes.clone()), |probe_ref| {
            drop(probe_ref);
            let Ok(mut state) = self.state.lock() else {
                return;
            };
            state.probe_users = state.probe_users.saturating_sub(1);
            if state.probe_users == 0
                && let Some(probes) = state.probes.take()
            {
                state.probe_closing = true;
                drop(state);
                let _closing_guard = std::mem::DropGuard::new((), |()| {
                    if let Ok(mut state) = self.state.lock() {
                        state.probe_closing = false;
                        self.changed.notify_all();
                    }
                });
                self.executor.block_on(probes.shutdown());
                drop(probes);
                return;
            }
            self.changed.notify_all();
        });
        let result = self.executor.block_on(async {
            tokio::select! {
                biased;
                _ = cancellation.cancelled() => Err(io::Error::new(io::ErrorKind::Interrupted, "probe request cancelled")),
                result = probes.probe(configs, name.into(), url.into(), timeout_ms) => result,
            }
        });
        drop(probes);
        drop(_probe_user_guard);
        result
    }

    pub fn is_running(&self) -> bool {
        self.state
            .lock()
            .is_ok_and(|state| state.core.as_ref().is_some_and(|core| core.is_running()))
    }
    fn with_core<T>(
        &self,
        operation: impl FnOnce(&EmbeddedCore) -> io::Result<T>,
    ) -> io::Result<T> {
        self.check_call_context()?;
        let core = self
            .state
            .lock()
            .map_err(|_| io::Error::other("core state lock poisoned"))?
            .core
            .clone()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "core is stopped"))?;
        operation(&core)
    }
    fn check_call_context(&self) -> io::Result<()> {
        if tokio::runtime::Handle::try_current().is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "blocking host APIs must run outside Tokio and platform callbacks",
            ));
        }
        Ok(())
    }
}

impl Drop for AndroidRuntime {
    fn drop(&mut self) {
        // Normal hosts call stop explicitly. This fallback still joins all
        // service tasks before the executor is destroyed.
        if let Ok(state) = self.state.get_mut()
            && let Some(core) = state.core.take()
        {
            let _ = self.executor.block_on(core.shutdown());
        }
    }
}

static LOGS: OnceLock<Arc<Mutex<VecDeque<String>>>> = OnceLock::new();

struct BufferedLogs(Arc<Mutex<VecDeque<String>>>);
impl shoes::logging::LogWriter for BufferedLogs {
    fn write_log(&self, record: &log::Record, formatted: &str) {
        if let Ok(mut lines) = self.0.lock() {
            if lines.len() == 500 {
                lines.pop_front();
            }
            // The Android error store filters by a leading severity. Preserve
            // native timestamp/target context after that explicit prefix.
            let level = record.level().as_str();
            let mut line = String::with_capacity((level.len() + 1 + formatted.len()).min(4096));
            line.push_str(level);
            line.push(' ');
            // Bound retained log memory even for adversarial remote errors.
            let mut end = formatted.len().min(4096 - line.len());
            while !formatted.is_char_boundary(end) {
                end -= 1;
            }
            line.push_str(&formatted[..end]);
            lines.push_back(line);
        }
    }
    fn flush(&self) {}
}

pub fn initialize_logs(level: &str) -> io::Result<()> {
    static INITIALIZED: OnceLock<Result<(), String>> = OnceLock::new();
    let level = shoes::logging::parse_log_level(level)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid log level"))?;
    INITIALIZED
        .get_or_init(|| {
            let logs = LOGS
                .get_or_init(|| Arc::new(Mutex::new(VecDeque::new())))
                .clone();
            shoes::logging::init_multi_logger(
                vec![Box::new(BufferedLogs(logs))],
                vec![shoes::logging::Directive { name: None, level }],
            )
            .map_err(|error| error.to_string())
        })
        .as_ref()
        .map(|_| ())
        .map_err(|error| io::Error::other(error.clone()))
}

pub fn drain_logs() -> io::Result<Vec<String>> {
    let Some(logs) = LOGS.get() else {
        return Ok(Vec::new());
    };
    let mut lines = logs
        .lock()
        .map_err(|_| io::Error::other("native log buffer lock poisoned"))?;
    Ok(lines.drain(..).collect())
}

#[cfg(test)]
mod buffered_logs_tests {
    use super::*;
    use shoes::logging::LogWriter;

    #[test]
    fn logs_expose_the_severity_consumed_by_android() {
        let lines = Arc::new(Mutex::new(VecDeque::new()));
        let writer = BufferedLogs(lines.clone());
        for level in [log::Level::Info, log::Level::Warn, log::Level::Error] {
            writer.write_log(
                &log::Record::builder().level(level).build(),
                &format!("[2026-11-28T16:00:00.000 {level} shoes::tun] message"),
            );
        }
        let retained = lines.lock().unwrap();
        assert_eq!(
            retained
                .iter()
                .map(|line| line.split_once(' ').unwrap().0)
                .collect::<Vec<_>>(),
            ["INFO", "WARN", "ERROR"],
        );
        assert_eq!(
            retained[2],
            "ERROR [2026-11-28T16:00:00.000 ERROR shoes::tun] message",
        );
    }

    #[test]
    fn logs_bound_retained_lines_and_utf8_bytes_including_the_prefix() {
        let lines = Arc::new(Mutex::new(VecDeque::new()));
        let writer = BufferedLogs(lines.clone());
        let record = log::Record::builder().level(log::Level::Error).build();
        writer.write_log(&record, "oldest");
        let message = "错误".repeat(1000);
        for _ in 0..500 {
            writer.write_log(&record, &message);
        }
        let retained = lines.lock().unwrap();
        assert_eq!(retained.len(), 500);
        for line in retained.iter() {
            assert!(line.len() <= 4096);
            assert!(line.starts_with("ERROR 错误"));
            assert!(!line.contains("oldest"));
        }
    }
}
