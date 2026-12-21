use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

pub fn id() -> String {
    uuid::Uuid::new_v4().to_string()
}
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
pub fn pretty(value: &impl Serialize) -> String {
    serde_json::to_string_pretty(value).expect("display values must serialize to JSON")
}

/// Bounds for the configurable base font size, in points. The range keeps
/// labels readable while still fitting the smallest supported window.
pub const FONT_SIZE_MIN: u32 = 9;
pub const FONT_SIZE_MAX: u32 = 18;

pub const UPDATE_INTERVAL_DEFAULT_MINUTES: u32 = 1440;
pub const UPDATE_INTERVAL_MAX_MINUTES: u32 = 10_080;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemeMode {
    #[default]
    System,
    Light,
    Dark,
}

impl ThemeMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }
}

impl std::fmt::Display for ThemeMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for ThemeMode {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "system" => Ok(Self::System),
            "light" => Ok(Self::Light),
            "dark" => Ok(Self::Dark),
            _ => bail!("无效的主题"),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RoutingMode {
    #[default]
    Rule,
    Global,
}

impl RoutingMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rule => "rule",
            Self::Global => "global",
        }
    }
}

impl std::fmt::Display for RoutingMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for RoutingMode {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "rule" => Ok(Self::Rule),
            "global" => Ok(Self::Global),
            _ => bail!("无效的出站模式"),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    #[default]
    Error,
}

impl LogLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Trace => "trace",
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }

    pub const fn as_filter(self) -> log::LevelFilter {
        match self {
            Self::Trace => log::LevelFilter::Trace,
            Self::Debug => log::LevelFilter::Debug,
            Self::Info => log::LevelFilter::Info,
            Self::Warn => log::LevelFilter::Warn,
            Self::Error => log::LevelFilter::Error,
        }
    }
}

impl std::fmt::Display for LogLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for LogLevel {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "trace" => Ok(Self::Trace),
            "debug" => Ok(Self::Debug),
            "info" => Ok(Self::Info),
            "warn" => Ok(Self::Warn),
            "error" => Ok(Self::Error),
            _ => bail!("无效的日志级别"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub theme: ThemeMode,
    /// Base UI font size in points. Zero follows the desktop's font size;
    /// explicit values scale rows and padding with the text.
    pub font_size: u32,
    pub active_subscription: String,
    pub system_proxy: bool,
    pub routing_mode: RoutingMode,
    pub ipv6: bool,
    pub tun_enabled: bool,
    pub tun_mtu: u32,
    pub sniff: bool,
    pub dns_hijack: bool,
    pub dns_cache: bool,
    pub direct_dns: String,
    pub remote_dns: String,
    pub bypass_lan: bool,
    pub auto_detect_ip: bool,
    pub log_level: LogLevel,
    pub test_url: String,
    pub test_timeout: u32,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            theme: ThemeMode::System,
            font_size: 0,
            active_subscription: String::new(),
            system_proxy: true,
            routing_mode: RoutingMode::Rule,
            ipv6: true,
            tun_enabled: false,
            tun_mtu: 1500,
            sniff: true,
            dns_hijack: true,
            dns_cache: true,
            direct_dns: "udp://223.5.5.5".into(),
            remote_dns: "https://cloudflare-dns.com/dns-query".into(),
            bypass_lan: true,
            auto_detect_ip: true,
            log_level: LogLevel::Error,
            test_url: "https://www.gstatic.com/generate_204".into(),
            test_timeout: 5000,
        }
    }
}

impl Settings {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.font_size == 0 || (FONT_SIZE_MIN..=FONT_SIZE_MAX).contains(&self.font_size),
            "字体大小须跟随系统，或在 {FONT_SIZE_MIN} 到 {FONT_SIZE_MAX} 之间"
        );
        ensure!(
            (576..=9000).contains(&self.tun_mtu),
            "MTU 必须在 576 到 9000 之间"
        );
        ensure!(
            !self.tun_enabled || !self.ipv6 || self.tun_mtu >= 1280,
            "IPv6 的 TUN MTU 不能小于 1280"
        );
        let test_url = url::Url::parse(&self.test_url).context("测速地址无效")?;
        ensure!(
            matches!(test_url.scheme(), "http" | "https") && test_url.host().is_some(),
            "测速地址须为 HTTP 或 HTTPS 地址"
        );
        ensure!(
            (500..=60_000).contains(&self.test_timeout),
            "测速超时必须在 500 到 60000 毫秒之间"
        );
        crate::config::validate_dns_settings(self)?;
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct NodeSelection {
    pub subscription_id: String,
    pub node_tag: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Subscription {
    pub id: String,
    pub name: String,
    pub source: String,
    pub auto_update: bool,
    pub update_interval_minutes: u32,
    pub nodes: Vec<Value>,
    /// Reasons for nodes rejected by the latest successful import or refresh.
    /// Values are redacted at the import boundary before they are persisted.
    pub import_issues: Vec<String>,
    pub selected_node: Option<String>,
    pub updated: u64,
    pub upload: u64,
    pub download: u64,
    pub total: u64,
    pub expires: u64,
}
impl Default for Subscription {
    fn default() -> Self {
        Self {
            id: id(),
            name: "新订阅".into(),
            source: String::new(),
            auto_update: true,
            update_interval_minutes: UPDATE_INTERVAL_DEFAULT_MINUTES,
            nodes: vec![],
            import_issues: vec![],
            selected_node: None,
            updated: 0,
            upload: 0,
            download: 0,
            total: 0,
            expires: 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSet {
    pub id: String,
    pub name: String,
    pub source: String,
    pub binary: bool,
    pub enabled: bool,
    pub action: String,
    pub content: Value,
    pub updated: u64,
    pub update_interval_minutes: u32,
}
impl Default for RuleSet {
    fn default() -> Self {
        Self {
            id: id(),
            name: "新规则".into(),
            source: String::new(),
            binary: false,
            enabled: true,
            action: "direct".into(),
            content: json!({"version":3,"rules":[]}),
            updated: 0,
            update_interval_minutes: UPDATE_INTERVAL_DEFAULT_MINUTES,
        }
    }
}

impl RuleSet {
    pub fn is_remote(&self) -> bool {
        is_online_source(&self.source)
    }
}

pub fn is_online_source(source: &str) -> bool {
    url::Url::parse(source)
        .is_ok_and(|url| matches!(url.scheme(), "http" | "https") && url.host_str().is_some())
}

pub const BUILTIN_DOMESTIC_ID: &str = "aeb00000-0000-4000-8000-000000000002";
pub const BUILTIN_ADS_ID: &str = "aeb00000-0000-4000-8000-000000000003";
pub const BUILTIN_CHINA_IP_ID: &str = "aeb00000-0000-4000-8000-000000000004";

/// The same three official SagerNet lists used by AeroBox for Android.
pub fn builtin_resources() -> Vec<RuleSet> {
    [
        (
            BUILTIN_CHINA_IP_ID,
            "中国大陆 IP",
            "sing-geoip",
            "geoip-cn.srs",
        ),
        (
            BUILTIN_DOMESTIC_ID,
            "中国大陆域名",
            "sing-geosite",
            "geosite-cn.srs",
        ),
        (
            BUILTIN_ADS_ID,
            "广告拦截",
            "sing-geosite",
            "geosite-category-ads-all.srs",
        ),
    ]
    .into_iter()
    .map(|(id, name, repo, file)| RuleSet {
        id: id.into(),
        name: name.into(),
        binary: true,
        enabled: id != BUILTIN_ADS_ID,
        action: if id == BUILTIN_ADS_ID {
            "reject"
        } else {
            "direct"
        }
        .into(),
        source: format!("https://raw.githubusercontent.com/SagerNet/{repo}/rule-set/{file}"),
        ..RuleSet::default()
    })
    .collect()
}

pub fn builtin_seed(id: &str) -> Option<&'static [u8]> {
    match id {
        BUILTIN_CHINA_IP_ID => Some(include_bytes!("../resources/rules/geoip-cn.srs")),
        BUILTIN_DOMESTIC_ID => Some(include_bytes!("../resources/rules/geosite-cn.srs")),
        BUILTIN_ADS_ID => Some(include_bytes!(
            "../resources/rules/geosite-category-ads-all.srs"
        )),
        _ => None,
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub settings: Settings,
    pub subscriptions: Vec<Subscription>,
    pub rulesets: Vec<RuleSet>,
}
impl Default for State {
    fn default() -> Self {
        Self {
            settings: Settings::default(),
            subscriptions: vec![],
            rulesets: builtin_resources(),
        }
    }
}
impl State {
    pub fn normalize_selection(&mut self) {
        for sub in &mut self.subscriptions {
            if sub
                .selected_node
                .as_ref()
                .is_none_or(|tag| !selectable_nodes(&sub.nodes).any(|n| n["tag"] == *tag))
            {
                sub.selected_node = selectable_nodes(&sub.nodes)
                    .next()
                    .and_then(|n| n["tag"].as_str())
                    .map(str::to_owned);
            }
        }
        if !self.settings.active_subscription.is_empty()
            && !self
                .subscriptions
                .iter()
                .any(|s| s.id == self.settings.active_subscription)
        {
            self.settings.active_subscription = self
                .subscriptions
                .iter()
                .find(|s| s.selected_node.is_some())
                .map(|s| s.id.clone())
                .unwrap_or_default();
        }
    }

    pub fn validate(&self) -> Result<()> {
        self.settings.validate()?;
        let mut ids = HashSet::new();
        for (id, name) in self
            .subscriptions
            .iter()
            .map(|v| (&v.id, &v.name))
            .chain(self.rulesets.iter().map(|v| (&v.id, &v.name)))
        {
            ensure!(uuid::Uuid::parse_str(id).is_ok(), "无效的资源 ID");
            ensure!(ids.insert(id), "资源 ID 重复");
            ensure!(!name.trim().is_empty(), "名称不能为空");
        }
        ensure!(
            self.settings.active_subscription.is_empty()
                || self
                    .subscriptions
                    .iter()
                    .any(|s| s.id == self.settings.active_subscription),
            "当前订阅不存在"
        );
        for s in &self.subscriptions {
            ensure!(
                (1..=UPDATE_INTERVAL_MAX_MINUTES).contains(&s.update_interval_minutes),
                "订阅更新间隔必须在 1 到 10080 分钟之间"
            );
            validate_nodes(&s.nodes)?;
            ensure!(
                s.selected_node
                    .as_ref()
                    .is_none_or(|tag| selectable_nodes(&s.nodes).any(|n| n["tag"] == *tag)),
                "订阅所选节点不存在"
            );
        }
        let mut rule_tags = HashSet::new();
        for rule in &self.rulesets {
            if !rule.binary {
                crate::net::rule_set::validate_bytes(&serde_json::to_vec(&rule.content)?, false)
                    .with_context(|| format!("规则集「{}」无效", rule.name))?;
            }
            ensure!(rule_tags.insert(&rule.name), "规则名称重复");
            ensure!(
                matches!(rule.action.as_str(), "direct" | "proxy" | "reject"),
                "规则动作无效"
            );
            ensure!(
                (1..=UPDATE_INTERVAL_MAX_MINUTES).contains(&rule.update_interval_minutes),
                "规则更新间隔须在 1 到 10080 分钟之间"
            );
            if rule.source.contains("://") {
                let url = url::Url::parse(&rule.source).context("规则地址无效")?;
                ensure!(
                    matches!(url.scheme(), "https" | "http") && url.host().is_some(),
                    "规则地址须为 HTTP 或 HTTPS"
                );
            }
        }
        Ok(())
    }
}

pub fn validate_nodes(nodes: &[Value]) -> Result<()> {
    let mut tags = HashSet::new();
    for node in nodes {
        let tag = node["tag"].as_str().context("节点缺少名称")?;
        ensure!(
            !tag.is_empty() && tags.insert(tag),
            "节点名称为空或重复: {tag}"
        );
        crate::protocol::validate(node)?;
    }
    Ok(())
}

/// Only dialable subscription outbounds belong in the node picker.
pub fn is_connection_node(node: &Value) -> bool {
    node["server"]
        .as_str()
        .is_some_and(|s| !s.trim().is_empty())
        && crate::protocol::server_port(node).is_some()
        && [
            "shadowsocks",
            "vmess",
            "vless",
            "trojan",
            "anytls",
            "hysteria2",
            "tuic",
            "tsubasa",
            "naive",
            "socks",
            "http",
        ]
        .contains(&node["type"].as_str().unwrap_or_default())
}

pub fn selectable_nodes(nodes: &[Value]) -> impl Iterator<Item = &Value> {
    nodes.iter().filter(|node| is_connection_node(node))
}

pub fn has_selectable_node(nodes: &[Value]) -> bool {
    selectable_nodes(nodes).next().is_some()
}

pub struct Store {
    pub dir: PathBuf,
    pub state: Arc<State>,
}
impl Store {
    /// Archive the current state file without interpreting its contents. Restore
    /// it if creating the new state fails.
    pub fn reset(dir: Option<PathBuf>) -> Result<(Self, Option<PathBuf>)> {
        let dir = match dir {
            Some(dir) => dir,
            None => config_home()?.join("AeroBoxForLinux"),
        };
        let dir = std::path::absolute(dir)?;
        fs::create_dir_all(&dir)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        let path = dir.join("state.json");
        let backup = path
            .exists()
            .then(|| dir.join(format!("state.backup-{}-{}.json", now(), id())));
        if let Some(backup) = &backup {
            fs::rename(&path, backup)?;
        }
        match Self::open(Some(dir)) {
            Ok(store) => Ok((store, backup)),
            Err(error) => {
                if let Some(backup) = backup {
                    fs::rename(backup, path).context("创建新数据失败且无法恢复旧文件")?;
                }
                Err(error)
            }
        }
    }

    pub fn open(dir: Option<PathBuf>) -> Result<Self> {
        let dir = match dir {
            Some(p) => p,
            None => config_home()?.join("AeroBoxForLinux"),
        };
        let dir = std::path::absolute(dir)?;
        fs::create_dir_all(&dir)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        let path = dir.join("state.json");
        let state = if path.exists() {
            let bytes = fs::read(&path)?;
            serde_json::from_slice(&bytes).context("无法读取 AeroBox 数据；原文件未更改")?
        } else {
            State::default()
        };
        state.validate()?;
        if !path.exists() {
            atomic_write(&path, &serde_json::to_vec_pretty(&state)?, 0o600)?;
        }
        Ok(Self {
            dir,
            state: Arc::new(state),
        })
    }
    // Commit only after serialization and atomic replacement have succeeded.
    pub fn update(&mut self, edit: impl FnOnce(&mut State) -> Result<()>) -> Result<()> {
        let mut next = (*self.state).clone();
        edit(&mut next)?;
        next.normalize_selection();
        next.validate()?;
        self.persist_validated(next)
    }

    pub(crate) fn persist_validated(&mut self, next: State) -> Result<()> {
        atomic_write(
            &self.dir.join("state.json"),
            &serde_json::to_vec_pretty(&next)?,
            0o600,
        )?;
        self.state = Arc::new(next);
        Ok(())
    }
    pub fn rule_path(&self, r: &RuleSet) -> PathBuf {
        self.dir.join("rules").join(format!(
            "{}.{}",
            r.id,
            if r.binary { "srs" } else { "json" }
        ))
    }
}
pub fn config_home() -> Result<PathBuf> {
    if let Some(path) = std::env::var_os("XDG_CONFIG_HOME").filter(|p| Path::new(p).is_absolute()) {
        return Ok(path.into());
    };
    Ok(PathBuf::from(std::env::var_os("HOME").context("HOME 未设置")?).join(".config"))
}
pub fn atomic_write(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let parent = path.parent().context("文件没有父目录")?;
    fs::create_dir_all(parent)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}
pub fn remove_resource(state: &mut State, kind: &str, id: &str) -> Result<()> {
    match kind {
        "subscriptions" => {
            state.subscriptions.retain(|s| s.id != id);
            state.normalize_selection();
        }
        "rulesets" => {
            state.rulesets.retain(|s| s.id != id);
        }
        _ => bail!("未知资源类型"),
    };
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn explicit_reset_archives_invalid_state_without_touching_unrelated_files() {
        let dir = tempfile::tempdir().unwrap();
        let invalid = br#"{"profiles":[]}"#;
        fs::write(dir.path().join("state.json"), invalid).unwrap();
        fs::write(dir.path().join("unrelated.txt"), b"unrelated fixture").unwrap();
        let (store, backup) = Store::reset(Some(dir.path().into())).unwrap();
        assert!(store.state.subscriptions.is_empty());
        assert_eq!(fs::read(backup.unwrap()).unwrap(), invalid);
        assert_eq!(
            fs::read(dir.path().join("unrelated.txt")).unwrap(),
            b"unrelated fixture"
        );
    }
    #[test]
    fn defaults_are_single_subscription_and_enable_desktop_proxy() {
        let state = State::default();
        assert!(state.settings.system_proxy);
        assert_eq!(state.settings.log_level, LogLevel::Error);
        assert!(state.settings.active_subscription.is_empty());
        let value = serde_json::to_value(&state).unwrap();
        assert!(value.get("profiles").is_none());
        assert!(value["settings"].get("active_profile").is_none());
        for level in [
            LogLevel::Trace,
            LogLevel::Debug,
            LogLevel::Info,
            LogLevel::Warn,
            LogLevel::Error,
        ] {
            let settings = Settings {
                log_level: level,
                system_proxy: false,
                ..Settings::default()
            };
            let saved: Settings =
                serde_json::from_value(serde_json::to_value(settings).unwrap()).unwrap();
            assert_eq!(saved.log_level, level);
            assert!(!saved.system_proxy);
        }
    }
    #[test]
    fn android_rule_sources_have_real_binary_seeds() {
        let state = State::default();
        assert_eq!(state.rulesets.len(), 3);
        for rule in &state.rulesets {
            assert!(rule.binary && rule.is_remote());
            assert!(rule.source.contains("/SagerNet/sing-"));
            let seed = builtin_seed(&rule.id).unwrap();
            assert!(seed.starts_with(b"SRS") && seed.len() > 1000);
        }
    }
    #[test]
    fn invalid_data_is_rejected_without_overwriting() {
        for original in [
            br#"{"settings":{},"profiles":[],"subscriptions":[],"rulesets":[]}"#.as_slice(),
            b"not-json",
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("state.json");
            fs::write(&path, original).unwrap();
            assert!(Store::open(Some(dir.path().into())).is_err());
            assert_eq!(fs::read(path).unwrap(), original);
        }
    }
    #[test]
    fn failed_update_leaves_state_and_disk_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(Some(dir.path().into())).unwrap();
        let original = fs::read(dir.path().join("state.json")).unwrap();
        assert!(
            store
                .update(|s| {
                    s.settings.font_size = FONT_SIZE_MAX + 1;
                    Ok(())
                })
                .is_err()
        );
        assert_eq!(fs::read(dir.path().join("state.json")).unwrap(), original);
    }
    #[test]
    fn removed_nodes_fall_back_within_subscription_and_deletion_selects_remaining() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(Some(dir.path().into())).unwrap();
        let sub = Subscription {
            nodes: vec![
                json!({"type":"socks","tag":"first","server":"localhost","server_port":1080}),
                json!({"type":"socks","tag":"second","server":"localhost","server_port":1081}),
            ],
            selected_node: Some("second".into()),
            ..Subscription::default()
        };
        let id = sub.id.clone();
        store
            .update(|s| {
                s.settings.active_subscription = id.clone();
                s.subscriptions.push(sub);
                Ok(())
            })
            .unwrap();
        store
            .update(|s| {
                s.subscriptions[0].nodes.pop();
                Ok(())
            })
            .unwrap();
        assert_eq!(
            store.state.subscriptions[0].selected_node.as_deref(),
            Some("first")
        );
        store
            .update(|s| remove_resource(s, "subscriptions", &id))
            .unwrap();
        assert!(store.state.settings.active_subscription.is_empty());
    }
}
