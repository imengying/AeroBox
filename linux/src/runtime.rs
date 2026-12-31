//! The application's in-process proxy runtime. No executable or HTTP controller.
mod cache;
mod configuration;
use crate::net::config::{RuleSourceGroup, dns::DnsRoutingConfig};
use crate::net::network::rule_set::{Download, Format, RuleSource};
use crate::net::network::rules::Expression;
pub(crate) use cache::collect_rules;
use configuration::*;

use crate::{
    model::{self, NodeSelection, Settings, State},
    net::config::Config,
    protocol,
};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs,
    path::Path,
    sync::{Arc, Mutex, OnceLock, Weak},
};

pub(crate) use crate::net::runtime::session::Session;

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Node {
    pub tag: String,
    pub source: Value,
}

#[derive(Clone, Debug)]
pub(crate) struct Prepared {
    pub config: Vec<Config>,
    // Compare the effective configuration without serializing it on each action.
    // Selector changes use the same transports and only need a direct select call.
    identity: [u8; 32],
    pub nodes: HashMap<NodeSelection, Node>,
    pub selected_node: Option<NodeSelection>,
    pub settings: Settings,
    rulesets: Vec<model::RuleSet>,
}

impl Prepared {
    /// Reuse validated transports for selection and desktop preference changes.
    /// Compare every runtime input, including inactive rules, before taking this
    /// path so callers which edit the store directly cannot leave stale routes.
    pub fn with_selection(&self, state: &State) -> Option<Self> {
        if !same_network_settings(&self.settings, &state.settings)
            || self.rulesets != state.rulesets
        {
            return None;
        }
        let sub = state
            .subscriptions
            .iter()
            .find(|sub| sub.id == state.settings.active_subscription)?;
        let mut count = 0;
        for source in model::selectable_nodes(&sub.nodes) {
            let key = NodeSelection {
                subscription_id: sub.id.clone(),
                node_tag: source["tag"].as_str()?.into(),
            };
            if self.nodes.get(&key)?.source != *source {
                return None;
            }
            count += 1;
        }
        if count != self.nodes.len() {
            return None;
        }
        let selected = NodeSelection {
            subscription_id: sub.id.clone(),
            node_tag: sub.selected_node.clone()?,
        };
        let tag = &self.nodes.get(&selected)?.tag;
        let mut next = self.clone();
        next.settings = state.settings.clone();
        next.selected_node = Some(selected);
        for entry in &mut next.config {
            if let Config::ClientConfigGroup(group) = entry
                && group.client_group == "proxy"
            {
                group.default = Some(tag.clone());
            }
        }
        Some(next)
    }

    pub fn requires_restart(&self, next: &Self) -> bool {
        self.settings.dns_cache != next.settings.dns_cache
            || self.settings.tun_enabled != next.settings.tun_enabled
            || (next.settings.tun_enabled
                && (self.settings.tun_mtu != next.settings.tun_mtu
                    || self.settings.ipv6 != next.settings.ipv6
                    || self.settings.dns_hijack != next.settings.dns_hijack))
    }
    pub fn same_transports(&self, other: &Self) -> bool {
        self.identity == other.identity
    }

    pub fn same_config(&self, other: &Self) -> bool {
        self.same_transports(other) && self.selected_node == other.selected_node
    }
}

/// These settings feed the network configuration or require a session restart.
/// Appearance, logging, exit-IP detection, probe options and the desktop proxy
/// are applied separately and must not reopen rule files or rebuild every node.
fn same_network_settings(a: &Settings, b: &Settings) -> bool {
    a.active_subscription == b.active_subscription
        && a.routing_mode == b.routing_mode
        && a.ipv6 == b.ipv6
        && a.tun_enabled == b.tun_enabled
        && a.tun_mtu == b.tun_mtu
        && a.sniff == b.sniff
        && a.dns_hijack == b.dns_hijack
        && a.dns_cache == b.dns_cache
        && a.direct_dns == b.direct_dns
        && a.remote_dns == b.remote_dns
        && a.bypass_lan == b.bypass_lan
}

pub(crate) fn executor() -> &'static tokio::runtime::Runtime {
    crate::privileges::install_shoes_privileges();
    static EXECUTOR: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    EXECUTOR.get_or_init(|| {
        let threads = std::thread::available_parallelism().map_or(2, |n| n.get().clamp(2, 4));
        crate::net::runtime::thread_util::set_num_threads(threads);
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(threads)
            .thread_name("aerobox-network")
            .enable_all()
            .build()
            .expect("network executor")
    })
}

static LOGS: Mutex<Option<Weak<crate::logs::Logs>>> = Mutex::new(None);
static LOG_LEVEL: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(log::LevelFilter::Error as usize);
struct Logger;
impl log::Log for Logger {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.level() as usize <= LOG_LEVEL.load(std::sync::atomic::Ordering::Relaxed)
    }
    fn log(&self, record: &log::Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let logs = LOGS.lock().unwrap().as_ref().and_then(Weak::upgrade);
        if let Some(logs) = logs {
            logs.push(record.level(), &record.args().to_string());
        }
    }
    fn flush(&self) {}
}
pub(crate) fn configure_logging(settings: &Settings, logs: &Arc<crate::logs::Logs>) {
    static LOGGER: OnceLock<()> = OnceLock::new();
    LOGGER.get_or_init(|| {
        let _ = log::set_logger(&Logger);
    });
    *LOGS.lock().unwrap() = Some(Arc::downgrade(logs));
    let level = settings.log_level.as_filter();
    LOG_LEVEL.store(level as usize, std::sync::atomic::Ordering::Relaxed);
    logs.set_level(level);
    log::set_max_level(level);
}

pub(crate) fn configure(settings: &Settings, logs: &Arc<crate::logs::Logs>) {
    configure_logging(settings, logs);
    crate::net::runtime::session::set_dns_cache(settings.dns_cache);
}

pub(crate) fn parse(config: &Value) -> Result<Vec<crate::net::config::Config>> {
    serde_json::from_value(config.clone()).context("原生运行配置无效")
}

const PRIVATE_NETWORKS: &[&str] = &[
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
];

pub(crate) fn prepare(
    state: &State,
    dir: &Path,
    local_port: std::num::NonZeroU16,
) -> Result<Prepared> {
    state.validate()?;
    let settings = &state.settings;
    let sub = state
        .subscriptions
        .iter()
        .find(|s| s.id == settings.active_subscription)
        .context("请先导入并选择订阅")?;
    let mut entries = vec![];
    let mut nodes = HashMap::new();
    let mut members = vec![];
    let mut selected_node = None;
    for (i, source) in model::selectable_nodes(&sub.nodes).enumerate() {
        let name = source["tag"].as_str().context("节点缺少名称")?;
        let key = NodeSelection {
            subscription_id: sub.id.clone(),
            node_tag: name.into(),
        };
        let tag = format!("node-{i}");
        entries.push(node(source, &tag, settings)?);
        members.push(tag.clone());
        if sub.selected_node.as_deref() == Some(name) {
            selected_node = Some(key.clone());
        }
        nodes.insert(
            key,
            Node {
                tag,
                source: source.clone(),
            },
        );
    }
    let selected = selected_node
        .as_ref()
        .and_then(|key| nodes.get(key))
        .context("当前订阅没有选中的可用节点")?;
    entries.push(selector("proxy", members));

    let remote = dns_endpoint(&settings.remote_dns)?;
    entries.push(direct_dns(settings)?);
    entries.push(dns_group(
        "dns-remote",
        vec![upstream(
            remote,
            Some("proxy"),
            Some("dns-direct"),
            settings,
        )],
        None,
    ));

    let mut rules = vec![];
    let mut dns_rules = vec![];
    if !settings.ipv6 {
        rules.push(route(Expression::IpCidr(vec!["::/0".into()]), None, true));
        // IPv4-only applies to intercepted DNS too: return NODATA for AAAA,
        // so applications do not first attempt an unreachable IPv6 address.
        dns_rules.push(dns_rule(
            Expression::AnyDestination(true),
            None,
            false,
            vec![28],
            Some(0),
        ));
    }
    if settings.bypass_lan {
        // LAN bypass is an application setting in both routing modes. Keep
        // the IPv6 policy first, then bypass before user rules and the proxy.
        rules.push(route(
            Expression::IpCidr(PRIVATE_NETWORKS.iter().map(|v| (*v).into()).collect()),
            Some("direct"),
            false,
        ));
    }
    if settings.routing_mode == model::RoutingMode::Rule {
        let mut enabled: Vec<_> = state.rulesets.iter().filter(|r| r.enabled).collect();
        enabled.sort_by_key(|r| {
            if r.action == "reject" {
                0
            } else if r.id == model::BUILTIN_CHINA_IP_ID {
                3
            } else if r.id == model::BUILTIN_DOMESTIC_ID {
                2
            } else {
                1
            }
        });
        for rule in enabled {
            let path = rule_file(rule, dir)?;
            let mut source = RuleSource::from_path(path);
            source.format = Some(if rule.binary {
                Format::Srs
            } else {
                Format::SingboxJson
            });
            if rule.is_remote() {
                source.url = Some(rule.source.clone());
                source.update_interval = Some(format!("{}m", rule.update_interval_minutes));
                source.download = Some(Box::new(Download {
                    client_chain: chain("proxy"),
                    bootstrap_url: "dns-direct".into(),
                }));
            }
            entries.push(Config::RuleSourceGroup(RuleSourceGroup {
                rule_source_group: rule.id.clone(),
                rules: vec![Expression::Source(source)],
            }));
            let conditions = Expression::RuleSourceGroup(rule.id.clone());
            let reject = rule.action == "reject";
            rules.push(route(
                conditions.clone(),
                (!reject).then_some(rule.action.as_str()),
                false,
            ));
            dns_rules.push(dns_rule(
                conditions,
                (!reject).then_some(if rule.action == "direct" {
                    "dns-direct"
                } else {
                    "dns-remote"
                }),
                true,
                vec![],
                reject.then_some(3),
            ));
        }
    }
    rules.push(route(
        Expression::AnyDestination(true),
        Some("proxy"),
        false,
    ));
    entries.push(dns_group(
        "dns-policy",
        vec![],
        Some(DnsRoutingConfig {
            final_server: "dns-remote".into(),
            ip_strategy: strategy(settings),
            resolve_before_route: false,
            rules: dns_rules,
        }),
    ));
    entries.push(global(dir));
    entries.push(mixed(settings, local_port, rules.clone()));
    if settings.tun_enabled {
        entries.push(tun(settings, rules));
    }
    let identity = Sha256::digest(serde_json::to_vec(&entries)?).into();
    for entry in &mut entries {
        if let Config::ClientConfigGroup(group) = entry
            && group.client_group == "proxy"
        {
            group.default = Some(selected.tag.clone());
        }
    }
    let config = entries;
    Ok(Prepared {
        config,
        identity,
        nodes,
        selected_node,
        settings: settings.clone(),
        rulesets: state.rulesets.clone(),
    })
}

pub(crate) fn prepare_probe(
    source: &Value,
    settings: &Settings,
) -> Result<Vec<crate::net::config::Config>> {
    Ok(vec![
        node(source, "probe-node", settings)?,
        selector("probe", ["probe-node".into()]),
        direct_dns(settings)?,
    ])
}

fn direct_dns(settings: &Settings) -> Result<Config> {
    let bootstrap = crate::config::parse_dns_server(&settings.direct_dns)?
        .server
        .parse::<std::net::IpAddr>()
        .is_err()
        .then_some("system");
    Ok(dns_group(
        "dns-direct",
        vec![upstream(
            dns_endpoint(&settings.direct_dns)?,
            None,
            bootstrap,
            settings,
        )],
        None,
    ))
}

fn dns_endpoint(address: &str) -> Result<String> {
    let spec = crate::config::parse_dns_server(address)?;
    let host = if spec.server.contains(':') {
        format!("[{}]", spec.server)
    } else {
        spec.server
    };
    Ok(format!(
        "{}://{host}:{}{}",
        spec.kind,
        spec.port,
        spec.path.unwrap_or_default()
    ))
}

fn rule_file(rule: &model::RuleSet, dir: &Path) -> Result<std::path::PathBuf> {
    let bytes = rule_data(rule, dir)?;
    let path = if rule.is_remote() {
        remote_rule_path(rule, dir)
    } else {
        local_rule_path(rule, dir, &bytes)
    };
    if !bytes.is_empty() && !path.exists() {
        model::atomic_write(&path, &bytes, 0o600)?;
    }
    ensure!(
        !bytes.is_empty() || rule.is_remote(),
        "规则集「{}」没有数据",
        rule.name
    );
    Ok(path)
}

fn rule_data(rule: &model::RuleSet, dir: &Path) -> Result<Vec<u8>> {
    let cache = dir.join("rules").join(format!(
        "{}.{}",
        rule.id,
        if rule.binary { "srs" } else { "json" }
    ));
    let bytes = if !rule.binary {
        // A newly added online rule starts with an empty editor placeholder.
        // It must be fetched before running, while an explicitly downloaded
        // empty rule set remains a valid cached result.
        if rule.is_remote()
            && rule.updated == 0
            && rule.content["rules"].as_array().is_some_and(Vec::is_empty)
        {
            vec![]
        } else {
            serde_json::to_vec(&rule.content)?
        }
    } else if cache.exists() {
        fs::read(&cache)?
    } else if let Some(seed) = model::builtin_seed(&rule.id) {
        seed.to_vec()
    } else if !rule.source.is_empty() && !rule.is_remote() {
        crate::engine::read_bounded_local_file(Path::new(&rule.source), 32 * 1024 * 1024)?
    } else {
        vec![]
    };
    Ok(bytes)
}

fn local_rule_path(rule: &model::RuleSet, dir: &Path, bytes: &[u8]) -> std::path::PathBuf {
    // Immutable files let a failed edit restore precisely the previous rules.
    let digest = Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    dir.join("rules/runtime").join(format!(
        "{}-{digest}.{}",
        rule.id,
        if rule.binary { "srs" } else { "json" }
    ))
}

pub(crate) fn remote_rule_path(rule: &model::RuleSet, dir: &Path) -> std::path::PathBuf {
    let mut identity = Sha256::new();
    identity.update(format!("{}:{}", rule.source, rule.updated).as_bytes());
    // Failed saves may be retried within one second with different editor
    // content. Each candidate must own its seed rather than reusing a rejected
    // candidate's cache under the same timestamp.
    if !rule.binary {
        identity.update(rule.content.to_string().as_bytes());
    }
    let digest = identity
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    dir.join("rules/cache").join(format!(
        "{}-{digest}.{}",
        rule.id,
        if rule.binary { "srs" } else { "json" }
    ))
}
