//! Configuration validation - validates configs and creates final ServerConfigs.

use std::collections::{HashMap, HashSet};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::network::dns::ParsedDnsUrl;
use crate::option_util::{NoneOrSome, OneOrSome};

use super::compiler::{self, DraftClient};
use super::plan_ops;
use super::resolved::*;

use super::types::{
    BindLocation, ClientChain, ClientConfig, Config, ConfigSelection, DnsConfig, DnsConfigGroup,
    ExpandedDnsGroup, GlobalLimits, PemSource, RuleActionConfig, RuleConfig, ServerConfig,
    TunConfig,
};

mod client;
mod dns;
mod graph;
mod server;

pub(crate) use client::validate_resolved_client_vision_protocol;
pub(super) use client::{resolve_client_config, source_contains_xhttp};
pub use client::{validate_client_config, validate_single_client_group};
pub(crate) use server::validate_resolved_server_vision;

#[cfg(test)]
#[allow(unused_imports)]
use super::types::{
    ClientChainHop, ClientProxyConfig, DEFAULT_REALITY_SHORT_ID, DnsServerSpec, ExpandedDnsSpec,
    ServerProxyConfig, ServerQuicConfig, ShadowsocksConfig, TlsServerConfig, Transport,
    direct_allow_rule,
};
#[cfg(test)]
#[allow(unused_imports)]
use crate::option_util::NoneOrOne;
#[cfg(test)]
#[allow(unused_imports)]
use client::*;
use dns::*;
use graph::*;
#[cfg(test)]
#[allow(unused_imports)]
use server::*;
use server::{resolve_server_config, resolve_tun_config};

/// Result of config validation containing server configs and expanded DNS groups.
/// DNS resolvers are built at runtime from the expanded groups.
pub struct ValidatedConfigs {
    pub catalog: Option<crate::runtime::control::catalog::Catalog>,
    pub control: super::ControlConfig,
    pub certificates: Vec<std::sync::Arc<crate::runtime::certificates::Source>>,
    pub reload_files: Vec<std::path::PathBuf>,
    pub global_limits: GlobalLimits,
    pub ntp: Option<super::NtpConfig>,
    pub configs: Vec<ResolvedConfig>,
    /// Expanded DNS groups in topological order (bootstrap deps first).
    pub dns_groups: Vec<ExpandedDnsGroup>,

    pub(crate) remote_rules: Vec<crate::network::rule_set::ResolvedRuleSource>,
    pub(crate) rule_cache_dir: Option<std::path::PathBuf>,
}

/// Validates configs and returns startable server configs with expanded DNS groups.
///
/// This function:
/// - Builds client_groups and rule_groups from ClientConfigGroup and RuleConfigGroup entries
/// - Resolves group references using topological sort
/// - Collects named PEMs
/// - Expands DNS groups (composition, client chains) and validates them
/// - Validates all ServerConfigs and TunConfigs against the groups and PEMs
/// - Returns ValidatedConfigs containing configs and expanded DNS groups
pub fn create_server_configs(all_configs: Vec<Config>) -> std::io::Result<ValidatedConfigs> {
    create_server_configs_with_memory(all_configs, None)
}

pub(super) fn create_server_configs_with_memory(
    mut all_configs: Vec<Config>,
    memory: Option<crate::network::rule_set::MemorySources>,
) -> std::io::Result<ValidatedConfigs> {
    crate::network::rule_set::validate_remote_paths(&mut all_configs, &[])?;
    let rule_cache_dir = crate::network::rule_set::cache_directory(&all_configs)?;

    let certificates = crate::runtime::certificates::configure(&mut all_configs)?;
    let mut catalog = crate::runtime::control::catalog::CatalogDraft::capture(&mut all_configs)?;
    let mut control = super::ControlConfig::default();
    let mut compiler = crate::network::rules::Compiler::default();
    compiler.memory = memory.or_else(|| rule_cache_dir.is_none().then(Default::default));
    let mut reload_files = crate::network::rule_set::dependencies(&mut all_configs)?;
    reload_files.extend(super::pem_reload_dependencies(&mut all_configs)?);
    let remote_rules =
        crate::network::rule_set::normalize_sources(&mut all_configs, &mut compiler)?;
    crate::network::rule_set::load(&mut all_configs, &mut compiler)?;
    super::rule_visit::compile(&mut all_configs, &mut compiler)?;
    let mut global_limits = None;
    let mut global_default_dns = None;
    let mut ntp = None;
    // First pass: collect raw groups with unresolved references
    let mut raw_client_groups: HashMap<
        String,
        (super::GroupType, OneOrSome<super::ClientGroupMember>),
    > = HashMap::new();
    raw_client_groups.insert(
        String::from("direct"),
        (
            super::GroupType::RoundRobin,
            OneOrSome::One(super::ClientGroupMember::Client(ConfigSelection::Config(
                direct_client(catalog.as_ref()),
            ))),
        ),
    );

    let mut rule_groups: HashMap<String, Vec<RuleConfig>> = HashMap::new();
    rule_groups.insert(
        String::from("allow-all-direct"),
        vec![RuleConfig {
            criteria: Default::default(),
            action: RuleActionConfig::Allow {
                override_address: None,
                client_chains: NoneOrSome::One(ClientChain::default()),
            },
        }],
    );
    rule_groups.insert(
        String::from("block-all"),
        vec![RuleConfig {
            criteria: Default::default(),
            action: RuleActionConfig::Block,
        }],
    );

    let mut server_configs: Vec<ServerConfig> = vec![];
    let mut tun_configs: Vec<TunConfig> = vec![];
    let mut named_pems: HashMap<String, String> = HashMap::new();
    let mut dns_groups: HashMap<String, DnsConfigGroup> = HashMap::new();

    for config in all_configs.into_iter() {
        match config {
            Config::ClashApi(config) => control.listeners.push(config),
            Config::CacheFile(config) => {
                if control
                    .cache_file_path
                    .replace(config.cache_file_path)
                    .is_some()
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "cache_file_path may only be specified once across all config files",
                    ));
                }
            }
            Config::CertificateSource(_) | Config::RuleSourceGroup(_) => {}
            Config::GlobalSettings(settings) => {
                let limits = settings.limits;
                if global_limits.replace(limits).is_some() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "global_settings may only be specified once across all config files",
                    ));
                }
                limits.validate()?;
                if let Some(config) = &settings.ntp {
                    config.validate()?;
                }
                ntp = settings.ntp;
                global_default_dns = settings.default_dns;
            }
            Config::ClientConfigGroup(group) => {
                if raw_client_groups
                    .insert(
                        group.client_group.clone(),
                        (group.group_type, group.client_chains),
                    )
                    .is_some()
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("client group already exists: {}", group.client_group),
                    ));
                }
            }
            Config::RuleConfigGroup(group) => {
                if rule_groups
                    .insert(group.rule_group.clone(), group.rules.into_vec())
                    .is_some()
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("rule group already exists: {}", group.rule_group),
                    ));
                }
            }
            Config::Server(server_config) => {
                server_configs.push(server_config);
            }
            Config::TunServer(tun_config) => {
                if !cfg!(feature = "tun") {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Unsupported,
                        "TUN is not supported by this build",
                    ));
                }
                tun_configs.push(tun_config);
            }
            Config::NamedPem(pem) => {
                let pem_data = match pem.source {
                    PemSource::Data(data) => data,
                    PemSource::Path(_) => {
                        panic!("named pem path should have been converted to data");
                    }
                };

                if named_pems.insert(pem.pem.clone(), pem_data).is_some() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("named pem already exists: {}", pem.pem),
                    ));
                }
            }
            Config::DnsConfigGroup(group) => {
                let group_name = group.dns_group.clone();
                if dns_groups.insert(group_name.clone(), group).is_some() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("dns group already exists: {}", group_name),
                    ));
                }
            }
        }
    }

    let global_limits = global_limits.unwrap_or_default();

    // Resolve client groups using topological sort
    let mut client_groups = resolve_client_groups_topologically(raw_client_groups)?;

    client_groups = client_groups
        .into_iter()
        .map(|(name, hop)| {
            let hop = plan_ops::map_hop(hop, &mut |client| {
                compiler::lower_client(client, &named_pems, global_limits).map(DraftClient::Ready)
            })?;
            Ok((name, hop))
        })
        .collect::<std::io::Result<_>>()?;

    // Extract inline DNS configs from server/tun configs into dns_groups.
    // This replaces inline specs with group name references.
    let mut inline_dns_counter = 0u32;
    let mut default_dns_groups = HashSet::new();

    for config in server_configs.iter_mut() {
        let identity = {
            let bind = match &config.bind_location {
                BindLocation::Path(path) => format!(
                    "path:{}",
                    URL_SAFE_NO_PAD.encode(path.as_os_str().as_encoded_bytes())
                ),
                BindLocation::Address(_) => format!(
                    "address:{}",
                    URL_SAFE_NO_PAD.encode(config.bind_location.to_string())
                ),
                BindLocation::Unspecified {} => "no-listener".into(),
            };
            format!("server:{:?}:{bind}", config.transport)
        };
        extract_inline_dns(
            &mut config.dns,
            &mut dns_groups,
            &mut inline_dns_counter,
            &identity,
            &mut default_dns_groups,
        )?;
    }
    for config in tun_configs.iter_mut() {
        let identity = format!(
            "tun:{}",
            URL_SAFE_NO_PAD.encode(config.device_name.as_deref().unwrap_or("default"))
        );
        extract_inline_dns(
            &mut config.dns,
            &mut dns_groups,
            &mut inline_dns_counter,
            &identity,
            &mut default_dns_groups,
        )?;
    }

    // Runs after inbound extraction to preserve inline numbering. Normalizing once
    // gives inherited fake DNS a shared, stable persisted pool owner.
    extract_inline_dns(
        &mut global_default_dns,
        &mut dns_groups,
        &mut inline_dns_counter,
        "global_settings",
        &mut default_dns_groups,
    )?;
    for dns in server_configs
        .iter_mut()
        .map(|server| &mut server.dns)
        .chain(tun_configs.iter_mut().map(|tun| &mut tun.dns))
    {
        if dns.is_none() {
            *dns = global_default_dns.clone();
        }
    }

    // Validate endpoint resolver bindings even when a proxy is not selected yet.
    let dns_names: HashSet<_> = dns_groups.keys().cloned().collect();
    for hop in client_groups.values() {
        for client in plan_ops::clients(hop) {
            if let Some(binding) = &client.resolved().domain_resolver
                && !dns_names.contains(&binding.server)
            {
                return Err(crate::network::rules::invalid(format!(
                    "unknown domain_resolver '{}'",
                    binding.server
                )));
            }
        }
    }

    // Expand DNS group composition references for ALL groups (named + inline).
    let mut fake_policies = HashMap::new();
    let mut state_files = HashSet::new();
    for (name, group) in &dns_groups {
        let policy = group.fake_ip.as_ref().and_then(|config| config.options());
        if let Some(routing) = &group.routing {
            if !group.dns_servers.is_empty() {
                return Err(crate::network::rules::invalid(
                    "DNS routing group cannot also declare dns_servers",
                ));
            }
            routing.validate(policy.is_some())?;
            for dependency in routing.dependencies() {
                if !dns_groups.contains_key(dependency) {
                    return Err(crate::network::rules::invalid(format!(
                        "DNS routing group '{name}' references unknown group '{dependency}'"
                    )));
                }
            }
        }
        if let Some(options) = &policy {
            options.validate()?;
            if let Some(path) = &options.state_file
                && !state_files.insert(path.clone())
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "multiple fake DNS contexts own the same state_file",
                ));
            }
        }
        if group.fake_ip.is_none()
            && group
                .dns_servers
                .iter()
                .filter_map(|spec| spec.as_group_ref())
                .any(|name| {
                    dns_groups.get(name).is_some_and(|referenced| {
                        referenced
                            .fake_ip
                            .as_ref()
                            .and_then(|config| config.options())
                            .is_some()
                    })
                })
        {
            let message = if group.hosts.is_empty() {
                "DNS composition referencing a fake IP group requires an explicit fake_ip policy; reference the group directly to share its pool"
            } else {
                "DNS composition or inline hosts overlay referencing a fake IP group requires an explicit fake_ip policy for a separate context; to share its pool, put hosts on the referenced group and reference it without an overlay"
            };
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                message,
            ));
        }
        fake_policies.insert(name.clone(), policy);
    }
    let expanded_dns_groups = expand_dns_groups_composition(dns_groups)?;

    // Topological sort by bootstrap dependencies and detect errors
    // This is necessary if we have a DNS group A with bootstrap set to DNS group B, we need
    // to know to build DNS group B first.
    let dns_group_order = topological_sort_dns_groups_by_bootstrap(&expanded_dns_groups)?;

    // Expand and validate DNS specs (client chains, protocol compatibility).
    let mut final_dns_groups: Vec<ExpandedDnsGroup> = Vec::new();
    let group_names: HashSet<&str> = expanded_dns_groups.keys().map(|s| s.as_str()).collect();
    validate_dns_group_ref(
        &global_default_dns,
        &group_names,
        "global_settings.default_dns",
    )?;

    for name in dns_group_order {
        let group = expanded_dns_groups.get(&name).unwrap();
        let expanded_specs = expand_dns_specs(
            &group.specs,
            &client_groups,
            &named_pems,
            &group_names,
            global_limits,
        )?;
        final_dns_groups.push(ExpandedDnsGroup {
            routing: group.routing.clone(),
            hosts: group.hosts.clone(),
            fake_ip: fake_policies.remove(&name).flatten(),
            use_default_resolver: default_dns_groups.contains(&name),
            name,
            specs: expanded_specs,
        });
    }

    // An upstream may dial a proxy whose entrance uses another DNS group.
    // Include those edges together with bootstrap and policy edges to detect
    // recursion before any sockets or background tasks are created.
    let mut dependencies = HashMap::new();
    for group in &final_dns_groups {
        let mut deps = Vec::new();
        if let Some(routing) = &group.routing {
            deps.extend(routing.dependencies().map(String::from));
        }
        for spec in &group.specs {
            if let Some(name) = spec
                .bootstrap_url
                .as_ref()
                .filter(|name| group_names.contains(name.as_str()))
            {
                deps.push(name.clone());
            }
            for client in spec
                .client_chains
                .iter()
                .flat_map(|chain| chain.hops.iter().flat_map(super::composition::clients))
            {
                if let Some(binding) = &client.domain_resolver {
                    if !group_names.contains(binding.server.as_str()) {
                        return Err(crate::network::rules::invalid(format!(
                            "unknown domain_resolver '{}'",
                            binding.server
                        )));
                    }
                    deps.push(binding.server.clone());
                }
            }
        }
        dependencies.insert(group.name.clone(), deps);
    }
    let order = topological_sort(&dependencies)?;
    let mut groups_by_name: HashMap<_, _> = final_dns_groups
        .into_iter()
        .map(|group| (group.name.clone(), group))
        .collect();
    let final_dns_groups: Vec<_> = order
        .into_iter()
        .map(|name| groups_by_name.remove(&name).unwrap())
        .collect();

    let remote_rules = resolve_rule_downloads(
        remote_rules,
        &client_groups,
        &named_pems,
        &group_names,
        global_limits,
    )?;

    let mut result = Vec::new();
    for config in server_configs {
        let dns = config.dns.clone();
        let config = resolve_server_config(
            config,
            &client_groups,
            &rule_groups,
            &named_pems,
            global_limits,
        )?;
        validate_dns_group_ref(&dns, &group_names, "server config")?;
        result.push(ResolvedConfig::Server(config));
    }
    for config in tun_configs {
        let dns = config.dns.clone();
        let config = resolve_tun_config(
            config,
            &client_groups,
            &rule_groups,
            &named_pems,
            global_limits,
        )?;
        validate_dns_group_ref(&dns, &group_names, "server config")?;
        result.push(ResolvedConfig::TunServer(config));
    }
    crate::platform::desktop::validate_config(&result)?;
    if result
        .iter()
        .any(|config| matches!(config, ResolvedConfig::TunServer(tun) if tun.auto_route))
    {
        let binds = result
            .iter()
            .filter_map(|config| match config {
                ResolvedConfig::Server(server) => Some(&server.bind_location),
                _ => None,
            })
            .chain(control.listeners.iter().map(|listener| &listener.bind));
        for bind in binds {
            if let BindLocation::Address(addresses) = bind
                && addresses.iter().any(|address| !address.is_literal())
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "managed TUN requires literal listener addresses; native hostname lookup is disabled",
                ));
            }
        }
    }

    let mut evaluation_work = 0usize;
    for rule in super::resolved_visit::rules(&result) {
        let predicate = rule.criteria.compiled.as_ref().ok_or_else(|| {
            crate::network::rules::invalid("rule is missing its compiled predicate")
        })?;
        evaluation_work = evaluation_work.saturating_add(predicate.evaluation_work);
        if evaluation_work > crate::network::rules::MAX_ENTRIES {
            return Err(crate::network::rules::invalid(
                "expanded rule evaluation budget exceeded",
            ));
        }
    }

    let mut validated = ValidatedConfigs {
        ntp,
        catalog: None,
        control,
        certificates,
        reload_files,
        global_limits,
        configs: result,
        dns_groups: final_dns_groups,

        remote_rules,
        rule_cache_dir,
    };
    validated.visit_clients(&mut |client| {
        if let Some(binding) = &client.domain_resolver
            && !group_names.contains(binding.server.as_str())
        {
            return Err(crate::network::rules::invalid(format!(
                "unknown domain_resolver '{}'",
                binding.server
            )));
        }
        Ok(())
    })?;

    super::fake_dns::validate(
        &mut validated,
        catalog.as_ref().map(|catalog| catalog.selection.as_ref()),
    )?;
    refresh_catalog_clients(&mut validated, &client_groups, &mut catalog)?;
    validated.catalog = catalog
        .map(|catalog| {
            catalog.finish(|client| {
                compiler::compile_client(client, &client_groups, &named_pems, global_limits)
            })
        })
        .transpose()?;
    Ok(validated)
}

fn resolve_rule_downloads(
    sources: Vec<crate::network::rule_set::RuleSource>,
    clients: &compiler::Groups,
    pems: &HashMap<String, String>,
    dns_names: &HashSet<&str>,
    limits: GlobalLimits,
) -> std::io::Result<Vec<crate::network::rule_set::ResolvedRuleSource>> {
    sources
        .into_iter()
        .map(|source| {
            let source = source
                .map_chain(|chain| compiler::compile_chain(chain.hops, clients, pems, limits))?;
            let download = source.download.as_ref().expect("remote source checked");

            if !dns_names.contains(download.bootstrap_url.as_str()) {
                let parsed = ParsedDnsUrl::parse(&download.bootstrap_url).map_err(|_| {
                    crate::network::rules::invalid("invalid rule download bootstrap_url")
                })?;
                if parsed.has_hostname() {
                    return Err(crate::network::rules::invalid(
                        "rule download bootstrap_url requires an IP URL, system, or DNS group",
                    ));
                }
            }
            Ok(source)
        })
        .collect()
}

#[cfg(unix)]
pub(crate) fn validate_rule_bootstrap(
    configs: &[Config],
    sources: Vec<crate::network::rule_set::RuleSource>,
) -> std::io::Result<(
    GlobalLimits,
    Vec<crate::network::rule_set::ResolvedRuleSource>,
)> {
    use crate::network::rules::invalid;

    let mut limits = None;
    let mut pems = HashMap::new();
    let mut dns_names = HashSet::new();
    for config in configs {
        match config {
            Config::GlobalSettings(settings) => {
                settings.limits.validate()?;
                if limits.replace(settings.limits).is_some() {
                    return Err(invalid("global_settings may only be specified once"));
                }
            }
            Config::NamedPem(pem) => {
                let PemSource::Data(data) = &pem.source else {
                    return Err(invalid(
                        "bootstrap PEM paths must be loaded before validation",
                    ));
                };
                if pems.insert(pem.pem.clone(), data.clone()).is_some() {
                    return Err(invalid("named pem already exists"));
                }
            }
            Config::DnsConfigGroup(group) => {
                dns_names.insert(group.dns_group.as_str());
            }
            Config::ClientConfigGroup(group) if group.client_group == "direct" => {
                return Err(invalid("client group already exists: direct"));
            }
            _ => {}
        }
    }
    let limits = limits.unwrap_or_default();
    let mut raw = HashMap::from([(
        "direct".to_owned(),
        (
            super::GroupType::RoundRobin,
            OneOrSome::One(super::ClientGroupMember::Client(ConfigSelection::Config(
                ClientConfig::default(),
            ))),
        ),
    )]);
    for config in configs {
        if let Config::ClientConfigGroup(group) = config
            && raw
                .insert(
                    group.client_group.clone(),
                    (group.group_type.clone(), group.client_chains.clone()),
                )
                .is_some()
        {
            return Err(invalid("duplicate bootstrap client group"));
        }
    }
    let clients = resolve_client_groups_topologically(raw)?;
    let clients: compiler::Groups = clients
        .into_iter()
        .map(|(name, hop)| {
            Ok((
                name,
                plan_ops::map_hop(hop, &mut |client| {
                    compiler::lower_client(client, &pems, limits).map(DraftClient::Ready)
                })?,
            ))
        })
        .collect::<std::io::Result<_>>()?;
    let mut resolved = Vec::with_capacity(sources.len());
    for source in sources {
        let path = source.path.clone();
        let result = (|| {
            let download = source.download.as_ref().expect("remote source checked");
            if !dns_names.contains(download.bootstrap_url.as_str()) {
                let dns = ParsedDnsUrl::parse(&download.bootstrap_url)
                    .map_err(|_| invalid("invalid rule bootstrap_url"))?;
                if dns.has_hostname() {
                    return Err(invalid(
                        "missing-cache bootstrap URL requires a literal IP or named DNS group",
                    ));
                }
            }
            source.map_chain(|chain| compiler::compile_chain(chain.hops, &clients, &pems, limits))
        })();
        resolved.push(result.map_err(|error| {
            std::io::Error::new(
                error.kind(),
                format!("rule bootstrap {}: {error}", path.display()),
            )
        })?);
    }
    Ok((limits, resolved))
}

pub(super) fn resolve_rule_config(
    mut rule: RuleConfig,
    client_groups: &compiler::Groups,
    named_pems: &HashMap<String, String>,
    global_limits: GlobalLimits,
) -> std::io::Result<ResolvedRuleConfig> {
    rule.compile(&mut crate::network::rules::Compiler::default())?;
    let action = match rule.action {
        RuleActionConfig::Block => ResolvedRuleActionConfig::Block,
        RuleActionConfig::Allow {
            override_address,
            mut client_chains,
        } => {
            if client_chains.is_unspecified() {
                client_chains = NoneOrSome::One(ClientChain::default());
            }
            if matches!(client_chains, NoneOrSome::None) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "client_chains cannot be empty; omit the field for default direct connection",
                ));
            }
            let client_chains = plan_ops::map_some(client_chains, &mut |chain| {
                compiler::compile_chain(chain.hops, client_groups, named_pems, global_limits)
            })?;
            ResolvedRuleActionConfig::Allow {
                override_address,
                client_chains,
            }
        }
    };
    Ok(ResolvedRuleConfig {
        criteria: rule.criteria,
        action,
    })
}

pub(super) fn resolve_rules(
    mut rules: NoneOrSome<ConfigSelection<RuleConfig>>,
    client_groups: &compiler::Groups,
    rule_groups: &HashMap<String, Vec<RuleConfig>>,
    named_pems: &HashMap<String, String>,
    global_limits: GlobalLimits,
) -> std::io::Result<NoneOrSome<ResolvedRuleConfig>> {
    ConfigSelection::replace_none_or_some_groups(&mut rules, rule_groups)?;
    plan_ops::map_some(rules, &mut |rule| {
        resolve_rule_config(
            rule.unwrap_config(),
            client_groups,
            named_pems,
            global_limits,
        )
    })
}

fn resolve_dns_binding(dns: Option<DnsConfig>) -> Option<ResolvedDnsConfig> {
    dns.map(|dns| ResolvedDnsConfig {
        group: dns.resolved_group().map(str::to_owned),
    })
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod default_dns_tests;

#[cfg(test)]
mod hosts_tests;
