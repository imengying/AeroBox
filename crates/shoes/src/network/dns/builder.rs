//! DNS resolver builder and registry.

use std::sync::Arc;
use std::time::Duration;

use ipnetwork::IpNetwork;
use rustc_hash::FxHashMap;

use super::context::{DnsContext, FakeDnsResolver};
use super::fake_ip::{FakeIpOptions, FakeIpPool};
use super::hosts::HostsResolver;
use super::real_only;
use super::system::SystemResolver;
use crate::config::{ExpandedDnsGroup, GlobalLimits, ResolvedDnsConfig};
use crate::network::dns::parsed::{ParsedDnsServer, ParsedDnsUrl};
use crate::network::resolver::{CachingNativeResolver, Resolver};

mod plan;

#[cfg(test)]
pub use plan::build_resolver;
#[cfg(test)]
use plan::{
    DnsResolverPlan, build_hickory_resolver_group, build_plan, try_build_hickory_pool_from_plans,
};
use plan::{build_native_bootstrap, build_resolver_from_specs};

pub(crate) async fn check_interception(
    configs: &[crate::config::ResolvedConfig],
    groups: &[ExpandedDnsGroup],
) -> std::io::Result<()> {
    let mut forbidden: Vec<IpNetwork> = groups
        .iter()
        .filter_map(|group| group.fake_ip.as_ref())
        .flat_map(|options| options.ipv4_range.iter().chain(options.ipv6_range.iter()))
        .map(|range| range.parse().map_err(std::io::Error::other))
        .collect::<std::io::Result<_>>()?;
    forbidden.extend(
        crate::config::tun_endpoint_ips(configs).map(|ip| IpNetwork::from(ip.to_canonical())),
    );
    let forbidden: Arc<[IpNetwork]> = forbidden.into();
    for config in configs {
        let crate::config::ResolvedConfig::TunServer(tun) = config else {
            continue;
        };
        if tun.dns_hijack != Some(true) {
            continue;
        }
        let uses_system = match tun.dns.as_ref().and_then(ResolvedDnsConfig::resolved_group) {
            None => true,
            Some(name) => groups
                .iter()
                .find(|group| group.name == name)
                .is_some_and(|group| {
                    group.use_default_resolver
                        || group.specs.iter().any(|spec| spec.url == "system")
                }),
        };
        if uses_system {
            SystemResolver::check_configuration(forbidden.clone()).await?;
        }
    }
    Ok(())
}

#[derive(Clone)]
struct PoolState {
    options: FakeIpOptions,
    pool: Arc<FakeIpPool>,
}

impl PoolState {
    fn compatible(&self, options: &FakeIpOptions) -> std::io::Result<bool> {
        let parse_network = |range: &Option<String>| {
            range
                .as_deref()
                .map(str::parse::<IpNetwork>)
                .transpose()
                .map_err(std::io::Error::other)
        };
        if parse_network(&self.options.ipv4_range)? != parse_network(&options.ipv4_range)?
            || parse_network(&self.options.ipv6_range)? != parse_network(&options.ipv6_range)?
            || self.options.max_entries != options.max_entries
        {
            return Ok(false);
        }
        self.pool.state_file_matches(options.state_file.as_deref())
    }
}

/// Registry of resolved DNS groups with lazy default resolver.
pub struct DnsRegistry {
    limits: GlobalLimits,
    groups: FxHashMap<String, Arc<dyn Resolver>>,
    scoped: parking_lot::Mutex<FxHashMap<usize, Arc<dyn Resolver>>>,
    system_groups: std::collections::HashMap<String, bool>,
    /// Default resolver, created lazily only if needed.
    default_resolver: Option<Arc<dyn Resolver>>,
    forbidden: Arc<[IpNetwork]>,
    pools: FxHashMap<String, PoolState>,
}

impl DnsRegistry {
    /// Build DNS needed by first-download routes before rule sources exist.
    /// A DNS policy is not substituted when it depends on the missing rules.
    #[cfg(unix)]
    pub(crate) async fn prepare_rule_bootstrap(
        configs: &[crate::config::Config],
        sources: &[crate::network::rule_set::ResolvedRuleSource],
        retained_ranges: &[IpNetwork],
        limits: GlobalLimits,
    ) -> std::io::Result<Self> {
        use crate::config::Config;
        let guard = Self::for_rule_bootstrap(configs, retained_ranges, limits)?;
        let configured_names: std::collections::HashSet<_> = configs
            .iter()
            .filter_map(|config| match config {
                Config::DnsConfigGroup(group) => Some(group.dns_group.as_str()),
                _ => None,
            })
            .collect();
        let mut needed = std::collections::HashSet::<String>::new();
        for source in sources {
            if let Some(download) = &source.download {
                if configured_names.contains(download.bootstrap_url.as_str())
                    || (!download.bootstrap_url.contains("://")
                        && download.bootstrap_url != "system")
                {
                    needed.insert(download.bootstrap_url.clone());
                }
                for client in download
                    .client_chain
                    .hops
                    .iter()
                    .flat_map(crate::config::composition::clients)
                    .flat_map(crate::config::resolved_visit::client_tree)
                {
                    if let Some(binding) = &client.domain_resolver {
                        needed.insert(binding.server.clone());
                    }
                }
            }
        }
        fn add_chain(
            chain: &crate::config::ClientChain,
            clients: &mut std::collections::HashSet<String>,
            dns: &mut std::collections::HashSet<String>,
        ) {
            fn add_selection(
                selection: &crate::config::ConfigSelection<crate::config::ClientConfig>,
                clients: &mut std::collections::HashSet<String>,
                dns: &mut std::collections::HashSet<String>,
            ) {
                use crate::config::ConfigSelection;
                match selection {
                    ConfigSelection::GroupName(name) if name != "direct" => {
                        clients.insert(name.clone());
                    }
                    ConfigSelection::Config(client) => {
                        if let Some(binding) = &client.domain_resolver {
                            dns.insert(binding.server.clone());
                        }
                    }
                    _ => {}
                }
            }
            for hop in chain.hops.iter() {
                match hop {
                    crate::config::ClientChainHop::Single(selection) => {
                        add_selection(selection, clients, dns)
                    }
                    crate::config::ClientChainHop::Pool(selections) => {
                        for selection in selections.iter() {
                            add_selection(selection, clients, dns);
                        }
                    }
                }
            }
        }
        // Include only transports and resolvers needed by the first download.
        // An unrelated DNS routing policy may itself need the missing rules.
        let mut subset: Vec<_> = configs
            .iter()
            .filter(|config| matches!(config, Config::NamedPem(_)))
            .cloned()
            .collect();
        let mut needed_clients = std::collections::HashSet::<String>::new();
        let mut added_clients = std::collections::HashSet::new();
        let mut added = std::collections::HashSet::new();
        loop {
            let pending: Vec<_> = needed.difference(&added).cloned().collect();
            let pending_clients: Vec<_> =
                needed_clients.difference(&added_clients).cloned().collect();
            if pending.is_empty() && pending_clients.is_empty() {
                break;
            }
            for name in pending_clients {
                let group = configs
                    .iter()
                    .find_map(|config| match config {
                        Config::ClientConfigGroup(group) if group.client_group == name => {
                            Some(group)
                        }
                        _ => None,
                    })
                    .ok_or_else(|| {
                        crate::network::rules::invalid(format!(
                            "unknown rule bootstrap client group '{name}'"
                        ))
                    })?;
                for member in group.client_chains.iter() {
                    add_chain(
                        &member.clone().into_chain(),
                        &mut needed_clients,
                        &mut needed,
                    );
                }
                subset.push(Config::ClientConfigGroup(group.clone()));
                added_clients.insert(name);
            }
            for name in pending {
                let group = configs
                    .iter()
                    .find_map(|config| match config {
                        Config::DnsConfigGroup(group) if group.dns_group == name => Some(group),
                        _ => None,
                    })
                    .ok_or_else(|| {
                        crate::network::rules::invalid(format!(
                            "unknown rule bootstrap DNS group '{name}'"
                        ))
                    })?;
                if group.routing.is_some()
                    || group
                        .fake_ip
                        .as_ref()
                        .and_then(|fake| fake.options())
                        .is_some()
                {
                    return Err(crate::network::rules::invalid(format!(
                        "rule bootstrap DNS '{name}' depends on routing or synthetic DNS; use an independent physical resolver"
                    )));
                }
                for spec in group.dns_servers.iter() {
                    if let Some(name) = spec.as_group_ref() {
                        needed.insert(name.to_owned());
                    }
                    if let Some(name) = spec.bootstrap_url().filter(|name| {
                        configured_names.contains(*name)
                            || (*name != "system" && !name.contains("://"))
                    }) {
                        needed.insert(name.to_owned());
                    }
                    for chain in spec.client_chains().iter() {
                        add_chain(chain, &mut needed_clients, &mut needed);
                    }
                }
                subset.push(Config::DnsConfigGroup(group.clone()));
                added.insert(name);
            }
        }
        subset.push(Config::GlobalSettings(crate::config::GlobalSettings {
            limits,
            ..Default::default()
        }));
        let validated = crate::config::create_server_configs(subset)?;
        let mut registry =
            build_dns_registry_reusing(validated.dns_groups, limits, Some(&guard)).await?;
        registry.forbidden = guard.forbidden;
        Ok(registry)
    }
    pub(crate) fn retire_network(&mut self) {
        self.groups = Default::default();
        self.scoped.get_mut().clear();
        self.system_groups = Default::default();
        self.default_resolver = None;
    }

    #[cfg(unix)]
    pub(crate) fn for_rule_bootstrap(
        configs: &[crate::config::Config],
        retained_ranges: &[IpNetwork],
        limits: GlobalLimits,
    ) -> std::io::Result<Self> {
        let mut forbidden = retained_ranges.to_vec();
        for config in configs {
            let policy = match config {
                crate::config::Config::GlobalSettings(settings) => settings
                    .default_dns
                    .as_ref()
                    .and_then(|dns| dns.fake_ip.as_ref()),
                crate::config::Config::DnsConfigGroup(group) => group.fake_ip.as_ref(),
                crate::config::Config::Server(server) => {
                    server.dns.as_ref().and_then(|dns| dns.fake_ip.as_ref())
                }
                crate::config::Config::TunServer(tun) => {
                    tun.dns.as_ref().and_then(|dns| dns.fake_ip.as_ref())
                }
                _ => None,
            };
            if let Some(options) = policy.and_then(|policy| policy.options()) {
                options.validate()?;
                for range in options.ipv4_range.iter().chain(options.ipv6_range.iter()) {
                    forbidden.push(range.parse::<IpNetwork>().map_err(std::io::Error::other)?);
                }
            }
        }
        let protect_tun_endpoints = configs.iter().any(|config| {
            matches!(config, crate::config::Config::TunServer(tun) if tun.auto_route || tun.dns_hijack == Some(true))
        });
        if !forbidden.is_empty() || protect_tun_endpoints {
            forbidden.extend(
                crate::config::source_tun_endpoint_ips(configs)
                    .map(|ip| IpNetwork::from(ip.to_canonical())),
            );
        }
        Ok(Self {
            limits,
            forbidden: forbidden.into(),
            ..Self::new()
        })
    }

    pub(crate) async fn rule_bootstrap(&self, url: &str) -> std::io::Result<Arc<dyn Resolver>> {
        if let Some(resolver) = self.get_by_name(url) {
            if self.system_groups.get(url) == Some(&true) {
                SystemResolver::check_native_configuration(self.forbidden.clone()).await?;
            }
            return Ok(real_only(resolver, self.forbidden.clone()));
        }
        let parsed = ParsedDnsUrl::parse(url)
            .map_err(|_| crate::network::rules::invalid("invalid rule bootstrap_url"))?;
        if parsed.has_hostname() {
            return Err(crate::network::rules::invalid(
                "rule bootstrap URL must use an IP address",
            ));
        }
        let server = parsed
            .to_parsed_server(None)
            .map_err(std::io::Error::other)?;
        let endpoint = match &server {
            ParsedDnsServer::System => {
                SystemResolver::check_native_configuration(self.forbidden.clone()).await?;
                None
            }
            ParsedDnsServer::Udp { addr }
            | ParsedDnsServer::Tcp { addr }
            | ParsedDnsServer::Quic { addr, .. }
            | ParsedDnsServer::Tls { addr, .. }
            | ParsedDnsServer::Https { addr, .. }
            | ParsedDnsServer::H3 { addr, .. } => Some(addr.ip()),
        };
        if endpoint.is_some_and(|ip| {
            self.forbidden
                .iter()
                .any(|range| range.contains(ip) || range.contains(ip.to_canonical()))
        }) {
            return Err(crate::network::rules::invalid(
                "rule bootstrap endpoint overlaps a synthetic endpoint",
            ));
        }
        build_native_bootstrap(server, self.limits, &self.forbidden)
            .map(|resolver| self.scope(resolver))
    }

    /// Creates a new empty registry.
    pub fn new() -> Self {
        Self {
            limits: crate::runtime::resources::limits(),
            groups: FxHashMap::default(),
            scoped: Default::default(),
            system_groups: Default::default(),
            default_resolver: None,
            forbidden: Arc::from([]),
            pools: FxHashMap::default(),
        }
    }

    /// Register a DNS group.
    pub fn register(&mut self, name: String, resolver: Arc<dyn Resolver>) {
        self.groups.insert(name, super::network::scoped(resolver));
        self.scoped.get_mut().clear();
    }

    /// Get a resolver by group name, returns None if not found.
    pub fn get_by_name(&self, name: &str) -> Option<Arc<dyn Resolver>> {
        self.groups
            .get(name)
            .cloned()
            .map(|resolver| self.scope(resolver))
    }

    fn scope(&self, resolver: Arc<dyn Resolver>) -> Arc<dyn Resolver> {
        let key = Arc::as_ptr(&resolver) as *const () as usize;
        self.scoped
            .lock()
            .entry(key)
            .or_insert_with(|| {
                super::routing::scope(
                    resolver,
                    self.groups
                        .iter()
                        .map(|(name, resolver)| (name.clone(), resolver.clone())),
                )
            })
            .clone()
    }

    pub(crate) fn forbidden_ranges(&self) -> &[IpNetwork] {
        &self.forbidden
    }

    /// Gets or creates the guarded underlying system resolver with cached native lookups.
    /// Used when the effective DNS binding has no group after inheritance.
    pub fn get_or_create_default(&mut self) -> Arc<dyn Resolver> {
        let resolver = self.get_or_create_default_raw();
        self.scope(resolver)
    }

    fn get_or_create_default_raw(&mut self) -> Arc<dyn Resolver> {
        let forbidden = self.forbidden.clone();

        self.default_resolver
            .get_or_insert_with(|| {
                super::network::scoped(real_only(
                    Arc::new(SystemResolver::new(
                        Arc::new(CachingNativeResolver::new()),
                        forbidden.clone(),
                        Duration::from_secs(5),
                    )),
                    forbidden,
                ))
            })
            .clone()
    }

    /// Gets the resolver for a compiled listener binding, or the underlying system resolver.
    pub fn get_for_server(&mut self, dns: Option<&ResolvedDnsConfig>) -> Arc<dyn Resolver> {
        match dns.and_then(|c| c.resolved_group()) {
            Some(group_name) => self
                .get_by_name(group_name)
                .expect("dns group should exist (validated)"),
            None => self.get_or_create_default(),
        }
    }

    fn pool_handles(&self) -> Vec<Arc<FakeIpPool>> {
        self.pools
            .values()
            .map(|state| state.pool.clone())
            .collect()
    }

    pub async fn checkpoint(&self) -> std::io::Result<()> {
        let pools = self.pool_handles();
        tokio::task::spawn_blocking(move || checkpoint_pools(pools))
            .await
            .map_err(std::io::Error::other)?
    }

    pub async fn shutdown_checkpoint(&self) -> std::io::Result<()> {
        let pools = self.pool_handles();
        tokio::task::spawn_blocking(move || {
            let mut error = None;
            for pool in pools {
                if let Err(failure) = pool.shutdown_checkpoint() {
                    error = Some(failure);
                }
            }
            error.map_or(Ok(()), Err)
        })
        .await
        .map_err(std::io::Error::other)?
    }

    pub fn snapshot_task(&self) -> DnsSnapshotTask {
        let pools: Vec<_> = self
            .pool_handles()
            .into_iter()
            .filter(|pool| pool.persistent())
            .collect();
        if pools.is_empty() {
            return DnsSnapshotTask(None);
        }
        DnsSnapshotTask(Some(tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(60)).await;
                let pools = pools.clone();
                let result = tokio::task::spawn_blocking(move || checkpoint_pools(pools)).await;
                match result {
                    Ok(Ok(())) => (),
                    failure => log::warn!("Fake DNS snapshot failed: {failure:?}"),
                }
            }
        })))
    }
}

fn group_uses_system(
    group: &mut ExpandedDnsGroup,
    system_groups: &std::collections::HashMap<String, bool>,
) -> std::io::Result<bool> {
    if let Some(routing) = &group.routing {
        return Ok(routing
            .dependencies()
            .any(|name| system_groups.get(name) == Some(&true)));
    }
    if group.use_default_resolver {
        return Ok(true);
    }
    for spec in &mut group.specs {
        if spec.url == "system" {
            return Ok(true);
        }
        let mut proxy_hostname = false;
        for chain in &mut spec.client_chains {
            for hop in chain.hops.iter_mut() {
                crate::config::resolved_visit::visit_hop(hop, &mut |client| {
                    proxy_hostname |= client.address.address().hostname().is_some();
                    Ok(())
                })?;
            }
        }
        if (proxy_hostname || ParsedDnsUrl::parse(&spec.url).is_ok_and(|url| url.has_hostname()))
            && spec.bootstrap_url.as_ref().is_none_or(|bootstrap| {
                system_groups
                    .get(bootstrap)
                    .copied()
                    .unwrap_or(bootstrap == "system")
            })
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn checkpoint_pools(pools: Vec<Arc<FakeIpPool>>) -> std::io::Result<()> {
    let mut error = None;
    for pool in pools {
        if let Err(failure) = pool.checkpoint() {
            log::warn!("Fake DNS pool checkpoint failed: {failure}");
            error = Some(failure);
        }
    }
    error.map_or(Ok(()), Err)
}

pub struct DnsSnapshotTask(Option<tokio::task::JoinHandle<()>>);

impl Drop for DnsSnapshotTask {
    fn drop(&mut self) {
        if let Some(task) = &self.0 {
            task.abort();
        }
    }
}

impl Default for DnsRegistry {
    fn default() -> Self {
        Self::new()
    }
}

/// Build DnsRegistry from expanded DNS groups.
///
/// Groups must be in topological order (bootstrap dependencies first).
/// This function:
/// - Builds client chain groups from expanded client chains
/// - Resolves hostnames in DNS URLs using bootstrap resolvers
/// - Creates HickoryResolver instances
#[cfg(test)]
pub async fn build_dns_registry(groups: Vec<ExpandedDnsGroup>) -> std::io::Result<DnsRegistry> {
    build_dns_registry_with_limits(groups, crate::runtime::resources::limits()).await
}

pub async fn build_dns_registry_with_limits(
    groups: Vec<ExpandedDnsGroup>,
    limits: GlobalLimits,
) -> std::io::Result<DnsRegistry> {
    build_dns_registry_reusing(groups, limits, None).await
}

pub async fn build_dns_registry_reusing(
    groups: Vec<ExpandedDnsGroup>,
    limits: GlobalLimits,
    previous: Option<&DnsRegistry>,
) -> std::io::Result<DnsRegistry> {
    build_dns_registry_for_runtime(groups, limits, previous, &[], false).await
}

pub async fn build_dns_registry_for_runtime(
    groups: Vec<ExpandedDnsGroup>,
    limits: GlobalLimits,
    previous: Option<&DnsRegistry>,
    synthetic_endpoints: &[std::net::IpAddr],
    protect_tun_endpoints: bool,
) -> std::io::Result<DnsRegistry> {
    let active_options = groups.iter().filter_map(|group| group.fake_ip.as_ref());
    let retained_options = previous
        .into_iter()
        .flat_map(|registry| registry.pools.values().map(|state| &state.options));
    let pool_ranges: Result<Vec<IpNetwork>, _> = active_options
        .chain(retained_options)
        .flat_map(|options| options.ipv4_range.iter().chain(options.ipv6_range.iter()))
        .map(|range| range.parse())
        .collect();
    let pool_ranges = pool_ranges.map_err(std::io::Error::other)?;
    crate::config::validate_tun_endpoints(synthetic_endpoints.iter().copied(), &pool_ranges)?;

    let mut forbidden = pool_ranges;
    if let Some(previous) = previous {
        for range in previous.forbidden_ranges() {
            if !forbidden.contains(range) {
                forbidden.push(*range);
            }
        }
    }
    if !forbidden.is_empty() || protect_tun_endpoints {
        for endpoint in synthetic_endpoints {
            let range = IpNetwork::from(endpoint.to_canonical());
            if !forbidden.contains(&range) {
                forbidden.push(range);
            }
        }
    }
    let mut registry = DnsRegistry {
        limits,
        forbidden: forbidden.into(),
        pools: previous
            .map(|registry| registry.pools.clone())
            .unwrap_or_default(),
        ..DnsRegistry::new()
    };

    let mut bootstraps = FxHashMap::default();
    for mut group in groups {
        if group.hosts.addresses().any(|ip| {
            registry
                .forbidden
                .iter()
                .any(|range| range.contains(ip.to_canonical()))
        }) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "DNS group '{}' hosts address overlaps a synthetic endpoint",
                    group.name
                ),
            ));
        }
        let system = group_uses_system(&mut group, &registry.system_groups)?;
        registry.system_groups.insert(group.name.clone(), system);
        for spec in &group.specs {
            for endpoint in std::iter::once(spec.url.as_str()).chain(spec.bootstrap_url.as_deref())
            {
                if let Ok(url) = url::Url::parse(endpoint) {
                    let ip = match url.host() {
                        Some(url::Host::Ipv4(ip)) => Some(std::net::IpAddr::V4(ip)),
                        Some(url::Host::Ipv6(ip)) => Some(std::net::IpAddr::V6(ip)),
                        Some(url::Host::Domain(host)) => host.parse().ok(),
                        None => None,
                    };
                    if ip.is_some_and(|ip| {
                        registry
                            .forbidden
                            .iter()
                            .any(|range| range.contains(ip.to_canonical()))
                    }) {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "DNS/bootstrap endpoint overlaps a synthetic endpoint",
                        ));
                    }
                }
            }
        }
        if group.fake_ip.is_some() && group.specs.iter().any(|spec| spec.url == "system") {
            SystemResolver::check_configuration(registry.forbidden.clone()).await?;
        }
        let routing = group
            .routing
            .take()
            .map(|config| {
                super::routing::RoutingResolver::new(config, |name| registry.get_by_name(name))
            })
            .transpose()?;
        let resolver: Arc<dyn Resolver> = if let Some(routing) = &routing {
            routing.clone()
        } else if group.use_default_resolver {
            registry.get_or_create_default_raw()
        } else {
            build_resolver_from_specs(&group.specs, &registry, &group.name, &mut bootstraps)?
        };
        let hosts = Arc::new(group.hosts);
        let real = real_only(
            HostsResolver::wrap(hosts.clone(), resolver),
            registry.forbidden.clone(),
        );
        let old = previous.and_then(|previous| previous.pools.get(&group.name));
        let resolver: Arc<dyn Resolver> = if let Some(options) = group.fake_ip {
            options.validate()?;
            let pool = if let Some(old) = old {
                if !old.compatible(&options)? {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!(
                            "DNS group '{}' changes fake IP pool ownership/range/capacity; explicit restart required",
                            group.name
                        ),
                    ));
                }
                old.pool.clone()
            } else {
                let options = options.clone();
                let owner = group.name.clone();
                Arc::new(
                    tokio::task::spawn_blocking(move || FakeIpPool::new_scoped(&options, &owner))
                        .await
                        .map_err(std::io::Error::other)??,
                )
            };
            registry.pools.insert(
                group.name.clone(),
                PoolState {
                    options: options.clone(),
                    pool: pool.clone(),
                },
            );
            let context = Arc::new(
                DnsContext::with_pool(options, real.clone(), pool)?
                    .with_hosts(hosts)
                    .with_routing(routing),
            );
            Arc::new(FakeDnsResolver::new(real, context))
        } else {
            if old.is_some() {
                log::warn!(
                    "Fake DNS disabled for '{}'; cached fake addresses may fail",
                    group.name
                );
            }
            real
        };
        registry.register(group.name, resolver);
    }

    Ok(registry)
}

#[cfg(test)]
mod tests;
