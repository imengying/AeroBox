//! DNS resolver plan construction, pooling, and lazy bootstrap factory helpers.

use std::sync::Arc;
use std::time::Duration;

use ipnetwork::IpNetwork;
use rustc_hash::FxHashMap;

use super::DnsRegistry;
use crate::config::{ExpandedDnsSpec, GlobalLimits};
use crate::network::dns::composite_resolver::CompositeResolver;
use crate::network::dns::hickory_resolver::{HickoryResolver, HickoryResolverOptions};
use crate::network::dns::parsed::{ParsedDnsServer, ParsedDnsServerEntry, ParsedDnsUrl};
use crate::network::dns::real_only;
use crate::network::dns::system::SystemResolver;
use crate::network::resolver::{
    CachingNativeResolver, NativeResolver, RefreshPolicy, RefreshingResolver, Resolver,
    ResolverFactory, TimeoutResolver,
};
use crate::option_util::NoneOrSome;
use crate::transport::tcp::chain_builder::{
    build_client_chain_group_with_limits, build_direct_chain_group,
};

pub(super) fn build_native_bootstrap(
    server: ParsedDnsServer,
    limits: GlobalLimits,
    forbidden: &Arc<[IpNetwork]>,
) -> std::io::Result<Arc<dyn Resolver>> {
    let native = real_only(Arc::new(NativeResolver::new()), forbidden.clone());
    let entry = ParsedDnsServerEntry::new(
        server,
        Arc::new(build_direct_chain_group(native.clone())),
        native,
        crate::network::dns::IpStrategy::default(),
        10, // Default timeout for bootstrap
        5,  // Default connect timeout for bootstrap
        2,  // Default attempts for bootstrap
    );
    Ok(real_only(
        build_resolver_with_limits(vec![entry], limits, forbidden.clone())?,
        forbidden.clone(),
    ))
}

/// Wrap a resolver with optional timeout and return as Arc<dyn Resolver>.
/// Wraps in TimeoutResolver before Arc to avoid double indirection.
fn wrap_resolver<T: Resolver + 'static>(resolver: T, timeout_secs: u32) -> Arc<dyn Resolver> {
    if timeout_secs > 0 {
        Arc::new(TimeoutResolver::with_timeout(
            resolver,
            Duration::from_secs(timeout_secs as u64),
        ))
    } else {
        Arc::new(resolver)
    }
}

/// Cloneable build plan that can reconstruct a fresh hickory resolver.
/// Used as the factory for RefreshingResolver so that refresh discards
/// the old hickory connection pool entirely.
#[derive(Clone)]
pub(super) struct HickoryResolverPlan {
    parsed_url: ParsedDnsUrl,
    pub(super) chain_group: Arc<crate::network::client_proxy_chain::ClientChainGroup>,
    pub(super) bootstrap_resolver: Arc<dyn Resolver>,
    chain_key: String,
    bootstrap_key: Option<String>,
    options: HickoryResolverOptions,
    description: String,
}

impl HickoryResolverPlan {
    pub(super) fn is_pool_compatible_with(&self, other: &Self) -> bool {
        self.chain_key == other.chain_key
            && self.bootstrap_key == other.bootstrap_key
            && self.options == other.options
    }

    async fn resolved_name_server_pairs(
        &self,
    ) -> std::io::Result<Vec<(std::net::IpAddr, hickory_resolver::config::ConnectionConfig)>> {
        let resolved_ips = match self.parsed_url.hostname() {
            Some(hostname) => {
                let location = crate::address::NetLocation::new(
                    crate::address::Address::Hostname(hostname.to_string()),
                    0,
                );
                let addrs = self
                    .bootstrap_resolver
                    .resolve_location(&location)
                    .await
                    .map_err(|error| {
                        crate::runtime::diagnostics::stage_context(
                            "dns_bootstrap",
                            format!("hostname={hostname}"),
                            error,
                        )
                    })?;
                if addrs.is_empty() {
                    return Err(crate::runtime::diagnostics::stage_context(
                        "dns_bootstrap",
                        format!("hostname={hostname}"),
                        std::io::Error::new(
                            std::io::ErrorKind::NotFound,
                            crate::runtime::diagnostics::DnsNoData,
                        ),
                    ));
                }

                let mut ips = Vec::with_capacity(addrs.len());
                for ip in addrs.into_iter().map(|addr| addr.ip()) {
                    if !ips.contains(&ip) {
                        ips.push(ip);
                    }
                }

                log::debug!(
                    "HickoryResolverPlan ({}): resolved {} to {:?}",
                    self.description,
                    hostname,
                    ips
                );
                ips
            }
            None => vec![],
        };

        if resolved_ips.is_empty() {
            let server = self
                .parsed_url
                .to_parsed_server(None)
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            return server_to_ns_config(&server)
                .map(|pair| vec![pair])
                .ok_or_else(|| {
                    std::io::Error::other(format!(
                        "resolver plan '{}' did not produce a nameserver config",
                        self.description
                    ))
                });
        }

        let mut ns_pairs = Vec::with_capacity(resolved_ips.len());
        for ip in resolved_ips {
            let server = self
                .parsed_url
                .to_parsed_server(Some(ip))
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            let pair = server_to_ns_config(&server).ok_or_else(|| {
                std::io::Error::other(format!(
                    "resolver plan '{}' did not produce a nameserver config",
                    self.description
                ))
            })?;
            ns_pairs.push(pair);
        }

        Ok(ns_pairs)
    }

    /// Build a fresh resolver, re-resolving hostname upstreams if needed.
    /// When a hostname resolves to multiple IPs, all are expanded into
    /// nameserver configs inside a single pooled hickory resolver.
    async fn build(&self) -> std::io::Result<Arc<dyn Resolver>> {
        let ns_pairs = self.resolved_name_server_pairs().await?;

        if ns_pairs.len() > 1 {
            let resolver = HickoryResolver::build_pooled(
                ns_pairs,
                self.chain_group.clone(),
                self.bootstrap_resolver.clone(),
                self.options,
                self.description.clone(),
            )?;
            return Ok(Arc::new(resolver));
        }

        // Single IP or IP-literal upstream: build normally.
        let resolved_ip = ns_pairs.first().map(|(ip, _)| *ip);
        let server = self
            .parsed_url
            .to_parsed_server(resolved_ip)
            .map_err(|e| std::io::Error::other(e.to_string()))?;

        build_hickory_from_server(
            server,
            self.chain_group.clone(),
            self.bootstrap_resolver.clone(),
            self.options,
        )
    }
}

pub(super) async fn try_build_hickory_pool_from_plans(
    plans: &[HickoryResolverPlan],
) -> std::io::Result<Option<Arc<dyn Resolver>>> {
    if plans.len() < 2 {
        return Ok(None);
    }

    let first = &plans[0];
    if plans
        .iter()
        .skip(1)
        .any(|plan| !plan.is_pool_compatible_with(first))
    {
        return Ok(None);
    }

    let mut ns_pairs = Vec::new();
    for plan in plans {
        ns_pairs.extend(plan.resolved_name_server_pairs().await?);
    }

    if ns_pairs.len() < 2 {
        return Ok(None);
    }

    let descriptions: Vec<String> = plans.iter().map(|plan| plan.description.clone()).collect();
    let description = format!("pool[{}]", descriptions.join(", "));
    let resolver = HickoryResolver::build_pooled(
        ns_pairs,
        first.chain_group.clone(),
        first.bootstrap_resolver.clone(),
        first.options,
        description,
    )?;
    Ok(Some(Arc::new(resolver)))
}

pub(super) async fn build_hickory_resolver_group(
    plans: &[HickoryResolverPlan],
) -> std::io::Result<Arc<dyn Resolver>> {
    if plans.is_empty() {
        return Err(std::io::Error::other(
            "no hickory resolver plans configured",
        ));
    }

    if let Some(pooled) = try_build_hickory_pool_from_plans(plans).await? {
        return Ok(pooled);
    }

    let mut resolvers = Vec::with_capacity(plans.len());
    for plan in plans {
        resolvers.push(plan.build().await?);
    }

    if resolvers.len() == 1 {
        Ok(resolvers.pop().unwrap())
    } else {
        Ok(Arc::new(CompositeResolver::new(resolvers)))
    }
}

/// Construct a single HickoryResolver from a ParsedDnsServer.
fn build_hickory_from_server(
    server: ParsedDnsServer,
    chain: Arc<crate::network::client_proxy_chain::ClientChainGroup>,
    bootstrap: Arc<dyn Resolver>,
    options: HickoryResolverOptions,
) -> std::io::Result<Arc<dyn Resolver>> {
    Ok(match server {
        ParsedDnsServer::System => {
            unreachable!("system resolver should not use hickory build path")
        }
        ParsedDnsServer::Udp { addr } => {
            Arc::new(HickoryResolver::udp(addr, chain, bootstrap, options)?)
        }
        ParsedDnsServer::Tcp { addr } => {
            Arc::new(HickoryResolver::tcp(addr, chain, bootstrap, options)?)
        }
        ParsedDnsServer::Quic { addr, server_name } => Arc::new(HickoryResolver::quic(
            addr,
            server_name,
            chain,
            bootstrap,
            options,
        )?),
        ParsedDnsServer::Tls { addr, server_name } => Arc::new(HickoryResolver::tls(
            addr,
            server_name,
            chain,
            bootstrap,
            options,
        )?),
        ParsedDnsServer::Https {
            addr,
            server_name,
            path,
        } => Arc::new(HickoryResolver::https(
            addr,
            server_name,
            path,
            chain,
            bootstrap,
            options,
        )?),
        ParsedDnsServer::H3 {
            addr,
            server_name,
            path,
        } => Arc::new(HickoryResolver::h3(
            addr,
            server_name,
            path,
            chain,
            bootstrap,
            options,
        )?),
    })
}

/// Convert a ParsedDnsServer to (IpAddr, ConnectionConfig) for pooling.
/// Returns None for System resolvers (cannot be pooled).
pub(super) fn server_to_ns_config(
    server: &ParsedDnsServer,
) -> Option<(std::net::IpAddr, hickory_resolver::config::ConnectionConfig)> {
    use hickory_resolver::config::{ConnectionConfig, ProtocolConfig};

    match server {
        ParsedDnsServer::System => None,
        ParsedDnsServer::Udp { addr } => {
            let mut cc = ConnectionConfig::udp();
            cc.port = addr.port();
            Some((addr.ip(), cc))
        }
        ParsedDnsServer::Tcp { addr } => {
            let mut cc = ConnectionConfig::tcp();
            cc.port = addr.port();
            Some((addr.ip(), cc))
        }
        ParsedDnsServer::Quic { addr, server_name } => {
            let mut cc = ConnectionConfig::quic(server_name.clone());
            cc.port = addr.port();
            Some((addr.ip(), cc))
        }
        ParsedDnsServer::Tls { addr, server_name } => {
            let mut cc = ConnectionConfig::tls(server_name.clone());
            cc.port = addr.port();
            Some((addr.ip(), cc))
        }
        ParsedDnsServer::Https {
            addr,
            server_name,
            path,
        } => {
            let mut cc = ConnectionConfig::https(server_name.clone(), Some(path.clone()));
            cc.port = addr.port();
            Some((addr.ip(), cc))
        }
        ParsedDnsServer::H3 {
            addr,
            server_name,
            path,
        } => {
            let protocol = ProtocolConfig::H3 {
                server_name: server_name.clone(),
                path: path.clone(),
                disable_grease: true,
            };
            let mut cc = ConnectionConfig::new(protocol);
            cc.port = addr.port();
            Some((addr.ip(), cc))
        }
    }
}

/// Build a resolver from parsed DNS server entries.
/// When all entries are hickory-backed with compatible settings, pools them
/// into a single hickory resolver instead of using CompositeResolver.
#[cfg(test)]
pub fn build_resolver(entries: Vec<ParsedDnsServerEntry>) -> std::io::Result<Arc<dyn Resolver>> {
    build_resolver_with_limits(entries, crate::runtime::resources::limits(), Arc::from([]))
}

pub(super) fn build_resolver_with_limits(
    entries: Vec<ParsedDnsServerEntry>,
    limits: GlobalLimits,
    forbidden: Arc<[IpNetwork]>,
) -> std::io::Result<Arc<dyn Resolver>> {
    if entries.is_empty() {
        return Err(std::io::Error::other("no DNS servers configured"));
    }

    // Try to pool all hickory-backed entries into one resolver.
    if let Some(pooled) = try_build_hickory_pool(&entries, limits)? {
        return Ok(pooled);
    }

    // Fallback: build individual resolvers and composite them.
    let mut resolvers: Vec<Arc<dyn Resolver>> = Vec::with_capacity(entries.len());

    for entry in entries {
        let timeout_secs = entry.timeout_secs;

        let options = HickoryResolverOptions {
            ip_strategy: entry.ip_strategy,
            request_timeout: (timeout_secs > 0).then(|| Duration::from_secs(timeout_secs as u64)),
            connect_timeout: Duration::from_secs(entry.connect_timeout_secs as u64),
            attempts: entry.attempts,
            quic_memory_bytes: limits.quic_dns_memory_bytes,
            quic_socket_buffer: limits.quic_socket_buffer,
        };

        let resolver: Arc<dyn Resolver> = match entry.server {
            ParsedDnsServer::System => wrap_resolver(
                SystemResolver::new(
                    if entry.native_cache_secs == 0 {
                        Arc::new(NativeResolver::new())
                    } else {
                        Arc::new(CachingNativeResolver::with_timeout(
                            entry.native_cache_secs.into(),
                        ))
                    },
                    forbidden.clone(),
                    options.request_timeout.unwrap_or(Duration::from_secs(5)),
                ),
                timeout_secs,
            ),
            server => build_hickory_from_server(
                server,
                entry.client_chain,
                entry.bootstrap_resolver,
                options,
            )?,
        };

        resolvers.push(resolver);
    }

    if resolvers.len() == 1 {
        Ok(resolvers.pop().unwrap())
    } else {
        Ok(Arc::new(CompositeResolver::new(resolvers)))
    }
}

/// Attempt to build a single pooled hickory resolver from all entries.
/// Returns None if entries contain system resolvers, or if entries have
/// heterogeneous settings (different chains, bootstraps, timeouts, etc.).
/// Pooling is only safe when all entries share the same runtime config,
/// since a single hickory resolver applies one set of options to all its
/// nameservers.
fn try_build_hickory_pool(
    entries: &[ParsedDnsServerEntry],
    limits: GlobalLimits,
) -> std::io::Result<Option<Arc<dyn Resolver>>> {
    if entries.is_empty() || entries.len() < 2 {
        return Ok(None);
    }

    let first = &entries[0];

    // All entries must be hickory-backed (no system resolvers) and share
    // the same chain group, bootstrap, and tuning options.
    let mut ns_pairs = Vec::with_capacity(entries.len());
    for entry in entries {
        match server_to_ns_config(&entry.server) {
            Some(pair) => ns_pairs.push(pair),
            None => return Ok(None),
        }

        if !Arc::ptr_eq(&entry.client_chain, &first.client_chain) {
            return Ok(None);
        }
        if !Arc::ptr_eq(&entry.bootstrap_resolver, &first.bootstrap_resolver) {
            return Ok(None);
        }
        if entry.timeout_secs != first.timeout_secs
            || entry.connect_timeout_secs != first.connect_timeout_secs
            || entry.attempts != first.attempts
            || entry.ip_strategy != first.ip_strategy
        {
            return Ok(None);
        }
    }

    let timeout_secs = first.timeout_secs;
    let options = HickoryResolverOptions {
        ip_strategy: first.ip_strategy,
        request_timeout: (timeout_secs > 0).then(|| Duration::from_secs(timeout_secs as u64)),
        connect_timeout: Duration::from_secs(first.connect_timeout_secs as u64),
        attempts: first.attempts,
        quic_memory_bytes: limits.quic_dns_memory_bytes,
        quic_socket_buffer: limits.quic_socket_buffer,
    };

    let descriptions: Vec<String> = entries.iter().map(|e| format!("{:?}", e.server)).collect();
    let description = format!("pool[{}]", descriptions.join(", "));

    let resolver = HickoryResolver::build_pooled(
        ns_pairs,
        first.client_chain.clone(),
        first.bootstrap_resolver.clone(),
        options,
        description,
    )?;

    Ok(Some(Arc::new(resolver)))
}

/// Build a resolver from expanded DNS specs, wrapping hickory-backed groups
/// in RefreshingResolver for stale connection mitigation.
pub(super) fn build_resolver_from_specs(
    specs: &[ExpandedDnsSpec],
    registry: &DnsRegistry,
    group_name: &str,
    bootstraps: &mut FxHashMap<Option<String>, Arc<dyn Resolver>>,
) -> std::io::Result<Arc<dyn Resolver>> {
    if specs.is_empty() {
        return Err(std::io::Error::other("no DNS servers configured"));
    }

    let mut prepared = Vec::with_capacity(specs.len());
    for spec in specs {
        prepared.push(build_plan(spec, registry, bootstraps)?);
    }
    // Literal endpoints can share one pool. Hostname endpoints bootstrap independently:
    // a failed hostname must not prevent another configured DNS server from answering.
    if prepared.iter().all(
        |plan| matches!(plan, DnsResolverPlan::Hickory(plan) if !plan.parsed_url.has_hostname()),
    ) {
        let plans = prepared
            .into_iter()
            .map(|plan| match plan {
                DnsResolverPlan::Hickory(plan) => *plan,
                DnsResolverPlan::System(_) => unreachable!(),
            })
            .collect();
        return Ok(refreshing_plans(plans, group_name.to_string()));
    }
    let mut resolvers = Vec::with_capacity(prepared.len());
    for plan in prepared {
        resolvers.push(match plan {
            DnsResolverPlan::System(resolver) => resolver,
            DnsResolverPlan::Hickory(plan) => {
                let description = plan.description.clone();
                refreshing_plans(vec![*plan], description)
            }
        });
    }
    if resolvers.len() == 1 {
        Ok(resolvers.pop().unwrap())
    } else {
        Ok(Arc::new(CompositeResolver::new(resolvers)))
    }
}

fn refreshing_plans(plans: Vec<HickoryResolverPlan>, description: String) -> Arc<dyn Resolver> {
    let request_timeout = if plans
        .iter()
        .all(|plan| plan.is_pool_compatible_with(&plans[0]))
    {
        plans[0].options.request_budget()
    } else {
        plans.iter().fold(Duration::ZERO, |total, plan| {
            total.saturating_add(plan.options.request_budget())
        })
    };
    let factory: ResolverFactory = Arc::new(move || {
        let plans = plans.clone();
        Box::pin(async move { build_hickory_resolver_group(&plans).await })
    });
    Arc::new(RefreshingResolver::new(
        factory,
        RefreshPolicy {
            max_idle: Duration::from_secs(60),
        },
        description,
        Some(request_timeout),
    ))
}

pub(super) enum DnsResolverPlan {
    System(Arc<dyn Resolver>),
    Hickory(Box<HickoryResolverPlan>),
}

/// Validate and prepare a DNS spec without doing network I/O.
pub(super) fn build_plan(
    spec: &ExpandedDnsSpec,
    registry: &DnsRegistry,
    bootstraps: &mut FxHashMap<Option<String>, Arc<dyn Resolver>>,
) -> std::io::Result<DnsResolverPlan> {
    // Parse URL
    let parsed_url = ParsedDnsUrl::parse_with_server_name(&spec.url, spec.server_name.as_deref())
        .map_err(|e| std::io::Error::other(e.to_string()))?;

    // Reuses bootstrap transports across DNS servers with the same policy.
    let bootstrap_resolver = if let Some(resolver) = spec
        .bootstrap_url
        .as_deref()
        .and_then(|name| registry.get_by_name(name))
    {
        resolver
    } else if let Some(resolver) = bootstraps.get(&spec.bootstrap_url) {
        resolver.clone()
    } else {
        let resolver = match &spec.bootstrap_url {
            Some(bootstrap_url) => {
                // Parse as URL and build a simple resolver
                let bootstrap_parsed = ParsedDnsUrl::parse(bootstrap_url).map_err(|e| {
                    std::io::Error::other(format!(
                        "invalid bootstrap_url '{}': {}",
                        bootstrap_url, e
                    ))
                })?;

                let bootstrap_server = bootstrap_parsed
                    .to_parsed_server(None)
                    .map_err(|e| std::io::Error::other(e.to_string()))?;

                build_native_bootstrap(bootstrap_server, registry.limits, &registry.forbidden)?
            }
            None => real_only(
                Arc::new(SystemResolver::new(
                    Arc::new(NativeResolver::new()),
                    registry.forbidden.clone(),
                    Duration::from_secs(5),
                )),
                registry.forbidden.clone(),
            ),
        };
        bootstraps.insert(spec.bootstrap_url.clone(), resolver.clone());
        resolver
    };

    let bootstrap_resolver = registry.scope(bootstrap_resolver);
    let chain_group = if spec.client_chains.is_empty() {
        Arc::new(build_direct_chain_group(bootstrap_resolver.clone()))
    } else {
        let chains = if spec.client_chains.len() == 1 {
            NoneOrSome::One(spec.client_chains[0].clone())
        } else {
            NoneOrSome::Some(spec.client_chains.clone())
        };
        Arc::new(build_client_chain_group_with_limits(
            chains,
            bootstrap_resolver.clone(),
            registry.limits,
        )?)
    };

    let timeout_secs = spec.timeout_secs;
    let options = HickoryResolverOptions {
        ip_strategy: spec.ip_strategy,
        request_timeout: (timeout_secs > 0).then(|| Duration::from_secs(timeout_secs as u64)),
        connect_timeout: Duration::from_secs(spec.connect_timeout_secs as u64),
        attempts: spec.attempts,
        quic_memory_bytes: registry.limits.quic_dns_memory_bytes,
        quic_socket_buffer: registry.limits.quic_socket_buffer,
    };

    if !matches!(parsed_url, ParsedDnsUrl::System) {
        if !parsed_url.has_hostname() && chain_group.may_connect_directly() {
            let server = parsed_url
                .to_parsed_server(None)
                .map_err(std::io::Error::other)?;
            if let Some((ip, _)) = server_to_ns_config(&server) {
                crate::network::socket_policy::check_dns_endpoint(ip)?;
            }
        }
        return Ok(DnsResolverPlan::Hickory(Box::new(HickoryResolverPlan {
            parsed_url,
            chain_group,
            bootstrap_resolver,
            chain_key: serde_yaml::to_string(&(
                &spec.client_chains,
                crate::runtime::control::catalog::chain_selection_key(&spec.client_chains),
            ))
            .map_err(|e| {
                std::io::Error::other(format!("failed to serialize client_chains: {e}"))
            })?,
            bootstrap_key: spec.bootstrap_url.clone(),
            options,
            description: spec.url.clone(),
        })));
    }

    let mut entry = ParsedDnsServerEntry::new(
        ParsedDnsServer::System,
        chain_group,
        bootstrap_resolver,
        spec.ip_strategy,
        spec.timeout_secs,
        spec.connect_timeout_secs,
        spec.attempts,
    );
    entry.native_cache_secs = spec.native_cache_secs;

    Ok(DnsResolverPlan::System(build_resolver_with_limits(
        vec![entry],
        registry.limits,
        registry.forbidden.clone(),
    )?))
}
