use std::collections::{HashMap, HashSet};

use crate::config::{
    compiler,
    resolved::ResolvedClientChain,
    types::{DnsConfig, DnsConfigGroup, DnsServerSpec, ExpandedDnsSpec, GlobalLimits},
};
use crate::network::dns::ParsedDnsUrl;
use crate::option_util::NoneOrSome;

use super::graph::topological_sort;

pub(super) struct ComposedDnsGroup {
    pub(super) specs: Vec<DnsServerSpec>,
    pub(super) hosts: crate::network::dns::StaticHosts,
    pub(super) routing: Option<crate::config::types::dns::DnsRoutingConfig>,
}

/// Expands DNS group references and inherits static hosts in reference order.
pub(super) fn expand_dns_groups_composition(
    dns_groups: HashMap<String, DnsConfigGroup>,
) -> std::io::Result<HashMap<String, ComposedDnsGroup>> {
    // Build composition dependency graph and validate references
    let mut dependencies: HashMap<String, Vec<String>> = HashMap::new();

    for (group_name, group) in &dns_groups {
        let deps: Vec<String> = group
            .dns_servers
            .iter()
            .filter_map(|spec| {
                spec.as_group_ref().map(|ref_name| {
                    if !dns_groups.contains_key(ref_name) {
                        Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!(
                                "DNS group '{}' references unknown group '{}'",
                                group_name, ref_name
                            ),
                        ))
                    } else {
                        Ok(ref_name.to_string())
                    }
                })
            })
            .collect::<std::io::Result<Vec<_>>>()?;
        dependencies.insert(group_name.clone(), deps);
    }

    // Topological sort by composition dependencies
    let order = topological_sort(&dependencies).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            e.to_string()
                .replace("client groups", "DNS groups (composition)"),
        )
    })?;

    // Expand in topological order
    let mut expanded: HashMap<String, ComposedDnsGroup> = HashMap::new();

    for name in order {
        let group = dns_groups.get(&name).unwrap();
        let mut hosts = group.hosts.clone();
        let mut specs = Vec::new();
        for spec in group.dns_servers.iter() {
            match spec.as_group_ref() {
                Some(ref_name) => {
                    let referenced = expanded.get(ref_name).unwrap();
                    if referenced.routing.is_some() {
                        return Err(crate::network::rules::invalid(
                            "DNS routing groups must be referenced directly, not expanded into fallback lists",
                        ));
                    }
                    hosts.inherit(&referenced.hosts);
                    specs.extend_from_slice(&referenced.specs);
                }
                None => specs.push(spec.clone()),
            }
        }
        expanded.insert(
            name,
            ComposedDnsGroup {
                specs,
                hosts,
                routing: group.routing.clone(),
            },
        );
    }

    Ok(expanded)
}

/// Phase 2: Topological sort on expanded DNS groups based on bootstrap_url dependencies.
/// Returns groups in order such that bootstrap dependencies come before dependents.
pub(super) fn topological_sort_dns_groups_by_bootstrap(
    expanded_groups: &HashMap<String, ComposedDnsGroup>,
) -> std::io::Result<Vec<String>> {
    // Build dependency graph: for each group, collect which groups it references via bootstrap_url
    let dependencies: HashMap<String, Vec<String>> = expanded_groups
        .iter()
        .map(|(group_name, group)| {
            let mut deps: Vec<String> = group
                .specs
                .iter()
                .filter_map(|spec| spec.bootstrap_url())
                .filter(|url| expanded_groups.contains_key(*url))
                .map(String::from)
                .collect();
            if let Some(routing) = &group.routing {
                deps.extend(routing.dependencies().map(String::from));
            }
            (group_name.clone(), deps)
        })
        .collect();

    topological_sort(&dependencies).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            e.to_string()
                .replace("client groups", "DNS groups (bootstrap)"),
        )
    })
}

/// Extracts inline DNS specs from a config into dns_groups with a generated name.
/// Replaces config.dns.servers with a single group name reference.
/// Normalizes empty selections to None so they use the default resolver.
pub(super) fn extract_inline_dns(
    dns: &mut Option<DnsConfig>,
    dns_groups: &mut HashMap<String, DnsConfigGroup>,
    counter: &mut u32,
    identity: &str,
    default_dns_groups: &mut HashSet<String>,
) -> std::io::Result<()> {
    let Some(config) = dns else {
        return Ok(());
    };

    // Empty means use default resolver - nothing to extract
    if config.servers.is_empty() && config.fake_ip.is_none() && config.hosts.is_empty() {
        config.servers = NoneOrSome::None;
        return Ok(());
    }

    // Already a single group reference - nothing to extract
    if let NoneOrSome::One(spec) = &config.servers
        && spec.as_group_ref().is_some()
        && config.fake_ip.is_none()
        && config.hosts.is_empty()
    {
        return Ok(());
    }

    // Generate unique name and extract specs into a new group
    let generated_name = if config.fake_ip.is_some() {
        format!("__inline_fake_dns:{identity}")
    } else {
        format!("__inline_dns_{}", *counter)
    };
    *counter += 1;

    if dns_groups.contains_key(&generated_name) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "ambiguous private DNS context identity; use a named DNS group",
        ));
    }
    let servers = std::mem::replace(&mut config.servers, NoneOrSome::Unspecified);
    if servers.is_empty() {
        default_dns_groups.insert(generated_name.clone());
    }

    let group = DnsConfigGroup {
        routing: None,
        hosts: std::mem::take(&mut config.hosts),
        fake_ip: config.fake_ip.take(),
        dns_group: generated_name.clone(),
        dns_servers: if servers.is_empty() {
            NoneOrSome::One(DnsServerSpec::Simple("system".into()))
        } else {
            servers
        },
    };
    dns_groups.insert(generated_name.clone(), group);

    // Replace servers with the group reference
    config.servers = NoneOrSome::One(DnsServerSpec::Simple(generated_name));

    Ok(())
}

/// Validates that DNS config references an existing group.
pub(super) fn validate_dns_group_ref(
    dns: &Option<DnsConfig>,
    group_names: &HashSet<&str>,
    context: &str,
) -> std::io::Result<()> {
    let Some(config) = dns else {
        return Ok(());
    };

    // Empty means use default resolver
    if config.servers.is_empty() {
        return Ok(());
    }

    // After extraction, servers should be a single group reference
    if let NoneOrSome::One(spec) = &config.servers
        && let Some(group_name) = spec.as_group_ref()
    {
        if !group_names.contains(group_name) {
            return Err(std::io::Error::other(format!(
                "unknown dns_group in {context}: '{}'",
                group_name
            )));
        }
        return Ok(());
    }

    // Should not reach here after extract_inline_dns
    Err(std::io::Error::other(
        "DNS servers should be a single group reference after extraction",
    ))
}

/// Expand and validate DNS specs.
///
/// Expands client chains (resolves group refs to configs) and validates:
/// - Inline client configs (PEMs, etc.)
/// - Protocol compatibility (system doesn't support chains, UDP/H3 only direct chains)
/// - System-only use of native_cache_secs
/// - Bootstrap URL validity (must be a known group or valid IP-only URL)
pub(super) fn expand_dns_specs(
    specs: &[DnsServerSpec],
    client_groups: &compiler::Groups,
    named_pems: &HashMap<String, String>,
    dns_group_names: &HashSet<&str>,
    global_limits: GlobalLimits,
) -> std::io::Result<Vec<ExpandedDnsSpec>> {
    let mut result = Vec::new();

    for spec in specs {
        let url_str = spec.url();
        let server_name_override = spec.server_name();

        // Parse URL to validate and check protocol
        let parsed_url = ParsedDnsUrl::parse_with_server_name(url_str, server_name_override)
            .map_err(|e| std::io::Error::other(e.to_string()))?;

        if spec.native_cache_secs().is_some() && !matches!(parsed_url, ParsedDnsUrl::System) {
            return Err(std::io::Error::other(
                "native_cache_secs is only supported for system DNS resolver",
            ));
        }

        // Expand and validate client chains
        let client_chains_raw = spec.client_chains();
        let mut expanded_chains: Vec<ResolvedClientChain> = Vec::new();

        for chain in client_chains_raw.iter() {
            expanded_chains.push(compiler::compile_chain(
                chain.hops.clone(),
                client_groups,
                named_pems,
                global_limits,
            )?);
        }

        // Validate protocol compatibility with chains
        if !expanded_chains.is_empty() {
            // System DNS never supports client_chain
            if matches!(&parsed_url, ParsedDnsUrl::System) {
                return Err(std::io::Error::other(
                    "client_chain is not supported for system DNS resolver",
                ));
            }

            if matches!(
                parsed_url,
                ParsedDnsUrl::Udp { .. } | ParsedDnsUrl::Quic { .. } | ParsedDnsUrl::H3 { .. }
            ) {
                for chain in &expanded_chains {
                    if !crate::transport::tcp::chain_builder::supports_udp_offline(chain)? {
                        return Err(crate::network::rules::invalid(
                            "UDP/QUIC DNS requires a UDP-capable client chain",
                        ));
                    }
                }
            }
        }

        // Validate bootstrap_url
        if let Some(bootstrap_url) = spec.bootstrap_url() {
            // Must be either a known group name or a valid IP-only URL
            if !dns_group_names.contains(bootstrap_url) {
                let bootstrap_parsed = ParsedDnsUrl::parse(bootstrap_url).map_err(|e| {
                    std::io::Error::other(format!(
                        "invalid bootstrap_url '{}': {}",
                        bootstrap_url, e
                    ))
                })?;

                if bootstrap_parsed.has_hostname() {
                    return Err(std::io::Error::other(format!(
                        "bootstrap_url '{}' contains hostname - must use IP address or dns_group name",
                        bootstrap_url
                    )));
                }
            }
        }

        result.push(ExpandedDnsSpec {
            url: url_str.to_string(),
            server_name: server_name_override.map(String::from),
            client_chains: expanded_chains,
            bootstrap_url: spec.bootstrap_url().map(String::from),
            ip_strategy: spec.ip_strategy(),
            timeout_secs: spec.timeout_secs(),
            connect_timeout_secs: spec.connect_timeout_secs(),
            attempts: spec.attempts(),
            native_cache_secs: spec.native_cache_secs().unwrap_or(0),
        });
    }

    Ok(result)
}
