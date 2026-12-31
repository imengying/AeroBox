use std::collections::{HashMap, HashSet};

use crate::config::{
    compiler::{self, DraftClient},
    plan_ops,
    resolved::*,
    types::{ClientChainHop, ClientConfig, ConfigSelection},
};
use crate::option_util::OneOrSome;

use super::ValidatedConfigs;

pub(super) fn direct_client(
    catalog: Option<&crate::runtime::control::catalog::CatalogDraft>,
) -> ClientConfig {
    let mut direct = ClientConfig::default();
    if let Some(catalog) = catalog {
        direct.control = Some(crate::runtime::control::catalog::MemberOrigin {
            name: std::sync::Arc::from("DIRECT"),
            path: Vec::new(),
            selection: catalog.selection.clone(),
        });
    }
    direct
}

pub(crate) fn refresh_catalog_clients(
    validated: &mut ValidatedConfigs,
    groups: &compiler::Groups,
    catalog: &mut Option<crate::runtime::control::catalog::CatalogDraft>,
) -> std::io::Result<()> {
    if let Some(catalog) = catalog {
        for group in groups.values() {
            for client in plan_ops::clients(group) {
                catalog.update_client(client.resolved());
            }
        }
        validated.visit_clients(&mut |client| {
            catalog.update_client(client);
            Ok(())
        })?;
    }
    Ok(())
}

/// Resolves client group references using topological sort.
///
/// Groups can reference other groups, forming a dependency graph.
/// This function:
/// 1. Builds the dependency graph
/// 2. Detects cycles
/// 3. Resolves groups in topological order
pub(super) fn resolve_client_groups_topologically(
    mut raw_groups: HashMap<
        String,
        (
            crate::config::GroupType,
            OneOrSome<crate::config::ClientGroupMember>,
        ),
    >,
) -> std::io::Result<compiler::Groups> {
    let mut dependencies = HashMap::new();
    for (name, (_, members)) in &raw_groups {
        let mut deps = Vec::new();
        for member in members.iter() {
            match member {
                crate::config::ClientGroupMember::Client(client) => {
                    collect_client_dependencies(client, &mut deps);
                }
                crate::config::ClientGroupMember::Chain { chain, .. } => {
                    for hop in chain.hops.iter() {
                        collect_hop_dependencies(hop, &mut deps);
                    }
                }
            }
        }
        for dep in &deps {
            if !raw_groups.contains_key(dep) {
                return Err(crate::config::composition::invalid(format!(
                    "Client group '{name}' references unknown group '{dep}'"
                )));
            }
        }
        dependencies.insert(name.clone(), deps);
    }
    let mut resolved = compiler::Groups::new();
    for name in topological_sort(&dependencies)? {
        let (kind, raw_members) = raw_groups.remove(&name).expect("sorted group exists");
        let mut labels = Vec::new();
        let mut members = Vec::new();
        let mut budget = compiler::NodeBudget::default();
        for (index, member) in raw_members.into_vec().into_iter().enumerate() {
            let label = crate::runtime::control::catalog::group_member_name(&member)
                .unwrap_or_else(|| format!("{name}-chain-{}", index + 1));
            let chain = member.into_chain();
            let mut chain = compiler::expand(chain.hops, &resolved, &mut budget)?;
            for hop in chain.hops.iter_mut() {
                prepend_origin(hop, &name, &label)?;
            }
            labels.push(label);
            members.push(chain);
        }
        let hop = if kind == crate::config::GroupType::RoundRobin
            && members.len() == 1
            && members[0].hops.iter().count() == 1
        {
            members.remove(0).hops.into_vec().remove(0)
        } else {
            budget.charge(1)?;
            HopPlan::Choice(Box::new(ChoicePlan {
                name: name.clone(),
                group_type: kind,
                labels,
                members,
            }))
        };
        compiler::measure(&hop, 0)?;
        resolved.insert(name, hop);
    }
    Ok(resolved)
}

fn prepend_origin(
    hop: &mut HopPlan<DraftClient>,
    group: &str,
    member: &str,
) -> std::io::Result<()> {
    if group == "direct" {
        return Ok(());
    }
    plan_ops::visit_leaves(hop, &mut |client| {
        if let Some(origin) = client.origin_mut() {
            origin.path.insert(0, (group.to_owned(), member.to_owned()));
        }
        Ok(())
    })
}

pub(super) fn collect_hop_dependencies(hop: &ClientChainHop, dependencies: &mut Vec<String>) {
    for selection in hop.selections() {
        collect_client_dependencies(selection, dependencies);
    }
}

fn collect_client_dependencies(
    selection: &ConfigSelection<ClientConfig>,
    dependencies: &mut Vec<String>,
) {
    match selection {
        ConfigSelection::GroupName(name) => dependencies.push(name.clone()),
        ConfigSelection::Config(_) => {}
    }
}

/// Performs topological sort on a dependency graph using Kahn's algorithm.
/// Returns groups in order such that dependencies come before dependents.
/// Returns an error if a cycle is detected.
pub(super) fn topological_sort(
    dependencies: &HashMap<String, Vec<String>>,
) -> std::io::Result<Vec<String>> {
    let mut in_degree: HashMap<String, usize> = HashMap::new();
    let mut reverse_deps: HashMap<String, Vec<String>> = HashMap::new();

    // Initialize in-degree for all nodes
    for group_name in dependencies.keys() {
        in_degree.entry(group_name.clone()).or_insert(0);
        reverse_deps.entry(group_name.clone()).or_default();
    }

    // Build in-degree counts and reverse dependency map
    for (group_name, deps) in dependencies {
        for dep in deps {
            *in_degree.entry(group_name.clone()).or_insert(0) += 1;
            reverse_deps
                .entry(dep.clone())
                .or_default()
                .push(group_name.clone());
        }
    }

    // Find all nodes with in-degree 0 (no dependencies)
    let mut queue: Vec<String> = in_degree
        .iter()
        .filter(|&(_, deg)| *deg == 0)
        .map(|(name, _)| name.clone())
        .collect();

    let mut result = vec![];

    while let Some(node) = queue.pop() {
        result.push(node.clone());

        // Reduce in-degree for all nodes that depend on this one
        if let Some(dependents) = reverse_deps.get(&node) {
            for dependent in dependents {
                if let Some(deg) = in_degree.get_mut(dependent) {
                    *deg -= 1;
                    if *deg == 0 {
                        queue.push(dependent.clone());
                    }
                }
            }
        }
    }

    // If we haven't processed all nodes, there's a cycle
    if result.len() != dependencies.len() {
        // Find the cycle for a better error message
        let processed: HashSet<_> = result.iter().collect();
        let in_cycle: Vec<_> = dependencies
            .keys()
            .filter(|k| !processed.contains(k))
            .cloned()
            .collect();

        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "Circular dependency detected in client groups: {}",
                in_cycle.join(", ")
            ),
        ));
    }

    Ok(result)
}
