//! Production module-tree collection, `cfg` attribute filtering, and alias/import resolution
//! for the syntax-level task ownership gate.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use syn::parse::Parser;
use syn::punctuated::Punctuated;
use syn::{Attribute, Expr, Item, Meta, Token, Type, UseTree};

pub(super) type Names = BTreeMap<String, String>;

pub(super) struct Module {
    pub(super) file: PathBuf,
    pub(super) name: String,
    pub(super) items: Vec<Item>,
}

#[derive(Clone, Default)]
pub(super) struct Scope {
    pub(super) module: String,
    pub(super) aliases: Names,
    pub(super) globs: Vec<String>,
    pub(super) bindings: BTreeMap<String, Kind>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    Runtime,
    LocalJoinSet,
    BorrowedJoinSet,
    Guard,
    Tracked,
    TrackedGuard,
    Other,
}

pub(super) fn path(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|part| part.ident.to_string())
        .collect::<Vec<_>>()
        .join("::")
}

fn meta_arguments(meta: &syn::MetaList) -> Vec<Meta> {
    Punctuated::<Meta, Token![,]>::parse_terminated
        .parse2(meta.tokens.clone())
        .map(|items| items.into_iter().collect())
        .unwrap_or_default()
}

// Unknown features/platforms are inspected too; only predicates provably false without `test`
// are excluded. In particular cfg(any(test, feature = "live")) is NOT a test-only module.
fn predicate(meta: &Meta) -> Option<bool> {
    match meta {
        Meta::Path(name) if name.is_ident("test") => Some(false),
        Meta::List(list) if list.path.is_ident("not") => {
            predicate(meta_arguments(list).first()?).map(|v| !v)
        }
        Meta::List(list) if list.path.is_ident("all") || list.path.is_ident("any") => {
            let all = list.path.is_ident("all");
            let values: Vec<_> = meta_arguments(list).iter().map(predicate).collect();
            if values.contains(&Some(!all)) {
                Some(!all)
            } else if values.iter().all(Option::is_some) {
                Some(all)
            } else {
                None
            }
        }
        _ => None,
    }
}

pub(super) fn active(attrs: &[Attribute]) -> bool {
    attrs.iter().all(|attr| {
        if attr.path().is_ident("test") {
            return false;
        }
        let Meta::List(list) = &attr.meta else {
            return true;
        };
        if list.path.is_ident("cfg") {
            return meta_arguments(list).first().and_then(predicate) != Some(false);
        }
        if list.path.is_ident("cfg_attr") {
            let parts = meta_arguments(list);
            if parts.first().and_then(predicate) == Some(true) {
                return parts.iter().skip(1).all(|part| match part {
                    Meta::List(cfg) if cfg.path.is_ident("cfg") => {
                        meta_arguments(cfg).first().and_then(predicate) != Some(false)
                    }
                    _ => true,
                });
            }
        }
        true
    })
}

pub(super) fn attributes(item: &Item) -> &[Attribute] {
    match item {
        Item::Const(v) => &v.attrs,
        Item::Enum(v) => &v.attrs,
        Item::ExternCrate(v) => &v.attrs,
        Item::Fn(v) => &v.attrs,
        Item::ForeignMod(v) => &v.attrs,
        Item::Impl(v) => &v.attrs,
        Item::Macro(v) => &v.attrs,
        Item::Mod(v) => &v.attrs,
        Item::Static(v) => &v.attrs,
        Item::Struct(v) => &v.attrs,
        Item::Trait(v) => &v.attrs,
        Item::TraitAlias(v) => &v.attrs,
        Item::Type(v) => &v.attrs,
        Item::Union(v) => &v.attrs,
        Item::Use(v) => &v.attrs,
        _ => &[],
    }
}

pub(super) fn collect_modules(
    file: PathBuf,
    name: String,
    items: Option<Vec<Item>>,
    result: &mut Vec<Module>,
) -> Result<(), String> {
    let items = match items {
        Some(items) => items,
        None => {
            let source =
                std::fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
            let parsed =
                syn::parse_file(&source).map_err(|e| format!("{}: {e}", file.display()))?;
            if !active(&parsed.attrs) {
                return Ok(());
            }
            parsed.items
        }
    };
    let directory = file.parent().ok_or("module has no parent")?;
    let default_dir = match file.file_stem().and_then(|s| s.to_str()) {
        Some("mod" | "lib" | "main") => directory.to_path_buf(),
        Some(stem) => directory.join(stem),
        None => return Err("module has no filename".into()),
    };
    collect_children(&file, &default_dir, &name, &items, result)?;
    result.push(Module { file, name, items });
    Ok(())
}

fn collect_children(
    file: &Path,
    module_dir: &Path,
    name: &str,
    items: &[Item],
    result: &mut Vec<Module>,
) -> Result<(), String> {
    for item in items {
        let Item::Mod(child) = item else { continue };
        if !active(&child.attrs) {
            continue;
        }
        let child_name = format!("{name}::{}", child.ident);
        if let Some((_, body)) = &child.content {
            collect_children(
                file,
                &module_dir.join(child.ident.to_string()),
                &child_name,
                body,
                result,
            )?;
            result.push(Module {
                file: file.to_path_buf(),
                name: child_name,
                items: body.clone(),
            });
            continue;
        }
        let explicit = child
            .attrs
            .iter()
            .find_map(|attribute| match &attribute.meta {
                Meta::NameValue(value) if value.path.is_ident("path") => match &value.value {
                    Expr::Lit(lit) => match &lit.lit {
                        syn::Lit::Str(s) => Some(s.value()),
                        _ => None,
                    },
                    _ => None,
                },
                _ => None,
            });
        let child_file = if let Some(explicit) = explicit {
            file.parent().unwrap().join(explicit)
        } else {
            let single = module_dir.join(format!("{}.rs", child.ident));
            if single.is_file() {
                single
            } else {
                module_dir.join(child.ident.to_string()).join("mod.rs")
            }
        };
        collect_modules(child_file, child_name, None, result)?;
    }
    Ok(())
}

fn imports(tree: &UseTree, prefix: &str, aliases: &mut Names, globs: &mut Vec<String>) {
    let joined = |name: &str| {
        if prefix.is_empty() {
            name.to_string()
        } else {
            format!("{prefix}::{name}")
        }
    };
    match tree {
        UseTree::Path(part) => {
            imports(&part.tree, &joined(&part.ident.to_string()), aliases, globs)
        }
        UseTree::Name(part) => {
            let value = if part.ident == "self" {
                prefix.to_string()
            } else {
                joined(&part.ident.to_string())
            };
            let key = if part.ident == "self" {
                prefix.rsplit("::").next().unwrap_or(prefix).to_string()
            } else {
                part.ident.to_string()
            };
            aliases.insert(key, value);
        }
        UseTree::Rename(part) => {
            aliases.insert(
                part.rename.to_string(),
                if part.ident == "self" {
                    prefix.to_string()
                } else {
                    joined(&part.ident.to_string())
                },
            );
        }
        UseTree::Group(group) => {
            for tree in &group.items {
                imports(tree, prefix, aliases, globs);
            }
        }
        UseTree::Glob(_) => globs.push(prefix.to_string()),
    }
}

pub(super) fn item_names(items: &[Item], scope: &mut Scope) {
    for item in items.iter().filter(|item| active(attributes(item))) {
        match item {
            Item::Use(item) => imports(&item.tree, "", &mut scope.aliases, &mut scope.globs),
            Item::ExternCrate(item) => {
                scope.aliases.insert(
                    item.rename
                        .as_ref()
                        .map_or(&item.ident, |(_, id)| id)
                        .to_string(),
                    item.ident.to_string(),
                );
            }
            Item::Type(item) => {
                if let Type::Path(ty) = &*item.ty {
                    scope.aliases.insert(item.ident.to_string(), path(&ty.path));
                }
            }
            _ => {}
        }
    }
}

pub(super) fn relative(value: &str, module: &str) -> String {
    if let Some(tail) = value.strip_prefix("self::") {
        return format!("{module}::{tail}");
    }
    if value.starts_with("super::") {
        let mut context = module.to_string();
        let mut tail = value;
        while let Some(next) = tail.strip_prefix("super::") {
            context = context
                .rsplit_once("::")
                .map_or("crate", |(parent, _)| parent)
                .to_string();
            tail = next;
        }
        return format!("{context}::{tail}");
    }
    value.to_string()
}

pub(super) fn resolve(name: &str, scope: &Scope, globals: &Names) -> String {
    let mut result = relative(name, &scope.module);
    let mut seen = BTreeSet::new();
    for _ in 0..32 {
        if !seen.insert(result.clone()) {
            break;
        }
        let (head, tail) = result.split_once("::").unwrap_or((&result, ""));
        if let Some(alias) = scope.aliases.get(head) {
            let replacement = relative(alias, &scope.module);
            let next = if tail.is_empty() {
                replacement
            } else {
                format!("{replacement}::{tail}")
            };
            if next != result {
                result = next;
                continue;
            }
        }
        let parts: Vec<_> = result.split("::").collect();
        let mut replacement = None;
        for length in (1..=parts.len()).rev() {
            if let Some(alias) = globals.get(&parts[..length].join("::")) {
                replacement = Some(if length == parts.len() {
                    alias.clone()
                } else {
                    format!("{alias}::{}", parts[length..].join("::"))
                });
                break;
            }
        }
        if let Some(next) = replacement
            && next != result
        {
            result = next;
            continue;
        }
        for glob in &scope.globs {
            let glob = relative(glob, &scope.module);
            let candidate = format!("{glob}::{result}");
            if globals.contains_key(&candidate)
                || matches!(
                    glob.as_str(),
                    "tokio" | "tokio::task" | "tokio::runtime" | "hyper_util::rt"
                )
            {
                result = candidate;
                break;
            }
        }
        break;
    }
    result
}
