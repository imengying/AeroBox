//! Drop-aborted field tracking and struct/initializer launch-site ownership analysis.

use std::collections::{BTreeMap, BTreeSet};

use proc_macro2::Span;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Expr, Item, Pat, Type};

use super::modules::{Names, active, path};

pub(super) fn launch(name: &str) -> bool {
    matches!(
        name,
        "tokio::spawn"
            | "tokio::task::spawn"
            | "tokio::task::spawn_local"
            | "tokio::task::spawn_blocking"
    )
}

pub(super) fn runtime(name: &str) -> bool {
    matches!(
        name,
        "tokio::runtime::Handle"
            | "tokio::runtime::Runtime"
            | "tokio::task::LocalSet"
            | "quinn::TokioRuntime"
    )
}

pub(super) fn launcher_method(name: &str) -> bool {
    matches!(
        name,
        "spawn"
            | "spawn_on"
            | "spawn_local"
            | "spawn_local_on"
            | "spawn_blocking"
            | "spawn_blocking_on"
    )
}

fn self_field(expr: &Expr, aliases: &Names) -> Option<String> {
    match expr {
        Expr::Field(field) if matches!(&*field.base, Expr::Path(p) if p.path.is_ident("self")) => {
            Some(match &field.member {
                syn::Member::Named(name) => name.to_string(),
                syn::Member::Unnamed(index) => index.index.to_string(),
            })
        }
        Expr::Path(expr) => aliases.get(&path(&expr.path)).cloned(),
        Expr::MethodCall(expr)
            if matches!(
                expr.method.to_string().as_str(),
                "take" | "get_mut" | "lock" | "as_ref" | "as_mut"
            ) =>
        {
            self_field(&expr.receiver, aliases)
        }
        Expr::Reference(expr) => self_field(&expr.expr, aliases),
        Expr::Paren(expr) => self_field(&expr.expr, aliases),
        _ => None,
    }
}

fn pat_idents(pat: &Pat, names: &mut Vec<String>) {
    match pat {
        Pat::Ident(pat) => names.push(pat.ident.to_string()),
        Pat::TupleStruct(pat) => {
            for pat in &pat.elems {
                pat_idents(pat, names);
            }
        }
        Pat::Tuple(pat) => {
            for pat in &pat.elems {
                pat_idents(pat, names);
            }
        }
        Pat::Reference(pat) => pat_idents(&pat.pat, names),
        Pat::Type(pat) => pat_idents(&pat.pat, names),
        _ => {}
    }
}

#[derive(Default)]
struct DropFields {
    aliases: Names,
    fields: BTreeSet<String>,
}

impl DropFields {
    fn alias(&mut self, pat: &Pat, value: &Expr) {
        if let Some(field) = self_field(value, &self.aliases) {
            let mut names = Vec::new();
            pat_idents(pat, &mut names);
            for name in names {
                self.aliases.insert(name, field.clone());
            }
        }
    }
}

impl<'ast> Visit<'ast> for DropFields {
    fn visit_local(&mut self, local: &'ast syn::Local) {
        if let Some(initializer) = &local.init {
            self.alias(&local.pat, &initializer.expr);
        }
        visit::visit_local(self, local);
    }
    fn visit_expr_let(&mut self, expr: &'ast syn::ExprLet) {
        self.alias(&expr.pat, &expr.expr);
        visit::visit_expr_let(self, expr);
    }
    fn visit_expr_method_call(&mut self, expr: &'ast syn::ExprMethodCall) {
        if expr.method == "abort"
            && let Some(field) = self_field(&expr.receiver, &self.aliases)
        {
            self.fields.insert(field);
        }
        visit::visit_expr_method_call(self, expr);
    }
}

pub(super) fn dropped_fields(items: &[Item]) -> BTreeMap<String, BTreeSet<String>> {
    let mut result = BTreeMap::new();
    for item in items {
        let Item::Impl(item) = item else { continue };
        if !active(&item.attrs)
            || !item.trait_.as_ref().is_some_and(|(_, name, _)| {
                name.segments
                    .last()
                    .is_some_and(|last| last.ident == "Drop")
            })
        {
            continue;
        }
        let Type::Path(ty) = &*item.self_ty else {
            continue;
        };
        let mut finder = DropFields::default();
        for member in &item.items {
            if let syn::ImplItem::Fn(method) = member
                && method.sig.ident == "drop"
                && active(&method.attrs)
            {
                finder.visit_block(&method.block);
            }
        }
        result.insert(path(&ty.path), finder.fields);
    }
    result
}

// Return only the task launch wrapped by an initializer. Do not give its spawned body the same
// exemption: an owner of an outer task does not own detached children.
#[derive(Default)]
pub(super) struct RootLaunches {
    pub(super) sites: BTreeSet<(usize, usize)>,
}

impl<'ast> Visit<'ast> for RootLaunches {
    fn visit_expr_call(&mut self, expr: &'ast syn::ExprCall) {
        if let Expr::Path(func) = &*expr.func
            && launch(&path(&func.path))
        {
            let start = func.path.span().start();
            self.sites.insert((start.line, start.column));
        } else {
            visit::visit_expr_call(self, expr);
        }
    }
    fn visit_expr_method_call(&mut self, expr: &'ast syn::ExprMethodCall) {
        if launcher_method(&expr.method.to_string()) {
            let start = expr.method.span().start();
            self.sites.insert((start.line, start.column));
        } else {
            visit::visit_expr_method_call(self, expr);
        }
    }
    fn visit_item(&mut self, _: &'ast Item) {}
}

struct Ownership<'a> {
    owner: Option<&'a str>,
    dropped: &'a BTreeMap<String, BTreeSet<String>>,
    values: BTreeMap<String, BTreeSet<(usize, usize)>>,
    owned: BTreeSet<(usize, usize)>,
}

impl Ownership<'_> {
    fn from(&self, expr: &Expr) -> BTreeSet<(usize, usize)> {
        let site = |span: Span| BTreeSet::from([(span.start().line, span.start().column)]);
        match expr {
            Expr::Path(expr) => self
                .values
                .get(&path(&expr.path))
                .cloned()
                .unwrap_or_default(),
            Expr::Call(expr) => {
                if let Expr::Path(func) = &*expr.func {
                    let name = path(&func.path);
                    if launch(&name) {
                        return site(func.path.span());
                    }
                    if matches!(
                        name.as_str(),
                        "Some"
                            | "Option::Some"
                            | "Mutex::new"
                            | "tokio::sync::Mutex::new"
                            | "parking_lot::Mutex::new"
                    ) {
                        return expr.args.iter().flat_map(|arg| self.from(arg)).collect();
                    }
                }
                BTreeSet::new()
            }
            Expr::MethodCall(expr) => {
                let method = expr.method.to_string();
                if launcher_method(&method) {
                    return site(expr.method.span());
                }
                if matches!(method.as_str(), "map" | "and_then") {
                    return expr.args.iter().flat_map(|arg| self.from(arg)).collect();
                }
                if matches!(
                    method.as_str(),
                    "abort_handle" | "clone" | "unwrap" | "expect" | "ok"
                ) {
                    return self.from(&expr.receiver);
                }
                BTreeSet::new()
            }
            Expr::Block(expr) => match expr.block.stmts.last() {
                Some(syn::Stmt::Expr(expr, None)) => self.from(expr),
                _ => BTreeSet::new(),
            },
            Expr::Closure(expr) => self.from(&expr.body),
            Expr::Paren(expr) => self.from(&expr.expr),
            Expr::Group(expr) => self.from(&expr.expr),
            Expr::Try(expr) => self.from(&expr.expr),
            Expr::Reference(expr) => self.from(&expr.expr),
            _ => BTreeSet::new(),
        }
    }
    fn fields(&self, name: &syn::Path) -> Option<&BTreeSet<String>> {
        let name = path(name);
        self.dropped
            .get(if name == "Self" { self.owner? } else { &name })
    }
}

impl<'ast> Visit<'ast> for Ownership<'_> {
    fn visit_local(&mut self, local: &'ast syn::Local) {
        if let Some(init) = &local.init {
            let sites = self.from(&init.expr);
            let mut names = Vec::new();
            pat_idents(&local.pat, &mut names);
            for name in names {
                self.values.insert(name, sites.clone());
            }
        }
        visit::visit_local(self, local);
    }
    fn visit_expr_struct(&mut self, expr: &'ast syn::ExprStruct) {
        if let Some(fields) = self.fields(&expr.path).cloned() {
            for field in &expr.fields {
                let name = match &field.member {
                    syn::Member::Named(name) => name.to_string(),
                    syn::Member::Unnamed(index) => index.index.to_string(),
                };
                if fields.contains(&name) {
                    self.owned.extend(self.from(&field.expr));
                }
            }
        }
        visit::visit_expr_struct(self, expr);
    }
    fn visit_expr_call(&mut self, expr: &'ast syn::ExprCall) {
        if let Expr::Path(constructor) = &*expr.func
            && let Some(fields) = self.fields(&constructor.path).cloned()
        {
            for (index, arg) in expr.args.iter().enumerate() {
                if fields.contains(&index.to_string()) {
                    self.owned.extend(self.from(arg));
                }
            }
        }
        visit::visit_expr_call(self, expr);
    }
    fn visit_expr_async(&mut self, _: &'ast syn::ExprAsync) {}
    fn visit_item(&mut self, _: &'ast Item) {}
}

pub(super) fn owned_sites(
    body: &syn::Block,
    owner: Option<&str>,
    dropped: &BTreeMap<String, BTreeSet<String>>,
) -> BTreeSet<(usize, usize)> {
    let mut ownership = Ownership {
        owner,
        dropped,
        values: BTreeMap::new(),
        owned: BTreeSet::new(),
    };
    ownership.visit_block(body);
    ownership.owned
}
