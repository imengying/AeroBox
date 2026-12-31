//! A syntax-level ownership gate, not a Rust type checker. It follows the production module tree,
//! resolves use/type/extern-crate aliases, and checks async task launch sites (including macros).
//! Runtime handles and function pointers hidden behind unrelated APIs remain a review obligation.

mod modules;
mod ownership;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use proc_macro2::{Span, TokenStream, TokenTree};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Expr, Item, Pat, Type};

use modules::{
    Kind, Names, Scope, active, attributes, collect_modules, item_names, path, relative, resolve,
};
use ownership::{RootLaunches, dropped_fields, launch, launcher_method, owned_sites, runtime};

struct Audit<'a> {
    scope: Scope,
    globals: &'a Names,
    file: &'a Path,
    problems: BTreeSet<(usize, String)>,
    owned: usize,
    awaited: usize,
    boundary: bool,
    owner_type: Option<String>,
    dropped_fields: &'a BTreeMap<String, BTreeSet<String>>,
    owned_sites: BTreeSet<(usize, usize)>,
}

impl Audit<'_> {
    fn report(&mut self, span: Span, message: impl Into<String>) {
        if !self.boundary {
            self.problems.insert((span.start().line, message.into()));
        }
    }

    fn name(&self, name: &syn::Path) -> String {
        resolve(&path(name), &self.scope, self.globals)
    }

    fn kind_type(&self, ty: &Type) -> Kind {
        match ty {
            Type::Reference(ty) => match self.kind_type(&ty.elem) {
                Kind::LocalJoinSet => Kind::BorrowedJoinSet,
                value => value,
            },
            Type::Path(ty) => {
                let name = self.name(&ty.path);
                if runtime(&name) {
                    Kind::Runtime
                } else if name == "tokio::task::JoinSet" {
                    Kind::LocalJoinSet
                } else {
                    Kind::Other
                }
            }
            _ => Kind::Other,
        }
    }

    fn kind(&self, expr: &Expr) -> Kind {
        match expr {
            Expr::Path(expr) => self
                .scope
                .bindings
                .get(&path(&expr.path))
                .copied()
                .unwrap_or_else(|| {
                    if runtime(&self.name(&expr.path)) {
                        Kind::Runtime
                    } else {
                        Kind::Other
                    }
                }),
            Expr::Call(expr) => {
                if let Expr::Path(call) = &*expr.func {
                    let name = self.name(&call.path);
                    if matches!(
                        name.as_str(),
                        "crate::runtime::network_tasks::spawn"
                            | "crate::runtime::network_tasks::spawn_in"
                    ) {
                        return Kind::Tracked;
                    }
                    let parent = name.rsplit_once("::").map_or("", |(parent, _)| parent);
                    if runtime(parent) {
                        return Kind::Runtime;
                    }
                    if parent == "tokio::task::JoinSet" {
                        return Kind::LocalJoinSet;
                    }
                    if parent == "tokio_util::task::AbortOnDropHandle" {
                        return if expr
                            .args
                            .first()
                            .is_some_and(|arg| self.kind(arg) == Kind::Tracked)
                        {
                            Kind::TrackedGuard
                        } else {
                            Kind::Guard
                        };
                    }
                }
                Kind::Other
            }
            Expr::MethodCall(expr) => self.kind(&expr.receiver),
            Expr::Reference(expr) => self.kind(&expr.expr),
            Expr::Try(expr) => self.kind(&expr.expr),
            Expr::Paren(expr) => self.kind(&expr.expr),
            Expr::Group(expr) => self.kind(&expr.expr),
            _ => Kind::Other,
        }
    }

    fn bind(&mut self, pat: &Pat, kind: Kind) {
        match pat {
            Pat::Ident(pat) => {
                self.scope.bindings.insert(pat.ident.to_string(), kind);
            }
            Pat::Type(pat) => self.bind(&pat.pat, self.kind_type(&pat.ty)),
            _ => {}
        }
    }

    fn signature(&mut self, signature: &syn::Signature) {
        for parameter in &signature.inputs {
            if let syn::FnArg::Typed(parameter) = parameter {
                self.bind(&parameter.pat, self.kind_type(&parameter.ty));
            }
        }
    }

    fn check_path(&mut self, path: &syn::Path) {
        let name = self.name(path);
        if launch(&name)
            && self.owned == 0
            && !self.site_owned(path.span())
            && !(name.ends_with("spawn_blocking") && self.awaited > 0)
        {
            self.report(
                path.span(),
                format!("{name} can outlive its owner; use NetworkTasks or an abort-on-drop guard"),
            );
        }
        if name == "hyper_util::rt::TokioExecutor"
            || name.starts_with("hyper_util::rt::TokioExecutor::")
        {
            self.report(
                path.span(),
                "TokioExecutor starts detached HTTP tasks; use the tracked executor",
            );
        }
    }

    fn site_owned(&self, span: Span) -> bool {
        self.owned_sites
            .contains(&(span.start().line, span.start().column))
    }

    fn function(&mut self, signature: &syn::Signature, body: &syn::Block) {
        let previous = self.scope.clone();
        let previous_sites = std::mem::take(&mut self.owned_sites);
        self.signature(signature);
        self.owned_sites = owned_sites(body, self.owner_type.as_deref(), self.dropped_fields);
        // These are process/service entry points with explicit shutdown protocols, not leaf
        // protocol launch sites. A second launch in any one is a new error, not grandfathered.
        let reviewed = match (
            self.scope.module.as_str(),
            self.owner_type.as_deref(),
            signature.ident.to_string().as_str(),
        ) {
            ("crate::runtime::session", Some("Session"), "start_with_source") => {
                Some("Session owns the command channel; Process::run stops when all senders close")
            }
            ("crate::embedding", Some("EmbeddedCore"), "start_runtime") => Some(
                "EmbeddedCore owns the command channel; EmbeddedProcess::run stops when all senders close",
            ),
            ("crate::runtime::certificates::runtime", Some("Registry"), "start")
                if self
                    .dropped_fields
                    .get("Worker")
                    .is_some_and(|fields| fields.contains("task")) =>
            {
                Some(
                    "Registry stores each task in Worker.task, whose Drop aborts it and stop_task joins it",
                )
            }
            _ => None,
        };
        if let Some(reason) = reviewed {
            let mut roots = RootLaunches::default();
            roots.visit_block(body);
            if roots.sites.len() == 1 {
                self.owned_sites.extend(roots.sites);
            } else {
                self.report(
                    signature.ident.span(),
                    format!(
                        "reviewed owner boundary changed ({} launch sites): {reason}",
                        roots.sites.len()
                    ),
                );
            }
        }
        self.visit_block(body);
        self.scope = previous;
        self.owned_sites = previous_sites;
    }

    fn macro_tokens(&mut self, tokens: TokenStream) {
        let tokens: Vec<_> = tokens.into_iter().collect();
        let mut index = 0;
        while index < tokens.len() {
            if let TokenTree::Group(group) = &tokens[index] {
                if let Ok(block) =
                    syn::parse2::<syn::Block>(TokenStream::from(TokenTree::Group(group.clone())))
                {
                    self.visit_block(&block);
                } else {
                    self.macro_tokens(group.stream());
                }
            }
            if let TokenTree::Ident(first) = &tokens[index] {
                let mut names = vec![first.to_string()];
                let mut end = index + 1;
                while end + 2 < tokens.len() {
                    if matches!(&tokens[end], TokenTree::Punct(p) if p.as_char() == ':')
                        && matches!(&tokens[end+1], TokenTree::Punct(p) if p.as_char() == ':')
                        && let TokenTree::Ident(next) = &tokens[end + 2]
                    {
                        names.push(next.to_string());
                        end += 3;
                    } else {
                        break;
                    }
                }
                let name = resolve(&names.join("::"), &self.scope, self.globals);
                if launch(&name) || name.starts_with("hyper_util::rt::TokioExecutor") {
                    self.report(first.span(), format!("{name} in a macro bypasses task ownership; move launch into a checked helper"));
                }
                if end == index + 1
                    && end + 1 < tokens.len()
                    && matches!(&tokens[end], TokenTree::Punct(p) if p.as_char() == '.')
                    && let TokenTree::Ident(method) = &tokens[end + 1]
                    && launcher_method(&method.to_string())
                    && self.scope.bindings.get(&first.to_string()) == Some(&Kind::Runtime)
                {
                    self.report(
                        first.span(),
                        "runtime task launch in a macro bypasses task ownership",
                    );
                }
                index = end;
            } else {
                index += 1;
            }
        }
    }
}

impl<'ast> Visit<'ast> for Audit<'_> {
    fn visit_item(&mut self, item: &'ast Item) {
        if active(attributes(item)) && !matches!(item, Item::Mod(_)) {
            visit::visit_item(self, item);
        }
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        self.function(&item.sig, &item.block);
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        if !active(&item.attrs) {
            return;
        }
        self.function(&item.sig, &item.block);
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        let previous = self.owner_type.clone();
        self.owner_type = if let Type::Path(ty) = &*item.self_ty {
            Some(path(&ty.path))
        } else {
            None
        };
        visit::visit_item_impl(self, item);
        self.owner_type = previous;
    }

    fn visit_block(&mut self, block: &'ast syn::Block) {
        let previous = self.scope.clone();
        let items: Vec<_> = block
            .stmts
            .iter()
            .filter_map(|stmt| {
                if let syn::Stmt::Item(item) = stmt {
                    Some(item.clone())
                } else {
                    None
                }
            })
            .collect();
        item_names(&items, &mut self.scope);
        visit::visit_block(self, block);
        self.scope = previous;
    }

    fn visit_local(&mut self, local: &'ast syn::Local) {
        if !active(&local.attrs) {
            return;
        }
        if let Some(initializer) = &local.init {
            self.visit_expr(&initializer.expr);
            self.bind(&local.pat, self.kind(&initializer.expr));
            if let Some((_, diverge)) = &initializer.diverge {
                self.visit_expr(diverge);
            }
        } else {
            self.bind(&local.pat, Kind::Other);
        }
    }

    fn visit_expr_path(&mut self, expr: &'ast syn::ExprPath) {
        self.check_path(&expr.path);
    }

    fn visit_expr_await(&mut self, expr: &'ast syn::ExprAwait) {
        self.awaited += 1;
        self.visit_expr(&expr.base);
        self.awaited -= 1;
    }

    fn visit_expr_call(&mut self, expr: &'ast syn::ExprCall) {
        let guard = matches!(&*expr.func, Expr::Path(path) if self.name(&path.path) == "tokio_util::task::AbortOnDropHandle::new");
        if matches!(&*expr.func, Expr::Path(path) if matches!(self.name(&path.path).as_str(), "std::mem::forget" | "core::mem::forget" | "std::mem::ManuallyDrop::new" | "core::mem::ManuallyDrop::new"))
            && expr
                .args
                .iter()
                .any(|arg| matches!(self.kind(arg), Kind::LocalJoinSet | Kind::Guard))
        {
            self.report(
                expr.span(),
                "forgetting a task owner prevents its cancellation on Drop",
            );
        }
        self.visit_expr(&expr.func);
        for arg in &expr.args {
            if guard {
                self.owned += 1;
            }
            self.visit_expr(arg);
            if guard {
                self.owned -= 1;
            }
        }
    }

    fn visit_expr_async(&mut self, expr: &'ast syn::ExprAsync) {
        // An outer guard/await owns its task only, not tasks launched from inside its body.
        let previous = (self.owned, self.awaited);
        self.owned = 0;
        self.awaited = 0;
        visit::visit_expr_async(self, expr);
        (self.owned, self.awaited) = previous;
    }

    fn visit_expr_closure(&mut self, expr: &'ast syn::ExprClosure) {
        let previous = (self.owned, self.awaited);
        self.owned = 0;
        self.awaited = 0;
        visit::visit_expr_closure(self, expr);
        (self.owned, self.awaited) = previous;
    }

    fn visit_expr_method_call(&mut self, expr: &'ast syn::ExprMethodCall) {
        let kind = self.kind(&expr.receiver);
        let method = expr.method.to_string();
        if launcher_method(&method)
            && kind == Kind::Runtime
            && self.owned == 0
            && !self.site_owned(expr.method.span())
            && !(method.starts_with("spawn_blocking") && self.awaited > 0)
        {
            self.report(expr.method.span(), "runtime task launch can outlive its owner; use NetworkTasks or an abort-on-drop guard");
        }
        if launcher_method(&method) && kind == Kind::BorrowedJoinSet {
            self.report(
                expr.method.span(),
                "borrowed JoinSet ownership is not local; use network_tasks::spawn_in",
            );
        }
        if matches!(method.as_str(), "detach_all" | "forget") && kind == Kind::LocalJoinSet {
            self.report(
                expr.method.span(),
                "detaching a JoinSet loses its task ownership",
            );
        }
        if matches!(method.as_str(), "detach" | "into_inner") && kind == Kind::Guard {
            self.report(
                expr.method.span(),
                "removing the task guard loses its ownership",
            );
        }
        self.visit_expr(&expr.receiver);
        for argument in &expr.args {
            if matches!(method.as_str(), "map" | "and_then")
                && kind == Kind::Runtime
                && let Expr::Closure(closure) = argument
            {
                let previous = self.scope.clone();
                for parameter in &closure.inputs {
                    self.bind(parameter, Kind::Runtime);
                }
                self.visit_expr_closure(closure);
                self.scope = previous;
            } else {
                self.visit_expr(argument);
            }
        }
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        self.macro_tokens(mac.tokens.clone());
    }
}

#[cfg(test)]
pub fn check(entry: &Path) -> Result<usize, String> {
    check_module(entry, "crate")
}

pub fn check_network(entry: &Path) -> Result<usize, String> {
    check_module(entry, "crate")
}

fn check_module(entry: &Path, name: &str) -> Result<usize, String> {
    let mut modules = Vec::new();
    collect_modules(entry.to_path_buf(), name.into(), None, &mut modules)?;
    let mut globals = Names::new();
    for module in &modules {
        let mut scope = Scope {
            module: module.name.clone(),
            ..Scope::default()
        };
        item_names(&module.items, &mut scope);
        for (name, value) in &scope.aliases {
            globals.insert(
                format!("{}::{name}", module.name),
                relative(value, &module.name),
            );
        }
    }
    let mut problems = BTreeSet::new();
    for module in &modules {
        let mut scope = Scope {
            module: module.name.clone(),
            ..Scope::default()
        };
        item_names(&module.items, &mut scope);
        // These two modules implement the tracker and Quinn's runtime adapter themselves.
        // Protocol handlers cannot opt into this exception via an annotation or directory name.
        let boundary = matches!(
            module.name.as_str(),
            "crate::runtime::network_tasks" | "crate::transport::quic_endpoint"
        );
        let dropped_fields = dropped_fields(&module.items);
        let mut audit = Audit {
            scope,
            globals: &globals,
            file: &module.file,
            problems: BTreeSet::new(),
            owned: 0,
            awaited: 0,
            boundary,
            owner_type: None,
            dropped_fields: &dropped_fields,
            owned_sites: BTreeSet::new(),
        };
        for item in &module.items {
            audit.visit_item(item);
        }
        for (line, message) in audit.problems {
            problems.insert(format!("{}:{line}: {message}", audit.file.display()));
        }
    }
    if problems.is_empty() {
        Ok(modules.len())
    } else {
        Err(problems.into_iter().collect::<Vec<_>>().join("\n"))
    }
}

#[cfg(test)]
mod tests;
