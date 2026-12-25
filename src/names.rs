//! Names bound by the statements of one Python scope.
use ruff_python_ast::visitor::{Visitor, walk_except_handler, walk_expr, walk_pattern, walk_stmt};
use ruff_python_ast::{Alias, ExceptHandler, Expr, ExprLambda, Pattern, Stmt};
use std::collections::BTreeSet;

#[derive(Default)]
pub(crate) struct Bindings<'a> {
    /// Assigned, defined or captured in the scope, except by an import.
    pub assigned: BTreeSet<&'a str>,
    pub imported: BTreeSet<&'a str>,
    pub globals: BTreeSet<&'a str>,
    pub nonlocals: BTreeSet<&'a str>,
}

impl<'a> Bindings<'a> {
    /// Bindings of `body`, without those of nested functions, classes and lambdas.
    pub fn of(body: &'a [Stmt]) -> Self {
        let mut collect = Collect::default();
        collect.visit_body(body);
        collect.found
    }

    /// Bindings of the parameters and body of a lambda.
    pub fn of_lambda(lambda: &'a ExprLambda) -> Self {
        let mut collect = Collect::default();
        collect.visit_expr(&lambda.body);
        let params = lambda.parameters.iter().flat_map(|params| params.iter());
        collect
            .found
            .assigned
            .extend(params.map(|param| param.name().as_str()));
        collect.found
    }
}

#[derive(Default)]
struct Collect<'a> {
    found: Bindings<'a>,
    comprehensions: usize,
}

impl<'a> Visitor<'a> for Collect<'a> {
    fn visit_stmt(&mut self, stmt: &'a Stmt) {
        match stmt {
            Stmt::FunctionDef(def) => _ = self.found.assigned.insert(def.name.as_str()),
            Stmt::ClassDef(def) => _ = self.found.assigned.insert(def.name.as_str()),
            Stmt::Global(names) => {
                self.found
                    .globals
                    .extend(names.names.iter().map(|name| name.as_str()));
            }
            Stmt::Nonlocal(names) => {
                self.found
                    .nonlocals
                    .extend(names.names.iter().map(|name| name.as_str()));
            }
            _ => walk_stmt(self, stmt),
        }
    }

    fn visit_alias(&mut self, alias: &'a Alias) {
        let name = match &alias.asname {
            Some(name) => name.as_str(),
            None => alias.name.split('.').next().unwrap_or_default(),
        };
        self.found.imported.insert(name);
    }

    fn visit_except_handler(&mut self, handler: &'a ExceptHandler) {
        let ExceptHandler::ExceptHandler(clause) = handler;
        self.found
            .assigned
            .extend(clause.name.as_ref().map(|name| name.as_str()));
        walk_except_handler(self, handler);
    }

    fn visit_pattern(&mut self, pattern: &'a Pattern) {
        let name = match pattern {
            Pattern::MatchAs(capture) => capture.name.as_ref(),
            Pattern::MatchStar(capture) => capture.name.as_ref(),
            Pattern::MatchMapping(mapping) => mapping.rest.as_ref(),
            _ => None,
        };
        self.found.assigned.extend(name.map(|name| name.as_str()));
        walk_pattern(self, pattern);
    }

    fn visit_expr(&mut self, expr: &'a Expr) {
        match expr {
            Expr::Lambda(_) => {}
            // A comprehension keeps its own targets, but `:=` binds outside it.
            Expr::ListComp(_) | Expr::SetComp(_) | Expr::DictComp(_) | Expr::Generator(_) => {
                self.comprehensions += 1;
                walk_expr(self, expr);
                self.comprehensions -= 1;
            }
            Expr::Named(named) => {
                if let Expr::Name(target) = &*named.target {
                    self.found.assigned.insert(target.id.as_str());
                }
                self.visit_expr(&named.value);
            }
            Expr::Name(name) if name.ctx.is_store() && self.comprehensions == 0 => {
                self.found.assigned.insert(name.id.as_str());
            }
            _ => walk_expr(self, expr),
        }
    }
}
