//! `unbounded-receive-buffer`: protocol callbacks that keep everything a peer sends.
//!
//! An event loop calls `data_received` (asyncio) or `dataReceived` (Twisted) as often as
//! the peer sends data. A callback that adds the data to an attribute needs a limit on
//! the length of that attribute, or it must pause reading.
use super::source::{Module, Sources, dotted, suites};
use super::{CheckSeverity, Finding};
use crate::graph::ProgramIndex;
use crate::model::EntityKind;
use ruff_python_ast::visitor::{Visitor, walk_expr, walk_stmt};
use ruff_python_ast::{
    ExceptHandler, Expr, ExprCall, Operator, Stmt, StmtClassDef, StmtFunctionDef, UnaryOp,
};
use ruff_text_size::{Ranged, TextRange};
use std::collections::{BTreeMap, BTreeSet};

pub(super) const CHECK: &str = "unbounded-receive-buffer";
const CALLBACKS: &[&str] = &["data_received", "dataReceived"];

pub(super) fn check(
    index: &ProgramIndex,
    severity: CheckSeverity,
) -> (Vec<Finding>, BTreeMap<String, String>) {
    let defines_callback = |text: &str| CALLBACKS.iter().any(|name| text.contains(name));
    let sources = Sources::load(index, defines_callback);
    let mut classes = Classes::new();
    for module in &sources.modules {
        collect_classes(module, &module.body, &module.name, &mut classes);
    }
    let families = Families::new(index);
    let mut kept = Vec::new();
    for (name, &(module, class)) in &classes {
        if !families.is_protocol(name) {
            continue;
        }
        let methods = class.body.iter().filter_map(Stmt::as_function_def_stmt);
        for method in methods.filter(|method| CALLBACKS.contains(&method.name.as_str())) {
            let (buffers, received) = kept_data(method);
            for buffer in buffers {
                kept.push((name.clone(), module, method, buffer, received.clone()));
            }
        }
    }

    // The limit may be in a base class or subclass defined in another module.
    let related: BTreeSet<&str> = kept
        .iter()
        .flat_map(|(class, ..)| families.of(class))
        .filter(|class| !classes.contains_key(class))
        .filter_map(|class| families.files.get(class.as_str()).copied())
        .collect();
    let others = Sources::load_files(
        index,
        |file| related.contains(file),
        |text| !defines_callback(text),
    );
    for module in &others.modules {
        collect_classes(module, &module.body, &module.name, &mut classes);
    }

    let mut findings = Vec::new();
    for (class, module, method, buffer, received) in kept {
        let family: Vec<&StmtClassDef> = families
            .of(&class)
            .iter()
            .filter_map(|name| Some(classes.get(name)?.1))
            .collect();
        if !starts_empty(&family, &buffer.name) || has_limit(&family, method, &buffer) {
            continue;
        }
        let mut writes = buffer.writes.iter();
        let Some(at) = writes.find(|at| is_unlimited(method, &buffer.name, &received, **at)) else {
            continue;
        };
        let callback = method.name.as_str();
        let name = &buffer.name;
        let (line, column) = module.position(at);
        findings.push(Finding::new(
            CHECK,
            "no_limit",
            severity,
            module.file.clone(),
            line,
            column,
            format!("{class}.{callback}"),
            vec![class.clone(), name.clone()],
            format!(
                "`{callback}` adds the data it receives to `{name}`, and nothing in the class limits the length of `{name}`. A peer can make it grow until memory runs out. Check the length after adding data, then close the connection or pause reading."
            ),
            None,
        ));
    }
    let mut unavailable = sources.unavailable;
    unavailable.extend(others.unavailable);
    (findings, unavailable)
}

type Classes<'a> = BTreeMap<String, (&'a Module, &'a StmtClassDef)>;

fn collect_classes<'a>(
    module: &'a Module,
    body: &'a [Stmt],
    scope: &str,
    classes: &mut Classes<'a>,
) {
    for stmt in body {
        match stmt {
            Stmt::ClassDef(class) => {
                let name = format!("{scope}.{}", class.name.id);
                collect_classes(module, &class.body, &name, classes);
                classes.entry(name).or_insert((module, class));
            }
            Stmt::FunctionDef(def) => {
                let name = format!("{scope}.{}", def.name.id);
                collect_classes(module, &def.body, &name, classes);
            }
            _ => {
                for suite in suites(stmt) {
                    collect_classes(module, suite, scope, classes);
                }
            }
        }
    }
}

/// Base classes and subclasses in the index.
pub(super) struct Families<'a> {
    bases: BTreeMap<&'a str, &'a [String]>,
    subclasses: BTreeMap<&'a str, Vec<&'a str>>,
    files: BTreeMap<&'a str, &'a str>,
}

impl<'a> Families<'a> {
    pub fn new(index: &'a ProgramIndex) -> Self {
        let mut families = Self {
            bases: BTreeMap::new(),
            subclasses: BTreeMap::new(),
            files: BTreeMap::new(),
        };
        for entity in &index.entities {
            if entity.kind == EntityKind::Class {
                let name = entity.qualified_name.as_str();
                families.bases.insert(name, &entity.bases);
                families.files.insert(name, &entity.file);
                for base in &entity.bases {
                    families.subclasses.entry(base).or_default().push(name);
                }
            }
        }
        families
    }

    /// Whether a base class is a transport protocol of asyncio or Twisted.
    fn is_protocol(&self, class: &str) -> bool {
        self.ancestors(class).iter().any(|name| {
            if name == class {
                return false;
            }
            let (module, last) = name.rsplit_once('.').unwrap_or(("", name));
            last.ends_with("Protocol") && !matches!(module, "typing" | "typing_extensions")
        })
    }

    /// The class and its transitive bases, including external ones.
    fn ancestors(&self, class: &str) -> BTreeSet<String> {
        closure(class, |name| {
            let bases = self.bases.get(name).copied().unwrap_or_default();
            bases.iter().map(String::as_str).collect()
        })
    }

    pub fn contains(&self, class: &str) -> bool {
        self.bases.contains_key(class)
    }

    /// The class with its transitive bases and subclasses.
    pub fn of(&self, class: &str) -> BTreeSet<String> {
        let mut family = self.ancestors(class);
        family.extend(closure(class, |name| {
            self.subclasses.get(name).cloned().unwrap_or_default()
        }));
        family
    }
}

fn closure<'a>(start: &str, next: impl Fn(&str) -> Vec<&'a str>) -> BTreeSet<String> {
    let mut found = BTreeSet::from([start.to_string()]);
    let mut pending = vec![start.to_string()];
    while let Some(name) = pending.pop() {
        for name in next(&name) {
            if found.insert(name.to_string()) {
                pending.push(name.to_string());
            }
        }
    }
    found
}

/// An attribute to which a callback adds received data.
struct Buffer {
    /// `self.attribute`
    name: String,
    /// The statements that add data, in source order.
    writes: Vec<TextRange>,
}

/// The attributes that keep the data a callback receives, in name order, and the local
/// variables that hold received data.
fn kept_data(method: &StmtFunctionDef) -> (Vec<Buffer>, BTreeSet<String>) {
    let Some(data) = method.parameters.iter().nth(1) else {
        return Default::default();
    };
    let mut kept = Kept {
        received: BTreeSet::from([data.name().to_string()]),
        ..Kept::default()
    };
    kept.visit_body(&method.body);
    let buffer = |(name, writes)| Buffer { name, writes };
    (kept.added.into_iter().map(buffer).collect(), kept.received)
}

#[derive(Default)]
struct Kept {
    received: BTreeSet<String>,
    added: BTreeMap<String, Vec<TextRange>>,
    /// Local variables that hold an attribute's data together with new data.
    totals: BTreeMap<String, String>,
}

impl<'a> Visitor<'a> for Kept {
    fn visit_stmt(&mut self, stmt: &'a Stmt) {
        if matches!(stmt, Stmt::FunctionDef(_) | Stmt::ClassDef(_)) {
            return;
        }
        if let Some((target, data)) = appended(stmt) {
            if mentions(data, |name| self.received.contains(name)) {
                if let Some(name) = own_attribute(target) {
                    self.added.entry(name).or_default().push(stmt.range());
                }
            }
        }
        for (target, value) in assigned(stmt) {
            let has_received = mentions(value, |name| self.received.contains(name));
            if let Some(name) = own_attribute(target) {
                let restores = mentions(value, |local| self.totals.get(local) == Some(&name));
                if restores || has_received && is_joined(value, &name) {
                    self.added.entry(name).or_default().push(stmt.range());
                }
            } else if let (Expr::Name(local), true) = (target, has_received) {
                if let Some(name) = operands(value).into_iter().find_map(own_attribute) {
                    self.totals.insert(local.id.to_string(), name);
                }
                self.received.insert(local.id.to_string());
            }
        }
        walk_stmt(self, stmt);
    }
}

/// The target and the data of `target += data`, `target.append(data)` and similar.
fn appended(stmt: &Stmt) -> Option<(&Expr, &Expr)> {
    match stmt {
        Stmt::AugAssign(s) if s.op == Operator::Add => Some((&s.target, &s.value)),
        Stmt::Expr(s) => {
            let call = s.value.as_call_expr()?;
            let method = call.func.as_attribute_expr()?;
            let adds = matches!(method.attr.as_str(), "append" | "extend" | "write");
            match &*call.arguments.args {
                [data] if adds => Some((&method.value, data)),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Each assigned target with the assigned value. The targets of an unpacking share a value.
fn assigned(stmt: &Stmt) -> Vec<(&Expr, &Expr)> {
    fn add<'a>(target: &'a Expr, value: &'a Expr, found: &mut Vec<(&'a Expr, &'a Expr)>) {
        match target {
            Expr::Tuple(tuple) => tuple.elts.iter().for_each(|t| add(t, value, found)),
            Expr::List(list) => list.elts.iter().for_each(|t| add(t, value, found)),
            _ => found.push((target, value)),
        }
    }
    let mut found = Vec::new();
    match stmt {
        Stmt::Assign(s) => s
            .targets
            .iter()
            .for_each(|target| add(target, &s.value, &mut found)),
        Stmt::AnnAssign(s) => {
            if let Some(value) = &s.value {
                add(&s.target, value, &mut found);
            }
        }
        _ => {}
    }
    found
}

/// The operands of a chain of additions, or none for other expressions.
fn operands(expr: &Expr) -> Vec<&Expr> {
    fn add<'a>(expr: &'a Expr, found: &mut Vec<&'a Expr>) {
        match expr {
            Expr::BinOp(op) if op.op == Operator::Add => {
                add(&op.left, found);
                add(&op.right, found);
            }
            _ => found.push(expr),
        }
    }
    let mut found = Vec::new();
    if matches!(expr, Expr::BinOp(op) if op.op == Operator::Add) {
        add(expr, &mut found);
    }
    found
}

/// Whether the value adds something to the named attribute.
fn is_joined(value: &Expr, name: &str) -> bool {
    let is_name = |operand: &Expr| own_attribute(operand).as_deref() == Some(name);
    operands(value).into_iter().any(is_name)
}

/// What happened to a buffer on one path through a callback.
#[derive(Clone, Default, PartialEq, Eq, PartialOrd, Ord)]
struct Path {
    /// The write under test ran.
    written: bool,
    /// The buffer holds its contents from before the call and the data of that write.
    grown: bool,
    /// The contents from before the call were removed.
    fresh: bool,
    /// The peer may be stopped or the data measured.
    stopped: bool,
    /// Local variables that hold the old contents together with new data.
    totals: BTreeSet<String>,
}

type Paths = BTreeSet<Path>;

/// Follows all paths through a callback for one write to a buffer.
struct Walk<'a> {
    name: &'a str,
    received: &'a BTreeSet<String>,
    write: TextRange,
    returned: Paths,
    /// Paths that left the current loop iteration early.
    jumped: Paths,
}

/// Whether a call can keep the data that `write` adds, and nothing then stops the peer.
fn is_unlimited(
    callback: &StmtFunctionDef,
    name: &str,
    received: &BTreeSet<String>,
    write: TextRange,
) -> bool {
    let mut walk = Walk {
        name,
        received,
        write,
        returned: Paths::new(),
        jumped: Paths::new(),
    };
    let mut paths = walk.run(&callback.body, Paths::from([Path::default()]));
    paths.append(&mut walk.returned);
    // A callback that closes the connection for some data is assumed to check for too much.
    !paths.iter().any(|path| path.written && path.stopped) && paths.iter().any(|path| path.grown)
}

impl Walk<'_> {
    fn run(&mut self, body: &[Stmt], mut paths: Paths) -> Paths {
        for stmt in body {
            paths = self.step(stmt, paths);
        }
        paths
    }

    fn step(&mut self, stmt: &Stmt, paths: Paths) -> Paths {
        match stmt {
            Stmt::FunctionDef(_) | Stmt::ClassDef(_) => paths,
            Stmt::Return(s) => {
                let paths = self.evaluate(s.value.as_deref(), paths);
                self.returned.extend(paths);
                Paths::new()
            }
            // Both frameworks close the connection when the callback raises.
            Stmt::Raise(_) => {
                self.returned.extend(stopped(paths));
                Paths::new()
            }
            Stmt::Break(_) | Stmt::Continue(_) => {
                self.jumped.extend(paths);
                Paths::new()
            }
            Stmt::If(s) => {
                let mut rest = self.evaluate(Some(&s.test), paths);
                let mut after = self.run(&s.body, rest.clone());
                for clause in &s.elif_else_clauses {
                    rest = self.evaluate(clause.test.as_ref(), rest);
                    after.extend(self.run(&clause.body, rest.clone()));
                    if clause.test.is_none() {
                        rest.clear();
                    }
                }
                after.extend(rest);
                after
            }
            Stmt::Match(s) => {
                let paths = self.evaluate(Some(&s.subject), paths);
                let mut after = paths.clone();
                for case in &s.cases {
                    after.extend(self.run(&case.body, paths.clone()));
                }
                after
            }
            Stmt::While(s) => {
                let after = self.repeat(Some(&s.test), &s.body, paths);
                self.run(&s.orelse, after)
            }
            Stmt::For(s) => {
                let paths = self.evaluate(Some(&s.iter), paths);
                let after = self.repeat(None, &s.body, paths);
                self.run(&s.orelse, after)
            }
            Stmt::With(s) => {
                let exprs = s.items.iter().map(|item| &item.context_expr);
                let paths = exprs.fold(paths, |paths, expr| self.evaluate(Some(expr), paths));
                self.run(&s.body, paths)
            }
            Stmt::Try(s) => {
                // An exception can leave the body after any statement.
                let mut raised = paths.clone();
                let mut after = paths;
                for stmt in &s.body {
                    after = self.step(stmt, after);
                    raised.extend(after.iter().cloned());
                }
                after = self.run(&s.orelse, after);
                for ExceptHandler::ExceptHandler(handler) in &s.handlers {
                    after.extend(self.run(&handler.body, raised.clone()));
                }
                self.run(&s.finalbody, after)
            }
            _ => {
                let paths = self.mark_stopped(paths, |matches| any_expr_in([stmt], matches));
                paths
                    .into_iter()
                    .map(|path| self.apply(stmt, path))
                    .collect()
            }
        }
    }

    fn repeat(&mut self, test: Option<&Expr>, body: &[Stmt], paths: Paths) -> Paths {
        let outer = std::mem::take(&mut self.jumped);
        let mut seen = self.evaluate(test, paths);
        loop {
            let mut next = self.run(body, seen.clone());
            next.append(&mut self.jumped);
            let mut next = self.evaluate(test, next);
            next.extend(seen.iter().cloned());
            if next == seen {
                self.jumped = outer;
                return seen;
            }
            seen = next;
        }
    }

    fn evaluate(&self, expr: Option<&Expr>, paths: Paths) -> Paths {
        let Some(expr) = expr else { return paths };
        self.mark_stopped(paths, |matches| any_expr(expr, matches))
    }

    /// Mark the paths on which `has` finds an expression that may stop the peer.
    fn mark_stopped(&self, paths: Paths, has: impl Fn(&dyn Fn(&Expr) -> bool) -> bool) -> Paths {
        if has(&|expr| self.stops(expr)) {
            return stopped(paths);
        }
        let mark = |mut path: Path| {
            // `len(joined) > LIMIT` before `self.buffer = joined`.
            path.stopped |= !path.totals.is_empty() && has(&|expr| measures(expr, &path.totals));
            path
        };
        paths.into_iter().map(mark).collect()
    }

    /// Whether the expression pauses reading, closes the connection, or passes on the length
    /// of the new data.
    fn stops(&self, expr: &Expr) -> bool {
        let Expr::Call(call) = expr else {
            return false;
        };
        let method = call.func.as_attribute_expr();
        method.is_some_and(|method| stops_peer(&method.attr))
            || call
                .arguments
                .args
                .iter()
                .any(|arg| measures(arg, self.received))
    }

    fn apply(&self, stmt: &Stmt, mut path: Path) -> Path {
        let is_buffer = |target: &Expr| dotted(target).as_deref() == Some(self.name);
        let is_write = stmt.range() == self.write;
        if removes_old(stmt, &is_buffer) {
            path.grown = false;
            path.fresh = true;
        } else if appended(stmt).is_some_and(|(target, _)| is_buffer(target)) {
            path.written |= is_write;
            path.grown |= is_write && !path.fresh;
        }
        for (target, value) in assigned(stmt) {
            let has_total = mentions(value, |name| path.totals.contains(name));
            let joins = is_joined(value, self.name) && !path.fresh;
            if is_buffer(target) {
                if is_empty_buffer(value) || is_fixed_slice(value) {
                    path.grown = false;
                    path.fresh = true;
                } else if joins || has_total {
                    path.written |= is_write;
                    path.grown |= is_write;
                    path.fresh = false;
                }
            } else if let Expr::Name(local) = target {
                if joins || has_total {
                    path.totals.insert(local.id.to_string());
                } else {
                    path.totals.remove(local.id.as_str());
                }
            }
        }
        path
    }
}

fn stopped(paths: Paths) -> Paths {
    let stop = |path| Path {
        stopped: true,
        ..path
    };
    paths.into_iter().map(stop).collect()
}

/// Whether the statement deletes all of the buffer, or all but a constant length.
fn removes_old(stmt: &Stmt, is_buffer: &impl Fn(&Expr) -> bool) -> bool {
    let leaves_little = |index: &Expr| {
        let Expr::Slice(slice) = index else {
            return false;
        };
        match (slice.lower.as_deref(), slice.upper.as_deref()) {
            (None, None) => true,
            (None, Some(upper)) => is_negative_constant(upper),
            (Some(lower), None) => is_constant(lower),
            _ => false,
        }
    };
    match stmt {
        Stmt::Expr(s) => matches!(&*s.value, Expr::Call(call)
            if matches!(&*call.func, Expr::Attribute(method)
                if method.attr.as_str() == "clear" && is_buffer(&method.value))),
        Stmt::Delete(s) => s.targets.iter().any(|target| match target {
            Expr::Subscript(part) => is_buffer(&part.value) && leaves_little(&part.slice),
            _ => is_buffer(target),
        }),
        _ => false,
    }
}

/// `data[-LIMIT:]` or `data[:LIMIT]` with a constant limit.
fn is_fixed_slice(expr: &Expr) -> bool {
    let Expr::Subscript(part) = expr else {
        return false;
    };
    let Expr::Slice(slice) = &*part.slice else {
        return false;
    };
    match (slice.lower.as_deref(), slice.upper.as_deref()) {
        (Some(lower), None) => is_negative_constant(lower),
        (None, Some(upper)) => is_constant(upper),
        _ => false,
    }
}

/// A number or an uppercase name.
fn is_constant(expr: &Expr) -> bool {
    expr.is_number_literal_expr()
        || dotted(expr).is_some_and(|name| {
            let last = name.rsplit('.').next().unwrap_or_default();
            last.chars().any(char::is_uppercase) && !last.chars().any(char::is_lowercase)
        })
}

fn is_negative_constant(expr: &Expr) -> bool {
    matches!(expr, Expr::UnaryOp(op) if op.op == UnaryOp::USub && is_constant(&op.operand))
}

/// Whether the expression is `len()` of one of the names.
fn measures(expr: &Expr, names: &BTreeSet<String>) -> bool {
    matches!(expr, Expr::Call(call) if is_len(call)
        && call.arguments.args.iter().any(|arg| mentions(arg, |name| names.contains(name))))
}

fn is_len(call: &ExprCall) -> bool {
    matches!(&*call.func, Expr::Name(function) if function.id.as_str() == "len")
}

/// Whether a method name says that it pauses reading or closes the connection, such as
/// `pause_reading`, `pauseProducing` or `loseConnection`, but not `is_paused`.
fn stops_peer(name: &str) -> bool {
    let mut words = vec![String::new()];
    for c in name.chars() {
        if c == '_' || c.is_uppercase() {
            words.push(String::new());
        }
        if let (true, Some(word)) = (c != '_', words.last_mut()) {
            word.extend(c.to_lowercase());
        }
    }
    let stops = ["pause", "close", "abort", "disconnect", "lose", "stop"];
    words.iter().any(|word| stops.contains(&word.as_str()))
}

/// `self.attribute`, if the expression is one.
fn own_attribute(expr: &Expr) -> Option<String> {
    let name = dotted(expr)?;
    let attribute = name.strip_prefix("self.")?;
    (!attribute.contains('.')).then_some(name)
}

fn mentions(expr: &Expr, matches: impl Fn(&str) -> bool) -> bool {
    any_expr(expr, |expr| dotted(expr).is_some_and(|name| matches(&name)))
}

/// Finds an expression, except in nested classes.
struct Find<F> {
    matches: F,
    found: bool,
}

impl<'a, F: Fn(&Expr) -> bool> Visitor<'a> for Find<F> {
    fn visit_stmt(&mut self, stmt: &'a Stmt) {
        if !self.found && !stmt.is_class_def_stmt() {
            walk_stmt(self, stmt);
        }
    }

    fn visit_expr(&mut self, expr: &'a Expr) {
        self.found = self.found || (self.matches)(expr);
        if !self.found {
            walk_expr(self, expr);
        }
    }
}

fn any_expr(expr: &Expr, matches: impl Fn(&Expr) -> bool) -> bool {
    let mut find = Find {
        matches,
        found: false,
    };
    find.visit_expr(expr);
    find.found
}

fn any_expr_in<'a>(
    body: impl IntoIterator<Item = &'a Stmt>,
    matches: impl Fn(&Expr) -> bool,
) -> bool {
    let mut find = Find {
        matches,
        found: false,
    };
    for stmt in body {
        find.visit_stmt(stmt);
    }
    find.found
}

/// An empty text, bytes, list or in-memory file.
fn is_empty_buffer(expr: &Expr) -> bool {
    match expr {
        Expr::StringLiteral(literal) => literal.value.is_empty(),
        Expr::BytesLiteral(literal) => literal.value.is_empty(),
        Expr::List(list) => list.elts.is_empty(),
        Expr::Call(call) => {
            let name = dotted(&call.func).unwrap_or_default();
            let last = name.rsplit('.').next().unwrap_or_default();
            matches!(
                last,
                "bytearray" | "bytes" | "BytesIO" | "StringIO" | "deque" | "list"
            ) && call.arguments.args.iter().all(is_empty_buffer)
                // A deque with a maximum length drops its oldest items.
                && call
                    .arguments
                    .find_keyword("maxlen")
                    .is_none_or(|maxlen| maxlen.value.is_none_literal_expr())
        }
        _ => false,
    }
}

/// Whether the class assigns an empty buffer to the attribute. Otherwise the attribute may
/// be a file, a transport or a parser.
fn starts_empty(family: &[&StmtClassDef], name: &str) -> bool {
    fn assigns(body: &[Stmt], name: &str) -> bool {
        body.iter().any(|stmt| {
            let (targets, value) = match stmt {
                Stmt::ClassDef(_) => return false,
                Stmt::FunctionDef(def) => return assigns(&def.body, name),
                Stmt::Assign(s) => (&s.targets[..], Some(&*s.value)),
                Stmt::AnnAssign(s) => (std::slice::from_ref(&*s.target), s.value.as_deref()),
                _ => return suites(stmt).iter().any(|suite| assigns(suite, name)),
            };
            let is_target = |target: &Expr| dotted(target).as_deref() == Some(name);
            value.is_some_and(is_empty_buffer) && targets.iter().any(is_target)
        })
    }
    let attribute = name.strip_prefix("self.").unwrap_or(name);
    family.iter().any(|class| {
        class.body.iter().any(|stmt| match stmt {
            Stmt::FunctionDef(def) => assigns(&def.body, name),
            // In the class body the attribute is a plain name.
            _ => assigns(std::slice::from_ref(stmt), attribute),
        })
    })
}

/// Whether the length of the buffer is checked anywhere in the class, or a consumer takes
/// items out of it.
fn has_limit(family: &[&StmtClassDef], callback: &StmtFunctionDef, buffer: &Buffer) -> bool {
    let is_buffer = |name: &str| name == buffer.name;
    let measures_or_takes = |expr: &Expr| {
        let Expr::Call(call) = expr else {
            return false;
        };
        match &*call.func {
            Expr::Name(function) if matches!(function.id.as_str(), "len" | "sum") => {
                let mut args = call.arguments.args.iter();
                args.any(|arg| mentions(arg, is_buffer))
            }
            Expr::Attribute(method) => {
                let takes = matches!(
                    method.attr.as_str(),
                    "tell" | "getbuffer" | "popleft" | "pop"
                );
                takes && dotted(&method.value).is_some_and(|name| is_buffer(&name))
            }
            _ => false,
        }
    };
    // A count of the received bytes is compared with something.
    let mut counters = Counters::default();
    counters.visit_body(&callback.body);
    let compares_counter = |expr: &Expr| {
        matches!(expr, Expr::Compare(_)) && mentions(expr, |name| counters.0.contains(name))
    };
    family.iter().any(|class| {
        any_expr_in(&class.body, |expr| {
            measures_or_takes(expr) || compares_counter(expr)
        })
    })
}

/// Names to which a length is added.
#[derive(Default)]
struct Counters(BTreeSet<String>);

impl<'a> Visitor<'a> for Counters {
    fn visit_stmt(&mut self, stmt: &'a Stmt) {
        let has_length = |expr: &Expr| {
            any_expr(
                expr,
                |expr| matches!(expr, Expr::Call(call) if is_len(call)),
            )
        };
        if let Stmt::AugAssign(s) = stmt {
            if has_length(&s.value) {
                self.0.extend(dotted(&s.target));
            }
        }
        for (target, value) in assigned(stmt) {
            let name = dotted(target);
            if has_length(value)
                && operands(value)
                    .into_iter()
                    .any(|operand| dotted(operand) == name)
            {
                self.0.extend(name);
            }
        }
        walk_stmt(self, stmt);
    }
}
