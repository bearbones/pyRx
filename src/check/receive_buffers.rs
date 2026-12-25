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
use ruff_python_ast::{Expr, Operator, Stmt, StmtClassDef, StmtFunctionDef, UnaryOp};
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
            for buffer in kept_data(method) {
                kept.push((name.clone(), module, method, buffer));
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
    for (class, module, method, buffer) in kept {
        let family: Vec<&StmtClassDef> = families
            .of(&class)
            .iter()
            .filter_map(|name| Some(classes.get(name)?.1))
            .collect();
        if !starts_empty(&family, &buffer.name) || has_limit(&family, method, &buffer) {
            continue;
        }
        let mut writes = buffer.writes.iter();
        let Some(at) = writes.find(|at| !limits_write(method, &buffer, **at)) else {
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
    /// Local variables that hold received data.
    received: BTreeSet<String>,
    /// Local variables that hold the attribute's data together with new data.
    totals: BTreeSet<String>,
    /// Where data is added.
    writes: Vec<TextRange>,
}

/// The attributes that keep the data a callback receives, in name order.
fn kept_data(method: &StmtFunctionDef) -> Vec<Buffer> {
    let Some(data) = method.parameters.iter().nth(1) else {
        return Vec::new();
    };
    let mut kept = Kept {
        received: BTreeSet::from([data.name().to_string()]),
        ..Kept::default()
    };
    kept.visit_body(&method.body);
    let Kept {
        received,
        mut added,
        joined,
    } = kept;
    let mut totals: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (local, (name, at, stored)) in joined {
        if stored {
            added.entry(name.clone()).or_default().push(at);
            totals.entry(name).or_default().insert(local);
        }
    }
    let buffer = |(name, mut writes): (String, Vec<TextRange>)| {
        writes.sort_by_key(|at| at.start());
        Buffer {
            totals: totals.remove(&name).unwrap_or_default(),
            received: received.clone(),
            name,
            writes,
        }
    };
    added.into_iter().map(buffer).collect()
}

#[derive(Default)]
struct Kept {
    /// Local variables that hold received data.
    received: BTreeSet<String>,
    added: BTreeMap<String, Vec<TextRange>>,
    /// `local = self.attribute + data`, and whether the attribute was then assigned from
    /// the local variable.
    joined: BTreeMap<String, (String, TextRange, bool)>,
}

impl Kept {
    fn has_received(&self, expr: &Expr) -> bool {
        mentions(expr, |name| self.received.contains(name))
    }

    fn add(&mut self, target: &Expr, at: TextRange) {
        if let Some(name) = own_attribute(target) {
            self.added.entry(name).or_default().push(at);
        }
    }

    fn assign(&mut self, target: &Expr, value: &Expr, at: TextRange) {
        if let Expr::Tuple(tuple) = target {
            for target in &tuple.elts {
                self.assign(target, value, at);
            }
            return;
        }
        let old = match value {
            Expr::BinOp(op) if op.op == Operator::Add => own_attribute(&op.left),
            _ => None,
        };
        if let Some(name) = own_attribute(target) {
            if old.as_ref() == Some(&name) && self.has_received(value) {
                self.add(target, at);
            }
            for (local, (source, _, stored)) in &mut self.joined {
                *stored |= *source == name && mentions(value, |used| used == local);
            }
        } else if let Expr::Name(local) = target {
            if self.has_received(value) {
                if let Some(name) = old {
                    self.joined.insert(local.id.to_string(), (name, at, false));
                }
                self.received.insert(local.id.to_string());
            }
        }
    }
}

impl<'a> Visitor<'a> for Kept {
    fn visit_stmt(&mut self, stmt: &'a Stmt) {
        match stmt {
            Stmt::FunctionDef(_) | Stmt::ClassDef(_) => return,
            Stmt::AugAssign(s) if s.op == Operator::Add && self.has_received(&s.value) => {
                self.add(&s.target, s.range());
            }
            Stmt::Assign(s) => {
                for target in &s.targets {
                    self.assign(target, &s.value, s.range());
                }
            }
            Stmt::AnnAssign(s) => {
                if let Some(value) = &s.value {
                    self.assign(&s.target, value, s.range());
                }
            }
            _ => {}
        }
        walk_stmt(self, stmt);
    }

    fn visit_expr(&mut self, expr: &'a Expr) {
        if let Expr::Call(call) = expr {
            if let (Expr::Attribute(method), [data]) = (&*call.func, &*call.arguments.args) {
                let adds = matches!(method.attr.as_str(), "append" | "extend" | "write");
                if adds && self.has_received(data) {
                    self.add(&method.value, call.range());
                }
            }
        }
        walk_expr(self, expr);
    }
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

struct Find<F> {
    matches: F,
    found: bool,
}

impl<'a, F: Fn(&Expr) -> bool> Visitor<'a> for Find<F> {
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

/// The statements of `body` that can run in the same call as the one at `at`: everything
/// except the other branches of the conditions around it.
fn same_call<'a>(body: &'a [Stmt], at: TextRange, found: &mut Vec<&'a Stmt>) {
    for stmt in body {
        let inner = suites(stmt);
        if inner.is_empty() || !stmt.range().contains_range(at) {
            found.push(stmt);
            continue;
        }
        let is_choice = matches!(stmt, Stmt::If(_) | Stmt::Match(_));
        for suite in inner {
            if suite.iter().any(|stmt| stmt.range().contains_range(at)) {
                same_call(suite, at, found);
            } else if !is_choice {
                found.extend(suite);
            }
        }
    }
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
                && call.arguments.find_keyword("maxlen").is_none()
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

/// Whether the call that adds data at `at` also stops the peer, or does not keep the data.
fn limits_write(callback: &StmtFunctionDef, buffer: &Buffer, at: TextRange) -> bool {
    let mut together = Vec::new();
    same_call(&callback.body, at, &mut together);

    // The callback pauses reading, closes the connection for some input, measures the data
    // it keeps, or passes on the length of the new data.
    let measures = |expr: &Expr, names: &BTreeSet<String>| {
        matches!(expr, Expr::Call(call)
            if matches!(&*call.func, Expr::Name(f) if f.id.as_str() == "len")
                && call.arguments.args.iter().any(|arg| mentions(arg, |name| names.contains(name))))
    };
    let reacts = |expr: &Expr| {
        let Expr::Call(call) = expr else {
            return false;
        };
        let method = call.func.as_attribute_expr();
        let mut args = call.arguments.args.iter();
        method.is_some_and(|method| stops_peer(&method.attr))
            || measures(expr, &buffer.totals)
            || args.any(|arg| measures(arg, &buffer.received))
    };
    if any_expr_in(together.iter().copied(), reacts) || together.iter().any(|stmt| raises(stmt)) {
        return true;
    }

    // The call ends with an empty or short buffer, and cannot return before that.
    let is_buffer = |target: &Expr| dotted(target).as_deref() == Some(&*buffer.name);
    let is_everything = |index: &Expr| matches!(index, Expr::Slice(slice) if slice.lower.is_none() && slice.upper.is_none());
    let shortens = |stmt: &Stmt| match stmt {
        Stmt::Assign(s) => {
            (is_empty_buffer(&s.value) || is_fixed_slice(&s.value))
                && s.targets.iter().any(is_buffer)
        }
        Stmt::Expr(s) => matches!(&*s.value, Expr::Call(call)
            if matches!(&*call.func, Expr::Attribute(method)
                if method.attr.as_str() == "clear" && is_buffer(&method.value))),
        Stmt::Delete(s) => s.targets.iter().any(|target| match target {
            Expr::Subscript(part) => is_buffer(&part.value) && is_everything(&part.slice),
            _ => is_buffer(target),
        }),
        _ => false,
    };
    together
        .iter()
        .filter(|stmt| stmt.end() >= at.end())
        .find(|stmt| shortens(stmt) || returns(stmt))
        .is_some_and(|stmt| shortens(stmt))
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

/// `data[-LIMIT:]` or `data[:LIMIT]` with a constant limit.
fn is_fixed_slice(expr: &Expr) -> bool {
    let is_constant = |expr: &Expr| {
        expr.is_number_literal_expr()
            || dotted(expr).is_some_and(|name| {
                let last = name.rsplit('.').next().unwrap_or_default();
                last.chars().any(char::is_uppercase) && !last.chars().any(char::is_lowercase)
            })
    };
    let Expr::Subscript(part) = expr else {
        return false;
    };
    let Expr::Slice(slice) = &*part.slice else {
        return false;
    };
    match (slice.lower.as_deref(), slice.upper.as_deref()) {
        (Some(Expr::UnaryOp(lower)), None) => {
            lower.op == UnaryOp::USub && is_constant(&lower.operand)
        }
        (None, Some(upper)) => is_constant(upper),
        _ => false,
    }
}

/// Whether the statement can raise explicitly. Both frameworks then close the connection.
fn raises(stmt: &Stmt) -> bool {
    matches!(stmt, Stmt::Raise(_)) || suites(stmt).into_iter().flatten().any(raises)
}

fn returns(stmt: &Stmt) -> bool {
    matches!(stmt, Stmt::Return(_)) || suites(stmt).into_iter().flatten().any(returns)
}

/// Names to which a length is added.
#[derive(Default)]
struct Counters(BTreeSet<String>);

impl<'a> Visitor<'a> for Counters {
    fn visit_stmt(&mut self, stmt: &'a Stmt) {
        if let Stmt::AugAssign(s) = stmt {
            let is_length = |expr: &Expr| {
                matches!(expr, Expr::Call(call)
                if matches!(&*call.func, Expr::Name(f) if f.id.as_str() == "len"))
            };
            if any_expr(&s.value, is_length) {
                self.0.extend(dotted(&s.target));
            }
        }
        walk_stmt(self, stmt);
    }
}
