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
use ruff_python_ast::{Expr, ExprCall, Operator, Stmt, StmtClassDef, StmtFunctionDef};
use ruff_text_size::{Ranged, TextRange};
use std::collections::{BTreeMap, BTreeSet};

const CHECK: &str = "unbounded-receive-buffer";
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
        if !starts_empty(&family, &buffer.name) || is_limited(&family, method, &buffer) {
            continue;
        }
        let callback = method.name.as_str();
        let name = &buffer.name;
        let (line, column) = module.position(&buffer.at);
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
struct Families<'a> {
    bases: BTreeMap<&'a str, &'a [String]>,
    subclasses: BTreeMap<&'a str, Vec<&'a str>>,
    files: BTreeMap<&'a str, &'a str>,
}

impl<'a> Families<'a> {
    fn new(index: &'a ProgramIndex) -> Self {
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

    /// The class with its transitive bases and subclasses.
    fn of(&self, class: &str) -> BTreeSet<String> {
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
    /// Local variables that hold the attribute's data together with new data.
    aliases: BTreeSet<String>,
    at: TextRange,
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
        mut added, joined, ..
    } = kept;
    for (local, (name, at, stored)) in joined {
        if stored {
            let buffer = added.entry(name).or_insert((at, BTreeSet::new()));
            buffer.1.insert(local);
        }
    }
    let buffers = added.into_iter();
    buffers
        .map(|(name, (at, aliases))| Buffer { name, aliases, at })
        .collect()
}

#[derive(Default)]
struct Kept {
    /// Local variables that hold received data.
    received: BTreeSet<String>,
    added: BTreeMap<String, (TextRange, BTreeSet<String>)>,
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
            self.added.entry(name).or_insert((at, BTreeSet::new()));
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
        }
        _ => false,
    }
}

/// Whether the class assigns an empty buffer to the attribute. Otherwise the attribute may
/// be a file, a transport or a parser.
fn starts_empty(family: &[&StmtClassDef], name: &str) -> bool {
    struct Find<'n>(&'n str, bool);
    impl<'a> Visitor<'a> for Find<'_> {
        fn visit_stmt(&mut self, stmt: &'a Stmt) {
            let (targets, value) = match stmt {
                Stmt::Assign(s) => (&s.targets[..], Some(&*s.value)),
                Stmt::AnnAssign(s) => (std::slice::from_ref(&*s.target), s.value.as_deref()),
                _ => (&[][..], None),
            };
            if value.is_some_and(is_empty_buffer) {
                let is_attribute = |target: &Expr| {
                    dotted(target).is_some_and(|target| {
                        // In the class body the attribute is a plain name.
                        target == self.0 || Some(&*target) == self.0.strip_prefix("self.")
                    })
                };
                self.1 |= targets.iter().any(is_attribute);
            }
            walk_stmt(self, stmt);
        }
    }
    family.iter().any(|class| {
        let mut find = Find(name, false);
        find.visit_body(&class.body);
        find.1
    })
}

/// Whether something may limit the length of the buffer, or the buffer does not outlive the
/// call.
fn is_limited(family: &[&StmtClassDef], callback: &StmtFunctionDef, buffer: &Buffer) -> bool {
    let is_buffer = |name: &str| name == buffer.name;
    let is_len = |call: &ExprCall| matches!(&*call.func, Expr::Name(f) if f.id.as_str() == "len");

    // Anywhere in the class: the length is measured, or a consumer takes items from a queue.
    let measures_or_takes = |expr: &Expr| {
        let Expr::Call(call) = expr else {
            return false;
        };
        match &*call.func {
            Expr::Name(function) if matches!(function.id.as_str(), "len" | "sum") => call
                .arguments
                .args
                .iter()
                .any(|arg| mentions(arg, is_buffer)),
            Expr::Attribute(method) => {
                matches!(
                    method.attr.as_str(),
                    "tell" | "getbuffer" | "popleft" | "pop"
                ) && dotted(&method.value).is_some_and(|name| is_buffer(&name))
            }
            _ => false,
        }
    };
    if family
        .iter()
        .any(|class| any_expr_in(&class.body, measures_or_takes))
    {
        return true;
    }

    // In the same call: the callback pauses reading, closes the connection for some input,
    // or passes on the length of the data.
    let mut together = Vec::new();
    same_call(&callback.body, buffer.at, &mut together);
    let reacts = |expr: &Expr| {
        let Expr::Call(call) = expr else {
            return false;
        };
        let method = call.func.as_attribute_expr();
        let name = method.map_or(String::new(), |method| method.attr.to_ascii_lowercase());
        let stops = [
            "pause",
            "close",
            "abort",
            "disconnect",
            "loseconnection",
            "stopproducing",
        ];
        stops.iter().any(|part| name.contains(part))
            || call.arguments.args.iter().any(|arg| {
                matches!(arg, Expr::Call(inner) if is_len(inner))
                    || is_len(call) && mentions(arg, |name| buffer.aliases.contains(name))
            })
    };
    if any_expr_in(together.iter().copied(), reacts) || together.iter().any(|stmt| raises(stmt)) {
        return true;
    }

    // A count of the received bytes is compared with something.
    let mut counters = Counters::default();
    counters.visit_body(&callback.body);
    let compares_counter = |expr: &Expr| {
        matches!(expr, Expr::Compare(_)) && mentions(expr, |name| counters.0.contains(name))
    };
    if family
        .iter()
        .any(|class| any_expr_in(&class.body, compares_counter))
    {
        return true;
    }

    // The call ends with an empty buffer.
    together.iter().any(|stmt| match stmt {
        Stmt::Assign(s) => {
            is_empty_buffer(&s.value)
                && s.targets
                    .iter()
                    .any(|target| own_attribute(target).is_some_and(|name| is_buffer(&name)))
        }
        Stmt::Expr(s) => matches!(&*s.value, Expr::Call(call)
            if dotted(&call.func).is_some_and(|name| name == format!("{}.clear", buffer.name))),
        Stmt::Delete(s) => s.targets.iter().any(|target| mentions(target, is_buffer)),
        _ => false,
    })
}

/// Whether the statement can raise explicitly. Both frameworks then close the connection.
fn raises(stmt: &Stmt) -> bool {
    matches!(stmt, Stmt::Raise(_)) || suites(stmt).into_iter().flatten().any(raises)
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
