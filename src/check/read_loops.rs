//! `stalled-read-loop`: loops that never end once their input is exhausted.
//!
//! Each `while` loop is run symbolically in the state where its stream has reached the
//! end: reads return an empty value, or the same last bytes when the loop first seeks
//! back from the end. Every value that cannot change between iterations has an identity,
//! so a loop whose state repeats after an iteration without leaving can never end.
//!
//! Anything the interpreter does not understand (an unknown call, a nested loop that
//! runs, a condition that other code may change) makes the loop unknown, not reported.
use super::source::{Module, Sources, dotted, suites};
use super::{CheckSeverity, Finding};
use crate::graph::ProgramIndex;
use rayon::prelude::*;
use ruff_python_ast::visitor::{Visitor, walk_expr, walk_stmt};
use ruff_python_ast::{
    BoolOp, CmpOp, ElifElseClause, ExceptHandler, Expr, ExprCall, Number, Operator, Stmt, StmtTry,
    StmtWhile, UnaryOp,
};
use std::collections::{BTreeMap, BTreeSet};
use xxhash_rust::xxh3::xxh3_64;

const CHECK: &str = "stalled-read-loop";

pub(super) fn check(
    index: &ProgramIndex,
    severity: CheckSeverity,
) -> (Vec<Finding>, BTreeMap<String, String>) {
    let sources = Sources::load(index, |text| {
        text.contains("while") && (text.contains("read") || text.contains("recv"))
    });
    let findings = sources
        .modules
        .par_iter()
        .flat_map_iter(|module| {
            let mut scan = Scan {
                module,
                severity,
                constants: constants(&module.body),
                findings: Vec::new(),
            };
            scan.body(&module.body, &module.name, false);
            scan.findings
        })
        .collect();
    (findings, sources.unavailable)
}

struct Scan<'a> {
    module: &'a Module,
    severity: CheckSeverity,
    constants: BTreeMap<String, Value>,
    findings: Vec<Finding>,
}

impl Scan<'_> {
    /// `ends_by_raising`: an enclosing `try` handles an exception that signals the end
    /// of input, so the streams read there do not return empty values.
    fn body(&mut self, body: &[Stmt], scope: &str, ends_by_raising: bool) {
        for stmt in body {
            match stmt {
                Stmt::FunctionDef(def) => {
                    self.body(&def.body, &format!("{scope}.{}", def.name.id), false);
                }
                Stmt::ClassDef(def) => {
                    self.body(&def.body, &format!("{scope}.{}", def.name.id), false);
                }
                _ => {
                    if let Stmt::While(stmt) = stmt {
                        if !ends_by_raising {
                            self.report(stmt, scope);
                        }
                    }
                    let raising =
                        ends_by_raising || matches!(stmt, Stmt::Try(s) if handles_end_of_input(s));
                    for suite in suites(stmt) {
                        self.body(suite, scope, raising);
                    }
                }
            }
        }
    }

    fn report(&mut self, stmt: &StmtWhile, scope: &str) {
        let Some(stall) = Loop::new(stmt, &self.constants).stalls(stmt) else {
            return;
        };
        let read = &stall.read;
        let (kind, message) = if stall.rereads {
            (
                "seek_reread",
                format!(
                    "Near the end of the input, `{read}` returns the same short data after every backward seek, and nothing in this loop then exits or changes its condition; the loop never ends. Check the length of the data read."
                ),
            )
        } else {
            (
                "eof_ignored",
                format!(
                    "At the end of the input, `{read}` returns an empty value without waiting, and nothing in this loop then exits or changes its condition; the loop never ends. Leave the loop when the read returns nothing."
                ),
            )
        };
        let (line, column) = self.module.position(stmt);
        self.findings.push(Finding::new(
            CHECK,
            kind,
            self.severity,
            self.module.file.clone(),
            line,
            column,
            scope,
            vec![scope.to_string(), stall.read],
            message,
            None,
        ));
    }
}

/// Module-level names bound once in the module, to a literal.
fn constants(body: &[Stmt]) -> BTreeMap<String, Value> {
    let mut bindings = Changes::default();
    bindings.visit_body(body);
    let mut constants = BTreeMap::new();
    for stmt in body {
        let (target, value) = match stmt {
            Stmt::Assign(s) if s.targets.len() == 1 => (&s.targets[0], &*s.value),
            Stmt::AnnAssign(s) => match &s.value {
                Some(value) => (&*s.target, &**value),
                None => continue,
            },
            _ => continue,
        };
        if let (Expr::Name(name), Some(value)) = (target, literal(value)) {
            if bindings.0.get(name.id.as_str()) == Some(&1) {
                constants.insert(name.id.to_string(), value);
            }
        }
    }
    constants
}

fn literal(expr: &Expr) -> Option<Value> {
    Some(match expr {
        Expr::NoneLiteral(_) => Value::None,
        Expr::BooleanLiteral(literal) => Value::Bool(literal.value),
        Expr::StringLiteral(literal) => match literal.value.to_str() {
            "" => Value::Empty,
            text => Value::Text(xxh3_64(text.as_bytes())),
        },
        Expr::BytesLiteral(literal) => {
            let bytes: Vec<u8> = literal.value.bytes().collect();
            if bytes.is_empty() {
                Value::Empty
            } else {
                Value::Text(xxh3_64(&bytes))
            }
        }
        Expr::NumberLiteral(literal) => match &literal.value {
            Number::Int(int) => match int.as_i64() {
                Some(value) => Value::Int(value),
                None => Value::Fixed(xxh3_64(int.to_string().as_bytes())),
            },
            Number::Float(value) => Value::Fixed(identity("float", &[value.to_bits()])),
            Number::Complex { real, imag } => {
                Value::Fixed(identity("complex", &[real.to_bits(), imag.to_bits()]))
            }
        },
        _ => return None,
    })
}

/// Whether a handler of this `try` names an exception that streams raise at the end of
/// input instead of returning an empty value.
fn handles_end_of_input(stmt: &StmtTry) -> bool {
    stmt.handlers.iter().any(|handler| {
        let ExceptHandler::ExceptHandler(handler) = handler;
        exception_names(handler.type_.as_deref())
            .unwrap_or_default()
            .iter()
            .any(|name| {
                ["EOF", "Incomplete", "ZeroReturn", "SSL", "EndOfStream"]
                    .iter()
                    .any(|part| name.contains(part))
            })
    })
}

/// Last name segments of the exceptions a handler catches; `None` if it catches all or
/// is not a plain name or tuple of names.
fn exception_names(caught: Option<&Expr>) -> Option<Vec<String>> {
    let each = |expr: &Expr| dotted(expr);
    match caught? {
        Expr::Tuple(tuple) => tuple.elts.iter().map(each).collect(),
        expr => each(expr).map(|name| vec![name]),
    }
}

/// A value at the end of input. Equal values are equal in every later iteration,
/// except `Varying`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Value {
    /// `b""` or `""`.
    Empty,
    /// A nonempty string or bytes literal.
    Text(u64),
    Int(i64),
    Bool(bool),
    None,
    /// The last bytes of the stream, read after seeking back `len` from the end.
    Tail {
        len: i64,
        id: u64,
    },
    NoItems,
    /// `[""]`, from splitting an empty string at a separator.
    OneEmptyItem,
    /// A fixed list to which only empty values were appended.
    Padded(u64),
    /// An unknown value that is the same in every iteration.
    Fixed(u64),
    Varying,
}

/// Flipped in the identity of a condition to obtain that of its opposite.
const NEGATED: u64 = 1 << 63;

fn identity(kind: &str, parts: &[u64]) -> u64 {
    let mut bytes = Vec::with_capacity(kind.len() + parts.len() * 8);
    bytes.extend_from_slice(kind.as_bytes());
    for part in parts {
        bytes.extend_from_slice(&part.to_le_bytes());
    }
    xxh3_64(&bytes)
}

impl Value {
    fn id(self) -> Option<u64> {
        Some(match self {
            Self::Empty => identity("empty", &[]),
            Self::Text(id) => identity("text", &[id]),
            // Identity hashes the full bit pattern, including the sign bit.
            Self::Int(value) => identity("int", &[value.cast_unsigned()]),
            Self::Bool(value) => identity("bool", &[u64::from(value)]),
            Self::None => identity("none", &[]),
            Self::Tail { len, id } => identity("tail", &[len.cast_unsigned(), id]),
            Self::NoItems => identity("no items", &[]),
            Self::OneEmptyItem => identity("one empty item", &[]),
            // Joining a list yields the same text whether or not it has empty items.
            Self::Padded(id) | Self::Fixed(id) => id,
            Self::Varying => return None,
        })
    }

    /// An unknown but fixed result computed from `parts`.
    fn derived(kind: &str, parts: &[Self]) -> Self {
        let ids: Option<Vec<u64>> = parts.iter().map(|part| part.id()).collect();
        match ids {
            Some(ids) if !parts.iter().any(|part| matches!(part, Self::Padded(_))) => {
                Self::Fixed(identity(kind, &ids))
            }
            _ => Self::Varying,
        }
    }

    /// The opposite of a condition. Negating twice gives the original value.
    fn negated(self) -> Self {
        match (self.truth(), self) {
            (Some(truth), _) => Self::Bool(!truth),
            (None, Self::Fixed(id)) => Self::Fixed(id ^ NEGATED),
            (None, _) => Self::Varying,
        }
    }

    /// Data read from the stream.
    fn is_input(self) -> bool {
        matches!(self, Self::Empty | Self::Tail { .. })
    }

    /// Whether the value can be compared with text.
    fn is_text(self) -> bool {
        self.is_input() || matches!(self, Self::Text(_) | Self::Fixed(_) | Self::Varying)
    }

    fn truth(self) -> Option<bool> {
        match self {
            Self::Empty | Self::None | Self::NoItems => Some(false),
            Self::Text(_) | Self::Tail { .. } | Self::OneEmptyItem | Self::Padded(_) => Some(true),
            Self::Int(value) => Some(value != 0),
            Self::Bool(value) => Some(value),
            Self::Fixed(_) | Self::Varying => None,
        }
    }
}

/// Why an expression has no value.
enum Halt {
    /// The interpreter cannot tell what happens.
    Unknown,
    /// Evaluation raises an exception that these handler names catch.
    Raises(&'static [&'static str]),
}

const VALUE_ERROR: Halt = Halt::Raises(&["ValueError"]);
const TYPE_ERROR: Halt = Halt::Raises(&["TypeError"]);
const INDEX_ERROR: Halt = Halt::Raises(&["IndexError", "LookupError"]);
const STRUCT_ERROR: Halt = Halt::Raises(&["error"]);
const JSON_ERROR: Halt = Halt::Raises(&["ValueError", "JSONDecodeError"]);

/// Where control goes after a statement.
enum Flow {
    Next,
    Continue,
    /// `break`, `return`, or an explicit `raise`.
    Leave,
    ExplicitRaise,
    Raises(&'static [&'static str]),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct State {
    names: BTreeMap<String, Value>,
    /// Bytes between the position of a stream and its end.
    before_end: BTreeMap<String, i64>,
}

struct Stall {
    read: String,
    rereads: bool,
}

struct Loop {
    state: State,
    /// Names the loop assigns or fills. A condition on nothing else is left to code
    /// outside the loop, such as a stop flag.
    changed: BTreeSet<String>,
    /// Outcomes chosen for conditions on fixed values.
    assumed: BTreeMap<u64, bool>,
    /// Outcomes that follow from sizes being positive.
    expected: BTreeMap<u64, bool>,
    entering: bool,
    /// The reads made in the current iteration.
    read: Option<String>,
    rereads: bool,
}

impl Loop {
    fn new(stmt: &StmtWhile, constants: &BTreeMap<String, Value>) -> Self {
        let mut changes = Changes::default();
        changes.visit_expr(&stmt.test);
        changes.visit_body(&stmt.body);
        let mut used = Names::default();
        used.visit_stmt(&Stmt::While(stmt.clone()));
        let used = constants.iter().filter(|(name, _)| used.0.contains(*name));
        Self {
            state: State {
                names: used.map(|(name, value)| (name.clone(), *value)).collect(),
                before_end: BTreeMap::new(),
            },
            changed: changes.0.into_keys().collect(),
            assumed: BTreeMap::new(),
            expected: BTreeMap::new(),
            entering: false,
            read: None,
            rereads: false,
        }
    }

    /// The read that stalls the loop, if the loop reaches a repeating state.
    fn stalls(mut self, stmt: &StmtWhile) -> Option<Stall> {
        // The loop is running, so its condition held for the values it started with.
        self.entering = true;
        if !self.decide(&stmt.test, true).ok()? {
            return None;
        }
        self.entering = false;
        // Copying a value through every variable takes one iteration per variable. What
        // still changes after that never settles and stays unknown.
        let mut unsettled = 0;
        let mut varying = BTreeSet::new();
        loop {
            let before = self.state.clone();
            self.read = None;
            self.rereads = false;
            match self.body(&stmt.body).ok()? {
                Flow::Next | Flow::Continue => {}
                Flow::Leave | Flow::ExplicitRaise | Flow::Raises(_) => return None,
            }
            for name in &varying {
                self.state.names.insert(String::clone(name), Value::Varying);
            }
            if !self.decide(&stmt.test, true).ok()? {
                return None;
            }
            if self.state == before {
                let rereads = self.rereads;
                return self.read.map(|read| Stall { read, rereads });
            }
            unsettled += 1;
            if unsettled > self.changed.len() {
                if self.state.before_end != before.before_end {
                    return None;
                }
                for (name, value) in &mut self.state.names {
                    if before.names.get(name) != Some(value) {
                        *value = Value::Varying;
                        varying.insert(name.clone());
                    }
                }
            }
        }
    }

    fn body(&mut self, body: &[Stmt]) -> Result<Flow, Halt> {
        for stmt in body {
            let flow = match self.stmt(stmt) {
                Err(Halt::Raises(names)) => Flow::Raises(names),
                flow => flow?,
            };
            if !matches!(flow, Flow::Next) {
                return Ok(flow);
            }
        }
        Ok(Flow::Next)
    }

    fn stmt(&mut self, stmt: &Stmt) -> Result<Flow, Halt> {
        match stmt {
            Stmt::Break(_) => return Ok(Flow::Leave),
            Stmt::Return(s) => {
                if let Some(value) = &s.value {
                    if let Err(raised @ Halt::Raises(_)) = self.eval(value) {
                        return Err(raised);
                    }
                }
                return Ok(Flow::Leave);
            }
            Stmt::Raise(_) => return Ok(Flow::ExplicitRaise),
            Stmt::Continue(_) => return Ok(Flow::Continue),
            Stmt::Pass(_)
            | Stmt::Import(_)
            | Stmt::ImportFrom(_)
            | Stmt::Global(_)
            | Stmt::Nonlocal(_) => {}
            Stmt::Expr(s) => {
                self.eval(&s.value)?;
            }
            Stmt::Assign(s) => {
                let value = self.eval(&s.value)?;
                for target in &s.targets {
                    self.assign(target, value)?;
                }
            }
            Stmt::AnnAssign(s) => {
                if let Some(value) = &s.value {
                    let value = self.eval(value)?;
                    self.assign(&s.target, value)?;
                }
            }
            Stmt::AugAssign(s) => {
                let old = self.eval(&s.target)?;
                let new = self.eval(&s.value)?;
                self.assign(&s.target, binary(s.op, old, new))?;
            }
            Stmt::Assert(s) => {
                if !self.decide(&s.test, true)? {
                    return Ok(Flow::Raises(&["AssertionError"]));
                }
            }
            Stmt::If(s) => return self.branch(&s.test, &s.body, &s.elif_else_clauses),
            Stmt::With(s) => {
                for item in &s.items {
                    self.eval(&item.context_expr)?;
                    if let Some(target) = &item.optional_vars {
                        self.assign(target, Value::Varying)?;
                    }
                }
                return self.body(&s.body);
            }
            Stmt::Try(s) => return self.try_stmt(s),
            Stmt::For(s) => {
                return match self.eval(&s.iter)? {
                    Value::Empty | Value::NoItems => self.body(&s.orelse),
                    _ => Err(Halt::Unknown),
                };
            }
            Stmt::While(s) => {
                let test = self.eval(&s.test)?;
                return match test.truth() {
                    Some(false) => self.body(&s.orelse),
                    _ => Err(Halt::Unknown),
                };
            }
            _ => return Err(Halt::Unknown),
        }
        Ok(Flow::Next)
    }

    fn branch(
        &mut self,
        test: &Expr,
        body: &[Stmt],
        rest: &[ElifElseClause],
    ) -> Result<Flow, Halt> {
        let leaves = jumps(body);
        let others = rest.iter().map(|clause| jumps(&clause.body)).max();
        let others = others.unwrap_or(Jumps::Nowhere);
        let taken = if leaves == Jumps::Nowhere && others == Jumps::Nowhere {
            match self.eval(test)?.truth() {
                Some(known) => known,
                None => {
                    let start = self.state.clone();
                    let first = self.body(body)?;
                    let after_first = std::mem::replace(&mut self.state, start);
                    let second = self.rest(rest)?;
                    if !matches!((first, second), (Flow::Next, Flow::Next)) {
                        return Err(Halt::Unknown);
                    }
                    self.join(after_first);
                    return Ok(Flow::Next);
                }
            }
        } else {
            // Prefer the branch that stays in the loop.
            self.decide(test, leaves < others)?
        };
        if taken {
            self.body(body)
        } else {
            self.rest(rest)
        }
    }

    fn rest(&mut self, rest: &[ElifElseClause]) -> Result<Flow, Halt> {
        match rest {
            [] => Ok(Flow::Next),
            [clause, rest @ ..] => match &clause.test {
                Some(test) => self.branch(test, &clause.body, rest),
                None => self.body(&clause.body),
            },
        }
    }

    /// Merge the state after another branch into the current one.
    fn join(&mut self, other: State) {
        let names: BTreeSet<String> = self
            .state
            .names
            .keys()
            .chain(other.names.keys())
            .cloned()
            .collect();
        let mine = std::mem::replace(&mut self.state, other);
        let theirs = self.state.clone();
        for name in names {
            let value = lookup(&mine, &name);
            if value != lookup(&theirs, &name) {
                self.state.names.insert(name, Value::Varying);
            }
        }
        for (stream, before) in &mine.before_end {
            if theirs.before_end.get(stream) != Some(before) {
                self.state.before_end.insert(stream.clone(), -1);
            }
        }
    }

    fn try_stmt(&mut self, stmt: &StmtTry) -> Result<Flow, Halt> {
        if handles_end_of_input(stmt) {
            return Err(Halt::Unknown);
        }
        let mut flow = self.body(&stmt.body)?;
        match flow {
            Flow::Next => flow = self.body(&stmt.orelse)?,
            Flow::ExplicitRaise if !stmt.handlers.is_empty() => return Err(Halt::Unknown),
            Flow::Raises(raised) => {
                for ExceptHandler::ExceptHandler(handler) in &stmt.handlers {
                    let catches = match (&handler.type_, exception_names(handler.type_.as_deref()))
                    {
                        (None, _) => true,
                        (Some(_), None) => return Err(Halt::Unknown),
                        (Some(_), Some(names)) => names.iter().any(|name| {
                            let last = name.rsplit('.').next().unwrap_or(name);
                            matches!(last, "Exception" | "BaseException") || raised.contains(&last)
                        }),
                    };
                    if catches {
                        flow = self.body(&handler.body)?;
                        break;
                    }
                }
            }
            _ => {}
        }
        match self.body(&stmt.finalbody)? {
            Flow::Next => Ok(flow),
            overriding => Ok(overriding),
        }
    }

    fn assign(&mut self, target: &Expr, value: Value) -> Result<(), Halt> {
        match target {
            Expr::Name(_) | Expr::Attribute(_) => {
                let Some(name) = dotted(target) else {
                    return Err(Halt::Unknown);
                };
                self.set(&name, value);
            }
            Expr::Tuple(tuple) => self.unpack(&tuple.elts, value)?,
            Expr::List(list) => self.unpack(&list.elts, value)?,
            Expr::Starred(starred) => self.assign(&starred.value, Value::Varying)?,
            Expr::Subscript(subscript) => {
                self.eval(&subscript.value)?;
                if !subscript.slice.is_slice_expr()
                    && self.eval(&subscript.slice)? == Value::Varying
                {
                    return Err(Halt::Unknown);
                }
                let mut base = &*subscript.value;
                while let Expr::Subscript(inner) = base {
                    base = &inner.value;
                }
                let Some(name) = dotted(base) else {
                    return Err(Halt::Unknown);
                };
                self.set(&name, Value::Varying);
            }
            _ => return Err(Halt::Unknown),
        }
        Ok(())
    }

    fn unpack(&mut self, targets: &[Expr], value: Value) -> Result<(), Halt> {
        let required = targets
            .iter()
            .filter(|target| !target.is_starred_expr())
            .count();
        let items = match value {
            Value::Empty | Value::NoItems => Some(0),
            Value::OneEmptyItem => Some(1),
            _ => None,
        };
        if items.is_some_and(|items| items < required) {
            return Err(VALUE_ERROR);
        }
        for target in targets {
            self.assign(target, Value::Varying)?;
        }
        Ok(())
    }

    fn set(&mut self, name: &str, value: Value) {
        let inner = format!("{name}.");
        self.state.names.retain(|key, _| !key.starts_with(&inner));
        self.state.before_end.remove(name);
        self.state.names.insert(name.to_string(), value);
    }

    /// Decide a condition. When it depends on a fixed unknown value, choose the outcome
    /// `stay` that keeps the loop running: such a condition never changes again, so the
    /// loop stalls whenever the input ends while it has that outcome.
    fn decide(&mut self, test: &Expr, stay: bool) -> Result<bool, Halt> {
        match test {
            Expr::UnaryOp(not) if not.op == UnaryOp::Not => {
                return Ok(!self.decide(&not.operand, !stay)?);
            }
            Expr::BoolOp(op) => {
                let decisive = op.op == BoolOp::Or;
                for value in &op.values {
                    if self.decide(value, stay)? == decisive {
                        return Ok(decisive);
                    }
                }
                return Ok(!decisive);
            }
            _ => {}
        }
        let value = self.eval(test)?;
        if let Some(known) = value.truth() {
            return Ok(known);
        }
        let Value::Fixed(id) = value else {
            return Err(Halt::Unknown);
        };
        let known = |outcomes: &BTreeMap<u64, bool>| {
            let opposite = outcomes.get(&(id ^ NEGATED)).map(|outcome| !outcome);
            outcomes.get(&id).copied().or(opposite)
        };
        if let Some(assumed) = known(&self.assumed) {
            return Ok(assumed);
        }
        if !self.entering && known(&self.expected).is_some_and(|likely| likely != stay) {
            return Ok(!stay);
        }
        let mut used = Names::default();
        used.visit_expr(test);
        let depends_on_loop = used.0.iter().any(|name| {
            let ends = name.match_indices('.').map(|(end, _)| end);
            ends.chain([name.len()])
                .any(|end| self.changed.contains(&name[..end]))
        });
        if !depends_on_loop {
            return Err(Halt::Unknown);
        }
        self.assumed.insert(id, stay);
        Ok(stay)
    }

    fn eval_all<'e>(
        &mut self,
        exprs: impl IntoIterator<Item = &'e Expr>,
    ) -> Result<Vec<Value>, Halt> {
        exprs.into_iter().map(|expr| self.eval(expr)).collect()
    }

    fn eval(&mut self, expr: &Expr) -> Result<Value, Halt> {
        if let Some(name) = dotted(expr) {
            return Ok(lookup(&self.state, &name));
        }
        if let Some(value) = literal(expr) {
            return Ok(value);
        }
        Ok(match expr {
            Expr::Await(inner) => self.eval(&inner.value)?,
            Expr::Named(named) => {
                let value = self.eval(&named.value)?;
                self.assign(&named.target, value)?;
                value
            }
            Expr::Attribute(attr) => {
                let base = self.eval(&attr.value)?;
                Value::derived(&attr.attr.id, &[base])
            }
            Expr::BinOp(op) => {
                let left = self.eval(&op.left)?;
                let right = self.eval(&op.right)?;
                binary(op.op, left, right)
            }
            Expr::UnaryOp(op) => {
                let value = self.eval(&op.operand)?;
                match (op.op, value) {
                    (UnaryOp::Not, _) => value.negated(),
                    (UnaryOp::USub, Value::Int(value)) => {
                        value.checked_neg().map_or(Value::Varying, Value::Int)
                    }
                    (op, _) => Value::derived(op.as_str(), &[value]),
                }
            }
            Expr::BoolOp(op) => {
                let decisive = op.op == BoolOp::Or;
                let mut value = Value::Bool(!decisive);
                for (position, operand) in op.values.iter().enumerate() {
                    value = self.eval(operand)?;
                    match value.truth() {
                        Some(truth) if truth == decisive => break,
                        Some(_) => {}
                        None => {
                            let mut values = vec![value];
                            for later in &op.values[position + 1..] {
                                values.push(self.eval_if_reached(later)?);
                            }
                            value = Value::derived(op.op.as_str(), &values);
                            break;
                        }
                    }
                }
                value
            }
            Expr::If(s) => match self.eval(&s.test)?.truth() {
                Some(true) => self.eval(&s.body)?,
                Some(false) => self.eval(&s.orelse)?,
                None => {
                    self.eval_if_reached(&s.body)?;
                    self.eval_if_reached(&s.orelse)?;
                    Value::Varying
                }
            },
            Expr::Compare(s) => self.compare(&s.ops, &s.operands)?,
            Expr::Subscript(s) => self.subscript(&s.value, &s.slice)?,
            Expr::Call(call) => self.call(call)?,
            Expr::List(list) if list.elts.is_empty() => Value::NoItems,
            Expr::Lambda(_) => Value::Varying,
            Expr::Tuple(_) | Expr::List(_) | Expr::Set(_) | Expr::Dict(_) | Expr::FString(_) => {
                let mut children = Children::default();
                walk_expr(&mut children, expr);
                self.eval_all(children.0)?;
                Value::Varying
            }
            _ => return Err(Halt::Unknown),
        })
    }

    /// Evaluate an operand that an unknown condition may skip.
    fn eval_if_reached(&mut self, expr: &Expr) -> Result<Value, Halt> {
        let before = self.state.clone();
        match self.eval(expr) {
            Ok(value) if self.state == before => Ok(value),
            _ => Err(Halt::Unknown),
        }
    }

    fn compare(&mut self, ops: &[CmpOp], operands: &[Expr]) -> Result<Value, Halt> {
        let ([op], [left_expr, right_expr]) = (ops, operands) else {
            let values = self.eval_all(operands)?;
            return Ok(if values.contains(&Value::Empty) {
                Value::Varying
            } else {
                Value::derived("chain", &values)
            });
        };
        let left = self.eval(left_expr)?;
        if matches!(op, CmpOp::In | CmpOp::NotIn) {
            let found = match (left, literal_items(right_expr)) {
                (Value::Empty, Some(items)) => {
                    let items = self.eval_all(items)?;
                    match items.contains(&Value::Empty) {
                        false if items.iter().any(|item| item.truth().is_none()) => None,
                        found => Some(found),
                    }
                }
                _ => {
                    let right = self.eval(right_expr)?;
                    match (left, right) {
                        (Value::Varying, _) | (_, Value::Varying) => None,
                        (Value::Empty, Value::Empty | Value::Text(_)) => Some(true),
                        // A marker searched for is not empty.
                        (Value::Text(_) | Value::Fixed(_), Value::Empty) => Some(false),
                        (_, Value::NoItems) => Some(false),
                        (Value::Empty, _) => None,
                        _ => {
                            let value = Value::derived("in", &[left, right]);
                            return Ok(match op {
                                CmpOp::In => value,
                                _ => value.negated(),
                            });
                        }
                    }
                }
            };
            return Ok(match found {
                Some(found) => Value::Bool(found == (*op == CmpOp::In)),
                None => Value::Varying,
            });
        }
        let right = self.eval(right_expr)?;
        let by_order = |ordering: std::cmp::Ordering| match op {
            CmpOp::Eq | CmpOp::Is => ordering.is_eq(),
            CmpOp::NotEq | CmpOp::IsNot => ordering.is_ne(),
            CmpOp::Lt => ordering.is_lt(),
            CmpOp::LtE => ordering.is_le(),
            CmpOp::Gt => ordering.is_gt(),
            _ => ordering.is_ge(),
        };
        let is_size = |value, expr: &Expr| match value {
            Value::Int(0) => true,
            Value::Int(size) => size > 0 && !expr.is_number_literal_expr(),
            _ => false,
        };
        Ok(match (left, right) {
            (Value::Varying, _) | (_, Value::Varying) => Value::Varying,
            (Value::Int(a), Value::Int(b)) => Value::Bool(by_order(a.cmp(&b))),
            _ if left == right => Value::Bool(by_order(std::cmp::Ordering::Equal)),
            (Value::Empty, Value::Text(_) | Value::Tail { .. }) => {
                Value::Bool(by_order(std::cmp::Ordering::Less))
            }
            (Value::Text(_) | Value::Tail { .. }, Value::Empty) => {
                Value::Bool(by_order(std::cmp::Ordering::Greater))
            }
            (Value::Empty, Value::Fixed(_)) | (Value::Fixed(_), Value::Empty) => Value::Varying,
            // The reader is not a byte stream, or reports its end in another way.
            _ if left.is_input() && !right.is_text() || right.is_input() && !left.is_text() => {
                return Err(Halt::Unknown);
            }
            _ => {
                // Equivalent comparisons, such as `a < b` and `b > a`, get the same identity.
                let is_equality = matches!(op, CmpOp::Eq | CmpOp::Is | CmpOp::NotEq | CmpOp::IsNot);
                let reversed = match op {
                    CmpOp::Lt | CmpOp::GtE => false,
                    CmpOp::Gt | CmpOp::LtE => true,
                    _ => left.id() > right.id(),
                };
                let negated = matches!(op, CmpOp::NotEq | CmpOp::IsNot | CmpOp::GtE | CmpOp::LtE);
                let operands = if reversed {
                    [right, left]
                } else {
                    [left, right]
                };
                let kind = if is_equality { "==" } else { "<" };
                let value = Value::derived(kind, &operands);
                let value = if negated { value.negated() } else { value };
                if let Value::Fixed(id) = value {
                    // A size compared with the length of a short read is larger.
                    if is_size(left, left_expr) {
                        self.expected.insert(id, by_order(std::cmp::Ordering::Less));
                    } else if is_size(right, right_expr) {
                        self.expected
                            .insert(id, by_order(std::cmp::Ordering::Greater));
                    }
                }
                value
            }
        })
    }

    fn subscript(&mut self, base: &Expr, index: &Expr) -> Result<Value, Halt> {
        let value = self.eval(base)?;
        if let Expr::Slice(slice) = index {
            let mut bounds = Vec::with_capacity(3);
            for bound in [&slice.lower, &slice.upper, &slice.step] {
                bounds.push(match bound {
                    Some(bound) => self.eval(bound)?,
                    None => Value::None,
                });
            }
            return Ok(match (value, bounds.as_slice()) {
                (Value::Empty | Value::NoItems, _) => value,
                (_, [Value::None | Value::Int(0), Value::None, Value::None]) => value,
                (_, [lower, upper, step]) => {
                    Value::derived("slice", &[value, *lower, *upper, *step])
                }
                _ => Value::Varying,
            });
        }
        let index = self.eval(index)?;
        Ok(match (value, index) {
            (Value::Empty | Value::NoItems, _) => return Err(INDEX_ERROR),
            (Value::Tail { len, .. }, Value::Int(at)) if at >= len || at < -len => {
                return Err(INDEX_ERROR);
            }
            // The index or the length may change until the access fails.
            (Value::Varying, _) | (_, Value::Varying) => return Err(Halt::Unknown),
            (Value::OneEmptyItem, Value::Int(0 | -1)) => Value::Empty,
            (Value::OneEmptyItem, Value::Int(_)) => return Err(INDEX_ERROR),
            (_, Value::Empty) => Value::Varying,
            _ => Value::derived("item", &[value, index]),
        })
    }

    fn call(&mut self, call: &ExprCall) -> Result<Value, Halt> {
        let arguments = &call.arguments;
        if arguments.args.iter().any(|arg| arg.is_starred_expr()) {
            return Err(Halt::Unknown);
        }
        match &*call.func {
            Expr::Name(function) => {
                let args = self.eval_all(&arguments.args)?;
                self.eval_all(arguments.keywords.iter().map(|keyword| &keyword.value))?;
                if !arguments.keywords.is_empty() && !matches!(&*function.id, "print" | "int") {
                    return Err(Halt::Unknown);
                }
                function_call(&function.id, &args)
            }
            Expr::Attribute(attr) => {
                let method = attr.attr.as_str();
                let receiver = dotted(&attr.value);
                if method == "wait_for" {
                    return match arguments.args.first() {
                        Some(awaited) => self.eval(awaited),
                        None => Err(Halt::Unknown),
                    };
                }
                if let Some(receiver) = receiver.as_deref().filter(|_| READS.contains(&method)) {
                    return self.read(receiver, method, call);
                }
                let args = self.eval_all(&arguments.args)?;
                self.eval_all(arguments.keywords.iter().map(|keyword| &keyword.value))?;
                if method.ends_with("split") && !arguments.keywords.is_empty() {
                    return Err(Halt::Unknown);
                }
                if let Some(receiver) = &receiver {
                    // Positions after a seek are known only relative to the end.
                    if method == "tell" && self.state.before_end.contains_key(receiver) {
                        return Ok(Value::Varying);
                    }
                    if method == "seek" {
                        return self.seek(receiver, &arguments.args, &args);
                    }
                    if let Some(result) = module_call(receiver, method, &args) {
                        return result;
                    }
                }
                let base = self.eval(&attr.value)?;
                self.method(receiver.as_deref(), base, method, &args)
            }
            _ => Err(Halt::Unknown),
        }
    }

    fn read(&mut self, stream: &str, method: &str, call: &ExprCall) -> Result<Value, Halt> {
        let mut size = None;
        let mut exprs = Vec::with_capacity(2);
        for (position, argument) in call.arguments.args.iter().enumerate() {
            if position == 0 {
                size = Some(self.eval(argument)?);
            }
            exprs.push(argument);
        }
        for keyword in &call.arguments.keywords {
            match keyword.arg.as_ref().map(|name| name.as_str()) {
                Some("size" | "n" | "bufsize" | "nbytes") if size.is_none() => {
                    size = Some(self.eval(&keyword.value)?);
                }
                Some("flags") => {}
                // Other parameters belong to a wrapper that may raise at the end.
                _ => return Err(Halt::Unknown),
            }
            exprs.push(&keyword.value);
        }
        // `recv()` without a size belongs to message queues and pipes that raise at the
        // end, and `read()` without a size to any object that has a value.
        let sized = matches!(method, "readline" | "read1") || stream.ends_with("stdin");
        let is_file_name = matches!(size, Some(Value::Text(_)));
        let own_method = matches!(stream, "self" | "cls");
        if (size.is_none() && !sized)
            || exprs.len() > 2
            || is_file_name
            || own_method
            || !is_stream_name(stream)
        {
            return Err(Halt::Unknown);
        }
        let mut names = Names::default();
        for expr in exprs {
            names.visit_expr(expr);
        }
        if names.0.iter().any(|name| {
            ["NOBLOCK", "DONTWAIT"]
                .iter()
                .any(|flag| name.ends_with(flag))
        }) {
            return Err(Halt::Unknown);
        }
        self.read
            .get_or_insert_with(|| format!("{stream}.{method}"));
        let before_end = self.state.before_end.get(stream).copied().unwrap_or(0);
        if before_end == 0 {
            return Ok(match method {
                "readinto" | "recv_into" => Value::Int(0),
                _ => Value::Empty,
            });
        }
        let (true, Some(Value::Int(size))) = (method == "read", size) else {
            return Err(Halt::Unknown);
        };
        if before_end < 0 || size <= 0 {
            return Err(Halt::Unknown);
        }
        self.rereads = true;
        let len = before_end.min(size);
        self.state
            .before_end
            .insert(stream.to_string(), before_end - len);
        let id = identity(stream, &[before_end.cast_unsigned()]);
        Ok(Value::Tail { len, id })
    }

    fn seek(&mut self, stream: &str, exprs: &[Expr], args: &[Value]) -> Result<Value, Halt> {
        let (&[Value::Int(offset), whence], [_, whence_expr]) = (args, exprs) else {
            return Err(Halt::Unknown);
        };
        let from_here = whence == Value::Int(1)
            || dotted(whence_expr).is_some_and(|name| name.ends_with("SEEK_CUR"));
        let before = self.state.before_end.get(stream).copied().unwrap_or(0);
        if !from_here || before < 0 {
            return Err(Halt::Unknown);
        }
        let Some(before) = before.checked_sub(offset).filter(|&before| before >= 0) else {
            return Err(Halt::Unknown);
        };
        self.state.before_end.insert(stream.to_string(), before);
        Ok(Value::Varying)
    }

    fn method(
        &mut self,
        receiver: Option<&str>,
        base: Value,
        method: &str,
        args: &[Value],
    ) -> Result<Value, Halt> {
        match method {
            "debug" | "info" | "warning" | "warn" | "error" | "exception" | "critical" | "log"
            | "flush" => return Ok(Value::Varying),
            "append" | "extend" | "write" | "update" | "writelines" => {
                let Some(receiver) = receiver.filter(|name| !matches!(*name, "self" | "cls"))
                else {
                    return Err(Halt::Unknown);
                };
                let adds_nothing = matches!(args, [Value::Empty | Value::NoItems]);
                let new = match (method, base) {
                    ("append", Value::Fixed(id) | Value::Padded(id)) if adds_nothing => {
                        Value::Padded(id)
                    }
                    ("append", _) => Value::Varying,
                    _ if adds_nothing => return Ok(Value::Varying),
                    _ => Value::Varying,
                };
                self.state.names.insert(receiver.to_string(), new);
                return Ok(Value::Varying);
            }
            // Sending nothing succeeds even if the peer has gone; sending data does not.
            "send" | "sendall" if matches!(args, [Value::Empty]) => return Ok(Value::Varying),
            _ => {}
        }
        match base {
            Value::Empty => empty_text_method(method, args),
            _ if method == "join" => Ok(match (base, args) {
                (Value::Empty, [Value::Padded(id) | Value::Fixed(id)]) => {
                    Value::Fixed(identity("join", &[*id]))
                }
                _ => Value::derived("join", &[&[base], args].concat()),
            }),
            _ if PURE_METHODS.contains(&method) => {
                if args.contains(&Value::Empty) {
                    return Ok(Value::Varying);
                }
                Ok(Value::derived(method, &[&[base], args].concat()))
            }
            _ => Err(Halt::Unknown),
        }
    }
}

const READS: &[&str] = &["read", "read1", "readline", "recv", "readinto", "recv_into"];

/// Methods of text, containers, files and patterns that change nothing.
const PURE_METHODS: &[&str] = &[
    "count",
    "decode",
    "encode",
    "endswith",
    "fileno",
    "find",
    "findall",
    "finditer",
    "format",
    "fullmatch",
    "getvalue",
    "group",
    "hex",
    "index",
    "isalnum",
    "isalpha",
    "isdigit",
    "isspace",
    "lower",
    "lstrip",
    "match",
    "partition",
    "replace",
    "rfind",
    "rpartition",
    "rsplit",
    "rstrip",
    "search",
    "split",
    "splitlines",
    "startswith",
    "strip",
    "tell",
    "tobytes",
    "upper",
];

/// Devices whose reads return nothing on a timeout, and objects that are not streams.
fn is_stream_name(name: &str) -> bool {
    const OTHER: &[&str] = &[
        "adc", "bus", "conf", "config", "gpio", "i2c", "modem", "port", "queue", "sensor", "ser",
        "serial", "spi", "tty", "uart",
    ];
    let name = name.to_ascii_lowercase();
    !name.split(['.', '_']).any(|word| OTHER.contains(&word))
}

fn literal_items(expr: &Expr) -> Option<&[Expr]> {
    match expr {
        Expr::Tuple(tuple) => Some(&tuple.elts),
        Expr::List(list) => Some(&list.elts),
        Expr::Set(set) => Some(&set.elts),
        _ => None,
    }
}

fn lookup(state: &State, name: &str) -> Value {
    if let Some(&value) = state.names.get(name) {
        return value;
    }
    let inner = format!("{name}.");
    let varies_inside = state
        .names
        .range(inner.clone()..)
        .take_while(|(key, _)| key.starts_with(&inner))
        .any(|(_, value)| *value == Value::Varying);
    if varies_inside {
        return Value::Varying;
    }
    match name.rsplit_once('.') {
        Some((base, attr)) => Value::derived(attr, &[lookup(state, base)]),
        None => Value::Fixed(xxh3_64(name.as_bytes())),
    }
}

fn binary(op: Operator, left: Value, right: Value) -> Value {
    match (op, left, right) {
        (_, Value::Varying, _) | (_, _, Value::Varying) => Value::Varying,
        (Operator::Add, Value::Empty | Value::Int(0) | Value::NoItems, other)
        | (Operator::Add | Operator::Sub, other, Value::Int(0))
        | (Operator::Add, other, Value::Empty | Value::NoItems) => other,
        (Operator::Add, Value::Int(a), Value::Int(b)) => {
            a.checked_add(b).map_or(Value::Varying, Value::Int)
        }
        (Operator::Sub, Value::Int(a), Value::Int(b)) => {
            a.checked_sub(b).map_or(Value::Varying, Value::Int)
        }
        (Operator::Mult, Value::Int(a), Value::Int(b)) => {
            a.checked_mul(b).map_or(Value::Varying, Value::Int)
        }
        (_, Value::Empty, _) | (_, _, Value::Empty) => Value::Varying,
        _ => Value::derived(op.as_str(), &[left, right]),
    }
}

fn function_call(name: &str, args: &[Value]) -> Result<Value, Halt> {
    Ok(match (name, args) {
        ("len", [Value::Empty | Value::NoItems]) => Value::Int(0),
        ("len", [Value::OneEmptyItem]) => Value::Int(1),
        ("len", [Value::Tail { len, .. }]) => Value::Int(*len),
        ("int" | "float", [Value::Empty, ..]) => return Err(VALUE_ERROR),
        ("ord", [Value::Empty]) => return Err(TYPE_ERROR),
        ("min" | "max", [Value::Empty | Value::NoItems]) => return Err(VALUE_ERROR),
        // A value that changes may become one that cannot be converted.
        ("int" | "float" | "ord" | "chr" | "min" | "max", args)
            if args.contains(&Value::Varying) =>
        {
            return Err(Halt::Unknown);
        }
        ("bool", [value]) => match value.truth() {
            Some(truth) => Value::Bool(truth),
            None => *value,
        },
        ("str" | "bytes" | "bytearray" | "memoryview", [Value::Empty]) => Value::Empty,
        ("bytes" | "bytearray" | "str", []) => Value::Empty,
        ("list" | "tuple", [Value::Empty | Value::NoItems] | []) => Value::NoItems,
        ("print", _) => Value::Varying,
        (
            "len" | "int" | "float" | "ord" | "str" | "bytes" | "bytearray" | "memoryview" | "min"
            | "max" | "abs" | "repr" | "hex" | "chr" | "bin" | "list" | "tuple",
            _,
        ) => Value::derived(name, args),
        _ => return Err(Halt::Unknown),
    })
}

/// Calls to standard library modules whose result at the end of input is known.
fn module_call(module: &str, function: &str, args: &[Value]) -> Option<Result<Value, Halt>> {
    let reads_nothing = args.contains(&Value::Empty);
    Some(match (module, function) {
        ("int", "from_bytes") if reads_nothing => Ok(Value::Int(0)),
        ("int", "from_bytes") | ("struct", "calcsize") => Ok(Value::derived(function, args)),
        ("json", "loads") if reads_nothing => Err(JSON_ERROR),
        ("struct", "unpack" | "unpack_from") if reads_nothing => Err(STRUCT_ERROR),
        ("struct", "unpack" | "unpack_from") if args.contains(&Value::Varying) => {
            Err(Halt::Unknown)
        }
        ("struct", "unpack" | "unpack_from") => Ok(Value::derived(function, args)),
        _ => return None,
    })
}

fn empty_text_method(method: &str, args: &[Value]) -> Result<Value, Halt> {
    let vague = args
        .iter()
        .any(|arg| matches!(arg, Value::Empty | Value::Varying));
    Ok(match (method, args) {
        (
            "strip" | "lstrip" | "rstrip" | "decode" | "encode" | "lower" | "upper" | "hex"
            | "tobytes" | "title" | "casefold",
            _,
        ) => Value::Empty,
        ("replace", _) if !vague => Value::Empty,
        ("startswith" | "endswith", _) => {
            if vague {
                Value::Varying
            } else {
                Value::Bool(false)
            }
        }
        ("isdigit" | "isspace" | "isalpha" | "isalnum" | "isnumeric", []) => Value::Bool(false),
        ("find" | "rfind", _) if !vague => Value::Int(-1),
        ("index" | "rindex", _) if !vague => return Err(VALUE_ERROR),
        ("count", _) if !vague => Value::Int(0),
        ("split" | "rsplit" | "splitlines", []) => Value::NoItems,
        ("split" | "rsplit", [separator, ..]) if *separator != Value::None => Value::OneEmptyItem,
        ("join", [Value::Padded(id) | Value::Fixed(id)]) => Value::Fixed(identity("join", &[*id])),
        ("join", [Value::NoItems | Value::OneEmptyItem]) => Value::Empty,
        ("join" | "format" | "partition" | "rpartition", _) => Value::Varying,
        _ => return Err(Halt::Unknown),
    })
}

/// How control may leave a suite other than by reaching its end.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Jumps {
    Nowhere,
    ToNextIteration,
    Out,
}

fn jumps(body: &[Stmt]) -> Jumps {
    body.iter()
        .map(|stmt| match stmt {
            Stmt::Break(_) | Stmt::Return(_) | Stmt::Raise(_) => Jumps::Out,
            Stmt::Continue(_) => Jumps::ToNextIteration,
            _ => suites(stmt)
                .into_iter()
                .map(jumps)
                .max()
                .unwrap_or(Jumps::Nowhere),
        })
        .max()
        .unwrap_or(Jumps::Nowhere)
}

/// The operands of one expression.
#[derive(Default)]
struct Children<'a>(Vec<&'a Expr>);

impl<'a> Visitor<'a> for Children<'a> {
    fn visit_expr(&mut self, expr: &'a Expr) {
        self.0.push(expr);
    }
}

/// Dotted names an expression reads.
#[derive(Default)]
struct Names(BTreeSet<String>);

impl<'a> Visitor<'a> for Names {
    fn visit_expr(&mut self, expr: &'a Expr) {
        match dotted(expr) {
            Some(name) => {
                self.0.insert(name);
            }
            None => walk_expr(self, expr),
        }
    }
}

/// How often each dotted name is bound, or its object filled.
#[derive(Default)]
struct Changes(BTreeMap<String, usize>);

impl Changes {
    fn target(&mut self, target: &Expr) {
        match target {
            Expr::Tuple(tuple) => tuple.elts.iter().for_each(|elt| self.target(elt)),
            Expr::List(list) => list.elts.iter().for_each(|elt| self.target(elt)),
            Expr::Starred(starred) => self.target(&starred.value),
            Expr::Subscript(subscript) => self.target(&subscript.value),
            _ => {
                if let Some(name) = dotted(target) {
                    *self.0.entry(name).or_default() += 1;
                }
            }
        }
    }
}

impl<'a> Visitor<'a> for Changes {
    fn visit_stmt(&mut self, stmt: &'a Stmt) {
        match stmt {
            Stmt::Assign(s) => s.targets.iter().for_each(|target| self.target(target)),
            Stmt::AugAssign(s) => self.target(&s.target),
            Stmt::AnnAssign(s) => self.target(&s.target),
            Stmt::For(s) => self.target(&s.target),
            Stmt::With(s) => {
                for item in &s.items {
                    if let Some(target) = &item.optional_vars {
                        self.target(target);
                    }
                }
            }
            Stmt::FunctionDef(s) => {
                for parameter in &s.parameters {
                    *self.0.entry(parameter.name().to_string()).or_default() += 1;
                }
            }
            _ => {}
        }
        walk_stmt(self, stmt);
    }

    fn visit_expr(&mut self, expr: &'a Expr) {
        match expr {
            Expr::Named(named) => self.target(&named.target),
            Expr::Call(call) => {
                if let Expr::Attribute(attr) = &*call.func {
                    if matches!(
                        attr.attr.as_str(),
                        "append" | "extend" | "write" | "update" | "writelines"
                    ) {
                        self.target(&attr.value);
                    }
                }
            }
            _ => {}
        }
        walk_expr(self, expr);
    }
}
