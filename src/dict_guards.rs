//! Key-membership facts for `dict-contract-mismatch`.
//!
//! A condition such as `"k" in d and flag` is reduced to a propositional formula over
//! "key present" literals. Everything else in the condition is unconstrained, so a
//! subscript counts as guarded only when the enclosing conditions entail that its key exists.
use ruff_python_ast::helpers::any_over_expr;
use ruff_python_ast::{BoolOp, CmpOp, Expr, ExprCall, Operator, UnaryOp};
use std::collections::{BTreeMap, BTreeSet};

/// The current binding of each local name. Rebinding a name starts a new version,
/// so facts about its previous value no longer apply.
type Versions = BTreeMap<String, u32>;

/// Search steps allowed per query; an undecided query counts as guarded.
const MAX_STEPS: u32 = 4096;

/// Comparisons allowed inside one equivalence, whose formula doubles with each nesting level.
const MAX_EQUIVALENCE_COMPARISONS: usize = 8;

/// Size above which the merged state of several branches is dropped.
const MAX_JOIN_SIZE: usize = 2048;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Atom {
    var: String,
    version: u32,
    key: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Fact {
    /// The key is present (`true`) or absent (`false`).
    Key(Atom, bool),
    /// The name got another value on this path, so keys of the given version do not matter.
    Rebound(String, u32),
    /// A condition that says nothing about keys.
    Free,
    All(Vec<Fact>),
    Any(Vec<Fact>),
}

impl Fact {
    pub(crate) fn all(parts: impl IntoIterator<Item = Fact>) -> Fact {
        let mut parts: Vec<Fact> = parts.into_iter().filter(|f| *f != Fact::Free).collect();
        match parts.len() {
            0 => Fact::Free,
            1 => parts.remove(0),
            _ => Fact::All(parts),
        }
    }

    pub(crate) fn any(parts: impl IntoIterator<Item = Fact>) -> Fact {
        let mut parts: Vec<Fact> = parts.into_iter().collect();
        if parts.contains(&Fact::Free) {
            return Fact::Free;
        }
        if parts.len() == 1 {
            return parts.remove(0);
        }
        Fact::Any(parts)
    }

    fn size(&self) -> usize {
        match self {
            Fact::All(parts) | Fact::Any(parts) => 1 + parts.iter().map(Fact::size).sum::<usize>(),
            _ => 1,
        }
    }

    fn any_leaf(&self, test: &mut impl FnMut(&Fact) -> bool) -> bool {
        match self {
            Fact::All(parts) | Fact::Any(parts) => parts.iter().any(|p| p.any_leaf(test)),
            leaf => test(leaf),
        }
    }

    fn collect_atoms<'a>(&'a self, atoms: &mut BTreeSet<&'a Atom>) {
        match self {
            Fact::Key(atom, _) => {
                atoms.insert(atom);
            }
            Fact::All(parts) | Fact::Any(parts) => {
                parts.iter().for_each(|p| p.collect_atoms(atoms));
            }
            Fact::Rebound(..) | Fact::Free => {}
        }
    }
}

/// What is known when `test` evaluated to `outcome`.
fn condition(test: &Expr, outcome: bool, versions: &Versions) -> Fact {
    match test {
        Expr::UnaryOp(u) if u.op == UnaryOp::Not => condition(&u.operand, !outcome, versions),
        Expr::BoolOp(b) => {
            let parts = b.values.iter().map(|v| condition(v, outcome, versions));
            if (b.op == BoolOp::And) == outcome {
                Fact::all(parts)
            } else {
                Fact::any(parts)
            }
        }
        Expr::Named(n) => condition(&n.value, outcome, versions),
        Expr::BooleanLiteral(b) if b.value != outcome => Fact::Any(Vec::new()),
        Expr::BinOp(b) if b.op == Operator::BitXor && is_boolean(&b.left) => {
            equivalence(&b.left, &b.right, !outcome, versions)
        }
        // `{"a", "b"} - d.keys()` is truthy when a key is missing.
        Expr::BinOp(b) if b.op == Operator::Sub => {
            match (string_elements(&b.left), dict_view(&b.right)) {
                (Some(keys), Some(var)) => keys_present(var, &keys, !outcome, versions),
                _ => Fact::Free,
            }
        }
        Expr::Compare(c) if c.ops.len() == 1 => {
            comparison(&c.operands[0], c.ops[0], &c.operands[1], outcome, versions)
        }
        Expr::Call(call) => {
            if let Some(fact) = key_set_call(call, outcome, versions) {
                return fact;
            }
            if outcome {
                Fact::all(value_reads(test, true, versions).into_iter().map(present))
            } else {
                Fact::Free
            }
        }
        _ if outcome => Fact::all(value_reads(test, true, versions).into_iter().map(present)),
        _ => Fact::Free,
    }
}

/// Key facts for the scope being indexed, in source order.
#[derive(Clone, Default)]
pub(crate) struct KeyFlow {
    facts: Vec<Fact>,
    versions: Versions,
    last_version: u32,
    /// Names rebound on the current path, which no longer hold their parameter's value.
    rebound: BTreeSet<String>,
    /// Enclosing blocks that handle `KeyError`.
    key_error_handlers: u32,
}

/// State to restore when a branch ends.
pub(crate) struct Branch {
    facts: usize,
    versions: Versions,
    rebound: BTreeSet<String>,
}

/// State at the end of a branch.
pub(crate) struct Outcome {
    facts: Vec<Fact>,
    versions: Versions,
    rebound: BTreeSet<String>,
}

impl KeyFlow {
    pub(crate) fn assume(&mut self, test: &Expr, outcome: bool) {
        self.assume_fact(condition(test, outcome, &self.versions));
    }

    pub(crate) fn assume_fact(&mut self, fact: Fact) {
        if fact != Fact::Free {
            self.facts.push(fact);
        }
    }

    /// `var[key]` was stored on the current path.
    pub(crate) fn assume_key(&mut self, var: &str, key: &str) {
        self.facts.push(present(atom(var, key, &self.versions)));
    }

    pub(crate) fn condition(&self, test: &Expr, outcome: bool) -> Fact {
        condition(test, outcome, &self.versions)
    }

    pub(crate) fn enter(&self) -> Branch {
        Branch {
            facts: self.facts.len(),
            versions: self.versions.clone(),
            rebound: self.rebound.clone(),
        }
    }

    /// Ends a branch and goes back to the state in which it started.
    pub(crate) fn leave(&mut self, branch: Branch) -> Outcome {
        Outcome {
            facts: self.facts.split_off(branch.facts),
            versions: std::mem::replace(&mut self.versions, branch.versions),
            rebound: std::mem::replace(&mut self.rebound, branch.rebound),
        }
    }

    /// Only facts are temporary in a conditional operand. Names it binds stay bound.
    pub(crate) fn enter_operand(&self) -> usize {
        self.facts.len()
    }

    pub(crate) fn leave_operand(&mut self, saved_len: usize) {
        self.facts.truncate(saved_len);
    }

    /// Continues from whichever of `outcomes` was reached.
    pub(crate) fn join(&mut self, mut outcomes: Vec<Outcome>) {
        if outcomes.len() == 1 {
            let only = outcomes.remove(0);
            self.facts.extend(only.facts);
            self.versions = only.versions;
            self.rebound = only.rebound;
            return;
        }
        let is_new = |o: &Outcome, name: &str| o.versions.get(name) != self.versions.get(name);
        let changed: BTreeSet<String> = outcomes
            .iter()
            .flat_map(|o| o.versions.keys().filter(|name| is_new(o, name)))
            .cloned()
            .collect();
        let (always, sometimes): (Vec<String>, Vec<String>) = changed
            .into_iter()
            .partition(|name| outcomes.iter().all(|o| is_new(o, name)));
        let paths = outcomes.iter_mut().map(|o| {
            let mut facts = std::mem::take(&mut o.facts);
            for name in sometimes.iter().filter(|name| is_new(o, name)) {
                let version = self.versions.get(name).copied().unwrap_or(0);
                facts.push(Fact::Rebound(name.clone(), version));
            }
            Fact::all(facts)
        });
        let merged = Fact::any(paths.collect::<Vec<_>>());
        if merged.size() <= MAX_JOIN_SIZE {
            self.assume_fact(merged);
        }
        for name in always {
            self.rebind(&name);
        }
    }

    /// Continues with what `outcome` established, whichever branch was just joined. `outcome`
    /// must have started from `entry`.
    pub(crate) fn follow(&mut self, entry: &Branch, outcome: Outcome) {
        self.facts.extend(outcome.facts);
        for (name, version) in &outcome.versions {
            if entry.versions.get(name) != Some(version) {
                self.rebind(name);
            }
        }
    }

    pub(crate) fn rebind(&mut self, name: &str) {
        self.last_version += 1;
        self.versions.insert(name.to_string(), self.last_version);
        self.rebound.insert(name.to_string());
    }

    pub(crate) fn is_rebound(&self, name: &str) -> bool {
        self.rebound.contains(name)
    }

    pub(crate) fn enter_key_error_handler(&mut self) {
        self.key_error_handlers += 1;
    }

    pub(crate) fn leave_key_error_handler(&mut self) {
        self.key_error_handlers -= 1;
    }

    pub(crate) fn handles_key_error(&self) -> bool {
        self.key_error_handlers > 0
    }

    pub(crate) fn guards(&self, var: &str, key: &str) -> bool {
        self.handles_key_error() || entails(&self.facts, var, key, &self.versions)
    }
}

/// Whether assigning `value` to `var` leaves every key that `var` had, as in `d = dict(d)`.
pub(crate) fn keeps_keys(value: &Expr, var: &str) -> bool {
    match value {
        Expr::Name(n) => n.id.as_str() == var,
        Expr::Named(n) => keeps_keys(&n.value, var),
        Expr::BoolOp(b) => b.op == BoolOp::Or && keeps_keys(&b.values[0], var),
        Expr::BinOp(b) => {
            b.op == Operator::BitOr && (keeps_keys(&b.left, var) || keeps_keys(&b.right, var))
        }
        // `d if d is not None else {}` is still `d` for every caller that passes a dict.
        Expr::If(i) => keeps_keys(&i.body, var) || keeps_keys(&i.orelse, var),
        Expr::Dict(d) => d
            .items
            .iter()
            .any(|item| item.key.is_none() && keeps_keys(&item.value, var)),
        Expr::Call(call) => {
            let args = &call.arguments.args;
            let name = match &*call.func {
                Expr::Attribute(a) if a.attr.id.as_str() == "copy" && args.is_empty() => {
                    return keeps_keys(&a.value, var);
                }
                Expr::Attribute(a) => a.attr.id.as_str(),
                Expr::Name(n) => n.id.as_str(),
                _ => return false,
            };
            let copied = match name {
                "dict" | "OrderedDict" | "copy" | "deepcopy" => args.first(),
                "cast" => args.get(1),
                _ => None,
            };
            copied.is_some_and(|arg| keeps_keys(arg, var))
        }
        _ => false,
    }
}

/// Whether `facts` entail that `var[key]` exists.
fn entails(facts: &[Fact], var: &str, key: &str, versions: &Versions) -> bool {
    let goal = atom(var, key, versions);
    let relevant = connected(facts, &goal);
    if relevant.is_empty() {
        return false;
    }
    let assigned = BTreeMap::from([(&goal, false)]);
    let mut steps = MAX_STEPS;
    !satisfiable(&goal, relevant, Vec::new(), assigned, &mut steps)
}

/// The facts that can bear on `goal`, directly or through keys they share.
fn connected<'a>(facts: &'a [Fact], goal: &Atom) -> Vec<&'a Fact> {
    let mut rest: Vec<&Fact> = facts.iter().collect();
    let mut found = Vec::new();
    let mut atoms: BTreeSet<&Atom> = BTreeSet::new();
    loop {
        let (linked, unlinked): (Vec<&Fact>, Vec<&Fact>) = rest.into_iter().partition(|fact| {
            // An empty `Any` marks an unreachable path.
            **fact == Fact::Any(Vec::new())
                || fact.any_leaf(&mut |leaf| match leaf {
                    Fact::Key(atom, _) => atom == goal || atoms.contains(atom),
                    Fact::Rebound(var, version) => *var == goal.var && *version == goal.version,
                    _ => false,
                })
        });
        if linked.is_empty() {
            return found;
        }
        linked.iter().for_each(|f| f.collect_atoms(&mut atoms));
        found.extend(linked);
        rest = unlinked;
    }
}

/// Tableau search. Unconstrained conditions were removed when the facts were built.
fn satisfiable<'a>(
    goal: &Atom,
    mut todo: Vec<&'a Fact>,
    mut choices: Vec<&'a [Fact]>,
    mut assigned: BTreeMap<&'a Atom, bool>,
    steps: &mut u32,
) -> bool {
    while let Some(fact) = todo.pop() {
        match fact {
            Fact::Key(atom, value) => {
                if *assigned.entry(atom).or_insert(*value) != *value {
                    return false;
                }
            }
            Fact::Rebound(var, version) => {
                if goal.var == *var && goal.version == *version {
                    return false;
                }
            }
            Fact::Free => {}
            Fact::All(parts) => todo.extend(parts),
            Fact::Any(parts) => choices.push(parts),
        }
    }
    let Some(parts) = choices.pop() else {
        return true;
    };
    for part in parts {
        if *steps == 0 {
            return false;
        }
        *steps -= 1;
        if satisfiable(goal, vec![part], choices.clone(), assigned.clone(), steps) {
            return true;
        }
    }
    false
}

fn atom(var: &str, key: &str, versions: &Versions) -> Atom {
    Atom {
        var: var.to_string(),
        version: versions.get(var).copied().unwrap_or(0),
        key: key.to_string(),
    }
}

fn present(atom: Atom) -> Fact {
    Fact::Key(atom, true)
}

fn keys_present(var: &str, keys: &[&str], outcome: bool, versions: &Versions) -> Fact {
    let parts = keys
        .iter()
        .map(|key| Fact::Key(atom(var, key, versions), outcome));
    if outcome {
        Fact::all(parts)
    } else {
        Fact::any(parts)
    }
}

fn comparison(left: &Expr, op: CmpOp, right: &Expr, outcome: bool, versions: &Versions) -> Fact {
    if matches!(op, CmpOp::In | CmpOp::NotIn) {
        if let (Expr::StringLiteral(key), Some(var)) = (left, dict_view(right)) {
            let is_present = (op == CmpOp::In) == outcome;
            return Fact::Key(atom(var, key.value.to_str(), versions), is_present);
        }
    }
    let same = match op {
        CmpOp::Eq | CmpOp::Is => Some(outcome),
        CmpOp::NotEq | CmpOp::IsNot => Some(!outcome),
        _ => None,
    };
    if let Some(same) = same {
        if is_boolean(left) && is_boolean(right) {
            return equivalence(left, right, same, versions);
        }
    }
    // `{"a", "b"} <= d.keys()`, `set(d) == {"a", "b"}`
    let key_set = match (string_elements(left), dict_view(right)) {
        (Some(keys), Some(var)) => Some((keys, var, CmpOp::LtE)),
        _ => string_elements(right)
            .zip(dict_view(left))
            .map(|(keys, var)| (keys, var, CmpOp::GtE)),
    };
    if let Some((keys, var, superset)) = key_set {
        return match same {
            Some(true) => keys_present(var, &keys, true, versions),
            None if op == superset => keys_present(var, &keys, outcome, versions),
            _ => Fact::Free,
        };
    }
    // A comparison that `None` could not satisfy shows that `d.get("k")` found the key.
    // Names are presumed to hold something else: `d.get("k") == kind` is written as a guard.
    let mut known = Vec::new();
    for (side, other) in [(left, right), (right, left)] {
        let excludes_none = match op {
            CmpOp::Eq | CmpOp::Is | CmpOp::NotEq | CmpOp::IsNot => {
                same == Some(!matches!(other, Expr::NoneLiteral(_)))
            }
            CmpOp::In => outcome && !may_contain_none(other),
            CmpOp::NotIn => !outcome && !may_contain_none(other),
            _ => true,
        };
        if get_call(side, versions).is_none() {
            known.extend(value_reads(side, false, versions));
        } else if excludes_none {
            known.extend(value_reads(side, true, versions));
        }
    }
    Fact::all(known.into_iter().map(present))
}

fn equivalence(left: &Expr, right: &Expr, same: bool, versions: &Versions) -> Fact {
    let mut comparisons = 0;
    let too_large = [left, right].into_iter().any(|side| {
        any_over_expr(side, |e| {
            comparisons += usize::from(e.is_compare_expr());
            comparisons > MAX_EQUIVALENCE_COMPARISONS
        })
    });
    if too_large {
        return Fact::Free;
    }
    Fact::any([true, false].map(|value| {
        Fact::all([
            condition(left, value, versions),
            condition(right, value == same, versions),
        ])
    }))
}

fn is_boolean(expr: &Expr) -> bool {
    match expr {
        Expr::Compare(_) | Expr::BooleanLiteral(_) => true,
        Expr::UnaryOp(u) => u.op == UnaryOp::Not,
        Expr::BoolOp(b) => b.values.iter().all(is_boolean),
        _ => false,
    }
}

fn may_contain_none(container: &Expr) -> bool {
    match container {
        Expr::Tuple(t) => t.elts.iter().any(|e| matches!(e, Expr::NoneLiteral(_))),
        Expr::List(l) => l.elts.iter().any(|e| matches!(e, Expr::NoneLiteral(_))),
        Expr::Set(s) => s.elts.iter().any(|e| matches!(e, Expr::NoneLiteral(_))),
        _ => false,
    }
}

/// `{"a", "b"}.issubset(d)` and `all(k in d for k in ("a", "b"))`.
fn key_set_call(call: &ExprCall, outcome: bool, versions: &Versions) -> Option<Fact> {
    let [arg] = &*call.arguments.args else {
        return None;
    };
    match &*call.func {
        Expr::Attribute(a) if a.attr.id.as_str() == "issubset" => {
            let keys = string_elements(&a.value)?;
            Some(keys_present(dict_view(arg)?, &keys, outcome, versions))
        }
        Expr::Name(n) if n.id.as_str() == "all" => {
            let Expr::Generator(g) = arg else { return None };
            let [source] = &*g.generators else {
                return None;
            };
            let (Expr::Compare(c), Expr::Name(target)) = (&*g.elt, &source.target) else {
                return None;
            };
            let tests_target = matches!(&c.operands[0], Expr::Name(n) if n.id == target.id);
            if !source.ifs.is_empty() || !tests_target || *c.ops != [CmpOp::In] {
                return None;
            }
            let keys = string_elements(&source.iter)?;
            Some(keys_present(
                dict_view(&c.operands[1])?,
                &keys,
                outcome,
                versions,
            ))
        }
        _ => None,
    }
}

fn string_elements(expr: &Expr) -> Option<Vec<&str>> {
    let elts = match expr {
        Expr::Set(s) => &s.elts,
        Expr::Tuple(t) => &t.elts,
        Expr::List(l) => &l.elts,
        _ => return None,
    };
    elts.iter()
        .map(|e| match e {
            Expr::StringLiteral(s) => Some(s.value.to_str()),
            _ => None,
        })
        .collect()
}

/// The variable whose keys `d`, `d.keys()` or `set(d)` ranges over.
fn dict_view(expr: &Expr) -> Option<&str> {
    match expr {
        Expr::Name(n) => Some(n.id.as_str()),
        Expr::Call(call) => match (&*call.func, &*call.arguments.args) {
            (Expr::Attribute(a), []) if a.attr.id.as_str() == "keys" => dict_view(&a.value),
            (Expr::Name(f), [arg]) if matches!(f.id.as_str(), "set" | "frozenset") => {
                dict_view(arg)
            }
            _ => None,
        },
        _ => None,
    }
}

/// `d.get("k")`, whose default is `None`.
fn get_call(expr: &Expr, versions: &Versions) -> Option<Atom> {
    if let Expr::Named(n) = expr {
        return get_call(&n.value, versions);
    }
    let Expr::Call(call) = expr else { return None };
    let Expr::Attribute(a) = &*call.func else {
        return None;
    };
    let (Expr::Name(var), "get") = (&*a.value, a.attr.id.as_str()) else {
        return None;
    };
    match &*call.arguments.args {
        [Expr::StringLiteral(k)] | [Expr::StringLiteral(k), Expr::NoneLiteral(_)]
            if call.arguments.keywords.is_empty() =>
        {
            Some(atom(var.id.as_str(), k.value.to_str(), versions))
        }
        _ => None,
    }
}

/// `d.get("k")` calls whose value `expr` uses directly, as in `len(d.get("k"))`. Evaluating
/// `expr` fails when such a value is `None`, or, with `truthy`, gives a false result.
fn value_reads(expr: &Expr, truthy: bool, versions: &Versions) -> Vec<Atom> {
    if let Some(found) = get_call(expr, versions) {
        return vec![found];
    }
    match expr {
        Expr::Attribute(a) => value_reads(&a.value, truthy, versions),
        Expr::Subscript(s) => value_reads(&s.value, truthy, versions),
        Expr::Call(c) => {
            let argument = match &*c.func {
                Expr::Name(f) => match f.id.as_str() {
                    "len" | "int" | "float" | "any" | "all" | "sum" | "min" | "max" | "set"
                    | "list" | "tuple" | "dict" | "sorted" => c.arguments.args.first(),
                    "bool" | "isinstance" | "callable" if truthy => c.arguments.args.first(),
                    _ => None,
                },
                _ => None,
            };
            value_reads(argument.unwrap_or(&c.func), truthy, versions)
        }
        _ => Vec::new(),
    }
}
