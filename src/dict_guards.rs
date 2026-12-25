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

    fn mentions(&self, var: &str, version: u32) -> bool {
        match self {
            Fact::Key(atom, _) => atom.var == var && atom.version == version,
            Fact::Free => false,
            Fact::All(parts) | Fact::Any(parts) => parts.iter().any(|p| p.mentions(var, version)),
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
                Fact::all(value_reads(test, versions).into_iter().map(present))
            } else {
                Fact::Free
            }
        }
        _ if outcome => Fact::all(value_reads(test, versions).into_iter().map(present)),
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

impl KeyFlow {
    pub(crate) fn assume(&mut self, test: &Expr, outcome: bool) {
        self.assume_fact(condition(test, outcome, &self.versions));
    }

    pub(crate) fn assume_fact(&mut self, fact: Fact) {
        if fact != Fact::Free {
            self.facts.push(fact);
        }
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

    /// Ends a branch and returns the facts established inside it. Bindings made in a branch
    /// whose end is unreachable, or in a comprehension, are not visible afterwards.
    pub(crate) fn leave(&mut self, branch: Branch, discard_bindings: bool) -> Vec<Fact> {
        self.rebound = branch.rebound;
        if discard_bindings {
            self.versions = branch.versions;
        }
        self.facts.split_off(branch.facts)
    }

    pub(crate) fn restore(&mut self, facts: Vec<Fact>) {
        self.facts.extend(facts);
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

    pub(crate) fn guards(&self, var: &str, key: &str) -> bool {
        self.key_error_handlers > 0 || entails(&self.facts, var, key, &self.versions)
    }
}

/// Whether `expr` reads the name `var`.
pub(crate) fn mentions_name(expr: &Expr, var: &str) -> bool {
    any_over_expr(expr, |e| matches!(e, Expr::Name(n) if n.id.as_str() == var))
}

/// Whether `facts` entail that `var[key]` exists.
fn entails(facts: &[Fact], var: &str, key: &str, versions: &Versions) -> bool {
    let goal = atom(var, key, versions);
    let relevant: Vec<&Fact> = facts
        .iter()
        .filter(|f| f.mentions(var, goal.version))
        .collect();
    if relevant.is_empty() {
        return false;
    }
    let assigned = BTreeMap::from([(&goal, false)]);
    let mut steps = MAX_STEPS;
    !satisfiable(relevant, Vec::new(), assigned, &mut steps)
}

/// Tableau search. Unconstrained conditions were removed when the facts were built.
fn satisfiable<'a>(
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
        if satisfiable(vec![part], choices.clone(), assigned.clone(), steps) {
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
        let direct = get_call(side, versions).is_some();
        if !direct || excludes_none {
            known.extend(value_reads(side, versions));
        }
    }
    Fact::all(known.into_iter().map(present))
}

fn equivalence(left: &Expr, right: &Expr, same: bool, versions: &Versions) -> Fact {
    Fact::any([true, false].map(|value| {
        Fact::all([
            condition(left, value, versions),
            condition(right, value == same, versions),
        ])
    }))
}

fn is_boolean(expr: &Expr) -> bool {
    match expr {
        Expr::Compare(_) => true,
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

/// `d.get("k")` calls whose value `expr` uses directly, as in `len(d.get("k"))`.
fn value_reads(expr: &Expr, versions: &Versions) -> Vec<Atom> {
    if let Some(found) = get_call(expr, versions) {
        return vec![found];
    }
    match expr {
        Expr::Attribute(a) => value_reads(&a.value, versions),
        Expr::Subscript(s) => value_reads(&s.value, versions),
        Expr::Call(c) => {
            let mut out = value_reads(&c.func, versions);
            for arg in &c.arguments.args {
                out.extend(value_reads(arg, versions));
            }
            out
        }
        _ => Vec::new(),
    }
}
