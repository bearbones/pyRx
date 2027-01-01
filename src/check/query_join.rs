//! `unescaped-query-join`: `key=value` pairs joined with `&` around raw values.
use crate::check::evidence::EvidenceStep;
use crate::check::source::{Module, Sources, suites};
use crate::check::syntax::{assignments, expressions, for_each_stmt, subexpressions};
use crate::check::{CheckSeverity, Finding};
use crate::graph::ProgramIndex;
use crate::model::EdgeConfidence;
use crate::names::Bindings;
use ruff_python_ast::{
    Expr, ExprCall, ExprDict, ExprName, FStringPartRef, Operator, Parameters, Stmt,
};
use ruff_text_size::{Ranged, TextRange, TextSize};
use std::collections::{BTreeMap, BTreeSet};

/// Attributes that hold a number by convention.
const NUMERIC: [&str; 11] = [
    "id", "pk", "page", "size", "limit", "offset", "count", "port", "width", "height", "index",
];

/// Whether values with this name cannot contain `&` or `=` by convention.
fn is_safe_name(name: &str) -> bool {
    let hexadecimal = ["hex", "digest", "uuid"];
    NUMERIC.contains(&name)
        || name
            .split('_')
            .any(|word| hexadecimal.contains(&word) || word == "sha256" || word == "md5")
}

pub(super) fn check(
    index: &ProgramIndex,
    severity: CheckSeverity,
) -> (Vec<Finding>, BTreeMap<String, String>) {
    let joins = |text: &str| text.contains("\"&\"") || text.contains("'&'");
    let sources = Sources::load(index, joins);
    let mut findings = Vec::new();
    for module in &sources.modules {
        scan(
            module,
            &module.body,
            None,
            &module.name,
            severity,
            &mut findings,
        );
    }
    (findings, sources.unavailable)
}

fn scan(
    module: &Module,
    body: &[Stmt],
    parameters: Option<&Parameters>,
    name: &str,
    severity: CheckSeverity,
    findings: &mut Vec<Finding>,
) {
    let expressions = expressions(body);
    let joins: Vec<_> = expressions
        .iter()
        .filter_map(|expr| joined_with_ampersand(expr))
        .collect();
    // Most functions join nothing; do not collect their values.
    let scope = (!joins.is_empty()).then(|| Values::new(body, parameters));
    for (call, pairs) in joins {
        let Some(scope) = &scope else { continue };
        let elements = scope.elements(pairs);
        let values: Vec<_> = elements
            .iter()
            .filter_map(|pair| scope.raw_value(pair))
            .collect();
        let Some((value, _)) = values.first() else {
            continue;
        };
        let (line, column) = module.position(call);
        let value = module.text(*value);
        let texts: BTreeSet<_> = values
            .iter()
            .map(|(value, _)| module.text(*value))
            .collect();
        let entities =
            std::iter::once(name.to_string()).chain(texts.into_iter().map(|t| t.into_owned()));
        let mut finding = Finding::new(
            "unescaped-query-join",
            "raw_value",
            severity,
            &module.file,
            line,
            column,
            name,
            entities.collect(),
            format!(
                "'{name}' joins key=value pairs with '&' but does not escape '{value}'; a value containing '&' or '=' adds or changes pairs"
            ),
            None,
        );
        // Keeps the finding for a patch that changes only a value.
        let causes = values.iter().flat_map(|&(value, source)| [value, source]);
        let places: BTreeMap<_, _> = causes.map(|e| (module.position(e), e)).collect();
        finding.evidence = places
            .into_iter()
            .map(|((line, column), value)| EvidenceStep {
                caller: name.to_string(),
                callee: module.text(value).to_string(),
                file: module.file.clone(),
                line,
                column,
                confidence: EdgeConfidence::Plausible,
            })
            .collect();
        findings.push(finding);
    }
    for_each_stmt(body, &mut |stmt| match stmt {
        Stmt::FunctionDef(def) => {
            let name = format!("{name}.{}", def.name);
            let parameters = Some(&*def.parameters);
            scan(module, &def.body, parameters, &name, severity, findings);
        }
        Stmt::ClassDef(def) => {
            let name = format!("{name}.{}", def.name);
            scan(module, &def.body, None, &name, severity, findings);
        }
        _ => {}
    });
}

/// The call and its argument, for `"&".join(pairs)`.
fn joined_with_ampersand(expr: &Expr) -> Option<(&ExprCall, &Expr)> {
    let Expr::Call(call) = expr else {
        return None;
    };
    let Expr::Attribute(method) = &*call.func else {
        return None;
    };
    let Expr::StringLiteral(separator) = &*method.value else {
        return None;
    };
    let joins = method.attr.as_str() == "join" && separator.value.to_str() == "&";
    joins.then_some((call, call.arguments.args.first()?))
}

/// One operand of a concatenation or f-string.
enum Part<'a> {
    Text(String),
    Value(&'a Expr),
}

#[derive(Clone, Copy)]
enum Binding<'a> {
    Value(&'a Expr),
    /// An element of the iterable.
    Element(&'a Expr),
    /// The value at a position in the elements of the iterable.
    Position(&'a Expr, usize),
    /// A value of the table.
    Item(&'a Expr),
    /// Text from elsewhere.
    Unknown,
    Number,
    /// A collection after `clear()`.
    Empty,
}

/// `name[key] = value` or `name.update(key=value)`.
struct Stored<'a> {
    key: Option<&'a str>,
    /// Unknown after `name.update(other)`.
    value: Option<&'a Expr>,
    at: TextSize,
    region: TextRange,
}

/// The statements that run whenever a statement in front of them ran, by place.
struct Regions {
    suites: Vec<TextRange>,
    exhaustive: Vec<Exhaustive>,
    /// The branches of each `if` statement.
    branches: Vec<Vec<TextRange>>,
    /// Suites that end the function.
    returning: Vec<TextRange>,
}

/// An `if` statement with `else`.
struct Exhaustive {
    statement: TextRange,
    /// The branches after which the function continues below the statement.
    finished: Vec<TextRange>,
    around: TextRange,
}

impl Regions {
    fn new(body: &[Stmt]) -> Self {
        let mut regions = vec![everywhere()];
        for_each_stmt(body, &mut |stmt| {
            regions.extend(suites(stmt).into_iter().filter_map(suite_range));
        });
        let mut found = Self {
            suites: regions,
            exhaustive: Vec::new(),
            branches: Vec::new(),
            returning: Vec::new(),
        };
        for_each_stmt(body, &mut |stmt| {
            let returning = suites(stmt)
                .into_iter()
                .filter(|suite| matches!(suite.last(), Some(Stmt::Return(_) | Stmt::Raise(_))));
            found.returning.extend(returning.filter_map(suite_range));
            let Stmt::If(branches) = stmt else { return };
            let all = suites(stmt).into_iter().filter_map(suite_range);
            found.branches.push(all.collect());
            let last = branches.elif_else_clauses.last();
            if last.is_some_and(|clause| clause.test.is_none()) {
                let finished = suites(stmt).into_iter().filter(|suite| !leaves(suite));
                let finished: Vec<_> = finished.filter_map(suite_range).collect();
                if !finished.is_empty() {
                    let around = found.around(stmt.start());
                    found.exhaustive.push(Exhaustive {
                        statement: stmt.range(),
                        finished,
                        around,
                    });
                }
            }
        });
        found
    }

    fn around(&self, at: TextSize) -> TextRange {
        let around = self.suites.iter().filter(|region| region.contains(at));
        let around = around.min_by_key(|region| region.len());
        around.copied().unwrap_or_else(everywhere)
    }

    /// Whether `first` and `second` are in different branches of one `if` statement.
    fn exclusive(&self, first: TextSize, second: TextSize) -> bool {
        self.branches.iter().any(|branches| {
            let branch = |at| branches.iter().position(|b| b.contains_inclusive(at));
            matches!((branch(first), branch(second)), (Some(a), Some(b)) if a != b)
        })
    }

    /// Whether assignments in all `regions` leave no way around them to `at`.
    fn cover(&self, regions: &mut Vec<TextRange>, at: TextSize) -> bool {
        // Inner statements come after the outer ones that contain them.
        for branches in self.exhaustive.iter().rev() {
            let mut finished = branches.finished.iter();
            if !branches.statement.contains(at) && finished.all(|branch| regions.contains(branch)) {
                regions.push(branches.around);
            }
        }
        regions.iter().any(|region| region.contains(at))
    }
}

/// Whether nothing after the statement that contains `suite` runs after it.
fn leaves(suite: &[Stmt]) -> bool {
    matches!(
        suite.last(),
        Some(Stmt::Return(_) | Stmt::Raise(_) | Stmt::Continue(_) | Stmt::Break(_))
    )
}

fn everywhere() -> TextRange {
    TextRange::up_to(TextSize::from(u32::MAX))
}

struct Definition<'a> {
    binding: Binding<'a>,
    /// Where the name is bound.
    at: TextSize,
    /// The statements that see this definition and none before it.
    region: TextRange,
    /// Where the name exists, if it is local to a comprehension or lambda.
    visible: Option<Visible>,
}

#[derive(Clone, Copy)]
struct Visible {
    inside: TextRange,
    /// The iterables that are evaluated before the name is bound.
    except: TextRange,
}

impl Visible {
    fn contains(&self, at: TextSize) -> bool {
        self.inside.contains(at) && !self.except.contains(at)
    }
}

/// What the names of one function hold. A name is looked up at the place where it is
/// used. Definitions further down are left out, even if they run earlier in a loop.
struct Values<'a> {
    regions: Regions,
    /// Definitions of each name, in source order.
    definitions: BTreeMap<&'a str, Vec<Definition<'a>>>,
    /// Values added with `name.append(value)`.
    appended: BTreeMap<&'a str, Vec<&'a Expr>>,
    /// Changes of the entries of a table, in source order.
    stored: BTreeMap<&'a str, Vec<Stored<'a>>>,
    /// Every name bound in the function.
    bound: BTreeSet<&'a str>,
}

impl<'a> Values<'a> {
    fn new(body: &'a [Stmt], parameters: Option<&'a Parameters>) -> Self {
        let mut values = Self {
            regions: Regions::new(body),
            definitions: BTreeMap::new(),
            appended: BTreeMap::new(),
            stored: BTreeMap::new(),
            bound: Bindings::of(body).assigned,
        };
        values.parameters(parameters, everywhere(), None);
        // An annotation holds for every assignment to the name.
        let annotated = parameters.into_iter().flat_map(|names| names.iter());
        let mut numeric: BTreeSet<_> = annotated
            .filter(|parameter| parameter.annotation().is_some_and(is_numeric_type))
            .map(|parameter| parameter.name().as_str())
            .collect();

        for (name, value) in assignments(body) {
            let region = values.regions.around(value.start());
            values.define(name, Binding::Value(value), value.end(), region, None);
        }
        for_each_stmt(body, &mut |stmt| match stmt {
            Stmt::Assign(assign) => {
                for target in &assign.targets {
                    // `a, b = f()`: like any result of an unknown function.
                    if let (Expr::Tuple(names), Expr::Call(_)) = (target, &*assign.value) {
                        let region = values.regions.around(assign.start());
                        for name in names.elts.iter().filter_map(Expr::as_name_expr) {
                            let value = Binding::Value(&assign.value);
                            values.define(&name.id, value, assign.end(), region, None);
                        }
                    }
                    if let Expr::Subscript(entry) = target
                        && let Expr::Name(table) = &*entry.value
                    {
                        let region = values.regions.around(assign.start());
                        let stored = values.stored.entry(&table.id).or_default();
                        stored.push(Stored {
                            key: literal_key(&entry.slice),
                            value: Some(&assign.value),
                            at: assign.end(),
                            region,
                        });
                    }
                }
            }
            Stmt::AnnAssign(assign) if is_numeric_type(&assign.annotation) => {
                let name = assign.target.as_name_expr();
                numeric.extend(name.map(|name| name.id.as_str()));
            }
            Stmt::AugAssign(assign) => {
                if let Expr::Name(name) = &*assign.target {
                    values.add(&name.id, &assign.value, assign.end());
                }
            }
            Stmt::For(each) => {
                let region = suite_range(&each.body).unwrap_or(each.range());
                values.targets(&each.target, &each.iter, each.start(), region, None);
            }
            _ => {}
        });
        for expr in expressions(body) {
            let generators = match expr {
                Expr::ListComp(comprehension) => &*comprehension.generators,
                Expr::SetComp(comprehension) => &*comprehension.generators,
                Expr::DictComp(comprehension) => &*comprehension.generators,
                Expr::Generator(generator) => &*generator.generators,
                Expr::Lambda(lambda) => {
                    let visible = Visible {
                        inside: lambda.range(),
                        except: TextRange::default(),
                    };
                    let parameters = lambda.parameters.as_deref();
                    values.parameters(parameters, lambda.range(), Some(visible));
                    continue;
                }
                Expr::Call(call) => {
                    values.change(call);
                    continue;
                }
                _ => continue,
            };
            let first = generators.first().map_or(expr.start(), Ranged::start);
            for each in generators {
                let visible = Visible {
                    inside: expr.range(),
                    except: TextRange::new(first, each.iter.end()),
                };
                let (at, visible) = (expr.start(), Some(visible));
                values.targets(&each.target, &each.iter, at, expr.range(), visible);
                // Filters are evaluated before the result that is written in front of them.
                for filter in each.ifs.iter().flat_map(subexpressions) {
                    if let Expr::Named(named) = filter
                        && let Expr::Name(name) = &*named.target
                    {
                        let value = Binding::Value(&named.value);
                        values.define(&name.id, value, at, expr.range(), visible);
                    }
                }
            }
        }
        for (name, definitions) in &mut values.definitions {
            if numeric.contains(name) {
                let shared = definitions.iter_mut().filter(|d| d.visible.is_none());
                shared.for_each(|definition| definition.binding = Binding::Number);
            }
            definitions.sort_by_key(|definition| definition.at);
        }
        for stored in values.stored.values_mut() {
            stored.sort_by_key(|entry| entry.at);
        }
        values
    }

    fn define(
        &mut self,
        name: &'a str,
        binding: Binding<'a>,
        at: TextSize,
        region: TextRange,
        visible: Option<Visible>,
    ) {
        self.definitions.entry(name).or_default().push(Definition {
            binding,
            at,
            region,
            visible,
        });
    }

    /// `name += value`: the earlier definitions stay.
    fn add(&mut self, name: &'a str, value: &'a Expr, at: TextSize) {
        let nowhere = TextRange::default();
        self.define(name, Binding::Value(value), at, nowhere, None);
    }

    fn parameters(
        &mut self,
        names: Option<&'a Parameters>,
        region: TextRange,
        visible: Option<Visible>,
    ) {
        for parameter in names.into_iter().flat_map(|names| names.iter()) {
            let name = parameter.name().as_str();
            let at = region.start();
            self.define(name, Binding::Unknown, at, region, visible);
        }
    }

    /// Define the targets of `for target in iterated`.
    fn targets(
        &mut self,
        target: &'a Expr,
        iterated: &'a Expr,
        at: TextSize,
        region: TextRange,
        visible: Option<Visible>,
    ) {
        let iterated = unwrapped(iterated);
        if let Expr::Name(name) = target {
            self.define(&name.id, Binding::Element(iterated), at, region, visible);
        }
        let names = target.as_tuple_expr().into_iter().flatten();
        for (position, name) in names.enumerate() {
            let Expr::Name(name) = name else { continue };
            let binding = match item_names(target, iterated) {
                Some((value, table)) if value == name.id.as_str() => Binding::Item(table),
                Some(_) => Binding::Unknown,
                None => Binding::Position(iterated, position),
            };
            self.define(&name.id, binding, at, region, visible);
        }
    }

    /// Record a call that may change a list or table.
    fn change(&mut self, call: &'a ExprCall) {
        let Some(method) = call.func.as_attribute_expr() else {
            return;
        };
        let Expr::Name(object) = &*method.value else {
            return;
        };
        let (name, at) = (object.id.as_str(), call.end());
        let region = self.regions.around(call.start());
        let arguments = &call.arguments;
        let mut store = |key, value, region| {
            self.stored.entry(name).or_default().push(Stored {
                key,
                value,
                at,
                region,
            });
        };
        match (method.attr.as_str(), &*arguments.args) {
            ("append", [value]) => self.appended.entry(name).or_default().push(value),
            ("insert", [_, value]) => self.appended.entry(name).or_default().push(value),
            ("extend", [other]) => self.add(name, other, at),
            ("clear", []) => self.define(name, Binding::Empty, at, region, None),
            ("setdefault", [_, value]) => store(None, Some(value), region),
            ("update", positional) => {
                for table in positional {
                    let known = table.as_dict_expr().and_then(entries);
                    match known {
                        Some(known) => known.for_each(|(k, v)| store(k, Some(v), region)),
                        None => store(None, None, region),
                    }
                }
                for keyword in &arguments.keywords {
                    let key = keyword.arg.as_ref().map(|key| key.as_str());
                    store(key, key.map(|_| &keyword.value), region);
                }
            }
            _ => {}
        }
    }

    /// What `name` may hold where it is written.
    fn reaching(&self, name: &ExprName) -> impl Iterator<Item = &Definition<'a>> {
        let at = name.start();
        let definitions = self.definitions.get(name.id.as_str());
        let before = definitions.into_iter().flatten().rev();
        let mut visible = before.filter(move |definition| {
            definition.at <= at
                && definition.visible.is_none_or(|v| v.contains(at))
                && !self.regions.exclusive(definition.at, at)
                && (definition.region.contains(at)
                    || !self.regions.returning.contains(&definition.region))
        });
        let mut regions = Vec::new();
        let mut is_settled = false;
        std::iter::from_fn(move || {
            if is_settled {
                return None;
            }
            let definition = visible.next()?;
            regions.push(definition.region);
            is_settled = self.regions.cover(&mut regions, at);
            Some(definition)
        })
    }

    /// The expressions `name` may hold.
    fn assigned(&self, name: &ExprName) -> impl Iterator<Item = &'a Expr> {
        self.reaching(name)
            .filter_map(|definition| match definition.binding {
                Binding::Value(value) => Some(value),
                _ => None,
            })
    }

    /// From the oldest value that `name` may hold to where `name` is written.
    fn lifetime(&self, name: &ExprName) -> TextRange {
        let oldest = self.reaching(name).last();
        let start = oldest.map_or(TextSize::default(), |definition| definition.at);
        TextRange::new(start, name.start())
    }

    /// The visible elements of an iterable.
    fn elements(&self, pairs: &'a Expr) -> Vec<&'a Expr> {
        let mut found = Vec::new();
        let mut seen = BTreeSet::new();
        let mut open = vec![pairs];
        while let Some(pairs) = open.pop() {
            if !seen.insert((pairs.start(), pairs.end())) {
                continue;
            }
            match unwrapped(pairs) {
                Expr::Name(name) => {
                    let appended = self.appended.get(name.id.as_str()).into_iter().flatten();
                    let lifetime = self.lifetime(name);
                    found.extend(appended.filter(|value| lifetime.contains_range(value.range())));
                    open.extend(self.assigned(name));
                }
                pairs => found.extend(literal_elements(pairs).into_iter().flatten()),
            }
        }
        found
    }

    /// All elements of a list or tuple, if they are visible.
    fn known_elements(&self, iterable: &'a Expr) -> Option<Vec<&'a Expr>> {
        let Expr::Name(name) = iterable else {
            return literal_elements(iterable);
        };
        let id = name.id.as_str();
        let lifetime = self.lifetime(name);
        let mut found = Vec::new();
        for definition in self.reaching(name) {
            match definition.binding {
                Binding::Value(value) => found.extend(literal_elements(value)?),
                Binding::Empty => {}
                _ => return None,
            }
        }
        let appended = self.appended.get(id).into_iter().flatten();
        found.extend(appended.filter(|value| lifetime.contains_range(value.range())));
        // An empty list may be filled by a function that receives it.
        (!found.is_empty()).then_some(found)
    }

    /// The values at `position` in tuples such as those of `[("a", 1), ("b", 2)]`.
    fn at_position(&self, iterable: &'a Expr, position: usize) -> Option<Vec<&'a Expr>> {
        let elements = self.known_elements(iterable)?;
        let values = elements.into_iter().map(|element| match element {
            Expr::Tuple(tuple) if !tuple.iter().any(Expr::is_starred_expr) => {
                tuple.elts.get(position)
            }
            _ => None,
        });
        values.collect()
    }

    /// All values of a dict built from visible values in this function.
    fn table_values(&self, table: &'a Expr) -> Option<Vec<&'a Expr>> {
        let Expr::Name(name) = table else {
            let values = table_entries(table)?.into_iter();
            return Some(values.map(|(_, value)| value).collect());
        };
        let mut found = Vec::new();
        let mut is_known = false;
        for definition in self.reaching(name) {
            is_known = true;
            let mut values = match definition.binding {
                Binding::Value(table) => table_entries(table)?,
                Binding::Empty => Vec::new(),
                _ => return None,
            };
            let stored = self.stored.get(name.id.as_str()).into_iter().flatten();
            for entry in stored.filter(|e| e.at > definition.at && e.at <= name.start()) {
                // Replaces the earlier value, unless it is stored on some paths only.
                if entry.key.is_some() && entry.region.contains(name.start()) {
                    values.retain(|(key, _)| *key != entry.key);
                }
                values.push((entry.key, entry.value?));
            }
            found.extend(values.into_iter().map(|(_, value)| value));
        }
        is_known.then_some(found)
    }

    /// A value placed after `=` in a pair without being escaped, and its source.
    fn raw_value(&self, pair: &'a Expr) -> Option<(&'a Expr, &'a Expr)> {
        let mut seen = BTreeSet::new();
        let mut open = vec![pair];
        while let Some(pair) = open.pop() {
            if !seen.insert((pair.start(), pair.end())) {
                continue;
            }
            if let Expr::Name(name) = pair {
                open.extend(self.assigned(name));
                continue;
            }
            if let Expr::If(either) = pair {
                open.extend([&*either.body, &*either.orelse]);
                continue;
            }
            let mut parts = Vec::new();
            split(pair, &mut parts);
            let mut after_equals = false;
            for part in parts {
                match part {
                    Part::Text(text) => {
                        after_equals = match text.rfind(['&', '=']) {
                            Some(at) => text[at..].starts_with('='),
                            None => after_equals,
                        };
                    }
                    Part::Value(value) if after_equals => {
                        if let Some(source) = self.raw_source(value) {
                            return Some((value, source));
                        }
                    }
                    Part::Value(_) => {}
                }
            }
        }
        None
    }

    /// The text in `value` that nothing has escaped. Results of unknown functions count
    /// as escaped.
    fn raw_source(&self, value: &'a Expr) -> Option<&'a Expr> {
        let mut seen = BTreeSet::new();
        let mut open = vec![value];
        while let Some(value) = open.pop() {
            if !seen.insert((value.start(), value.end())) {
                continue;
            }
            match value {
                Expr::Name(name) => {
                    let id = name.id.as_str();
                    if is_safe_name(id) {
                        continue;
                    }
                    if !self.definitions.contains_key(id) && self.bound.contains(id) {
                        return Some(value);
                    }
                    for definition in self.reaching(name) {
                        match definition.binding {
                            Binding::Number | Binding::Empty => {}
                            Binding::Unknown => return Some(value),
                            Binding::Value(value) => open.push(value),
                            Binding::Element(iterated) => match self.known_elements(iterated) {
                                Some(values) => open.extend(values),
                                None => return Some(value),
                            },
                            Binding::Position(iterated, position) => {
                                match self.at_position(iterated, position) {
                                    Some(values) => open.extend(values),
                                    None => return Some(value),
                                }
                            }
                            Binding::Item(table) => match self.table_values(table) {
                                Some(values) => open.extend(values),
                                None => return Some(value),
                            },
                        }
                    }
                }
                Expr::Attribute(attribute) if is_safe_name(&attribute.attr) => {}
                Expr::Attribute(_) | Expr::Subscript(_) => return Some(value),
                Expr::BoolOp(any) => open.extend(&any.values),
                Expr::If(either) => open.extend([&*either.body, &*either.orelse]),
                // Other operators calculate numbers.
                Expr::BinOp(e) if !matches!(e.op, Operator::Add | Operator::Mod) => {}
                Expr::FString(_) | Expr::BinOp(_) => {
                    let mut parts = Vec::new();
                    split(value, &mut parts);
                    open.extend(parts.into_iter().filter_map(|part| match part {
                        Part::Value(value) => Some(value),
                        Part::Text(_) => None,
                    }));
                }
                Expr::Call(call) => match &*call.func {
                    Expr::Name(f) if f.id.as_str() == "str" => {
                        open.extend(call.arguments.args.first());
                    }
                    Expr::Attribute(method) => match method.attr.as_str() {
                        "get" => return Some(value),
                        "strip" | "lower" | "upper" => open.push(&method.value),
                        _ => {}
                    },
                    _ => {}
                },
                _ => {}
            }
        }
        None
    }
}

fn literal_key(key: &Expr) -> Option<&str> {
    Some(key.as_string_literal_expr()?.value.to_str())
}

/// The keys and values of a dict literal without `**other`.
fn entries(literal: &ExprDict) -> Option<impl Iterator<Item = (Option<&str>, &Expr)>> {
    let is_known = literal.items.iter().all(|item| item.key.is_some());
    let items = literal.items.iter();
    is_known.then(|| items.map(|item| (item.key.as_ref().and_then(literal_key), &item.value)))
}

/// The elements of a list, tuple or comprehension.
fn literal_elements(iterable: &Expr) -> Option<Vec<&Expr>> {
    match unwrapped(iterable) {
        Expr::List(list) => Some(list.elts.iter().collect()),
        Expr::Tuple(tuple) => Some(tuple.elts.iter().collect()),
        Expr::ListComp(comprehension) => Some(vec![&comprehension.elt]),
        Expr::SetComp(comprehension) => Some(vec![&comprehension.elt]),
        Expr::Generator(generator) => Some(vec![&generator.elt]),
        _ => None,
    }
}

/// `items` for `sorted(items)` and other calls that keep the elements.
fn unwrapped(mut iterable: &Expr) -> &Expr {
    while let Expr::Call(call) = iterable
        && let Expr::Name(function) = &*call.func
        && matches!(function.id.as_str(), "sorted" | "list" | "tuple" | "set")
        && let Some(items) = call.arguments.args.first()
    {
        iterable = items;
    }
    iterable
}

/// The keys and values of a dict literal or comprehension.
fn table_entries(table: &Expr) -> Option<Vec<(Option<&str>, &Expr)>> {
    match table {
        Expr::Dict(literal) => Some(entries(literal)?.collect()),
        Expr::DictComp(comprehension) => Some(vec![(None, &*comprehension.value)]),
        _ => None,
    }
}

fn suite_range(suite: &[Stmt]) -> Option<TextRange> {
    Some(TextRange::new(suite.first()?.start(), suite.last()?.end()))
}

/// The value name and the table of `key, value` over `table.items()`.
fn item_names<'a>(target: &'a Expr, iterated: &'a Expr) -> Option<(&'a str, &'a Expr)> {
    let (Expr::Tuple(target), Expr::Call(call)) = (target, iterated) else {
        return None;
    };
    let ([_, Expr::Name(value)], Expr::Attribute(method)) = (&*target.elts, &*call.func) else {
        return None;
    };
    (method.attr.as_str() == "items").then_some((value.id.as_str(), &*method.value))
}

/// Split an f-string, a concatenation or a `%` format into text and values.
fn split<'a>(expr: &'a Expr, parts: &mut Vec<Part<'a>>) {
    match expr {
        Expr::StringLiteral(text) => parts.push(Part::Text(text.value.to_str().to_string())),
        Expr::FString(text) => {
            for part in &text.value {
                let elements = match part {
                    FStringPartRef::Literal(literal) => {
                        parts.push(Part::Text(literal.value.to_string()));
                        continue;
                    }
                    FStringPartRef::FString(text) => &text.elements,
                };
                for element in elements {
                    if let Some(literal) = element.as_literal() {
                        parts.push(Part::Text(literal.value.to_string()));
                    } else if let Some(value) = element.as_interpolation() {
                        // `{x!r}` and `{x:05d}` are not plain text, but `{x:s}` is.
                        let is_text = value.conversion.is_none() || value.conversion.is_str();
                        let spec = value.format_spec.as_ref();
                        let is_plain = spec.is_none_or(|spec| {
                            let last = spec.elements.last();
                            let last = last.and_then(|part| part.as_literal());
                            last.is_some_and(|text| text.value.ends_with('s'))
                        });
                        if is_text && is_plain {
                            parts.push(Part::Value(&value.expression));
                        }
                    }
                }
            }
        }
        Expr::BinOp(sum) if sum.op == Operator::Add => {
            split(&sum.left, parts);
            split(&sum.right, parts);
        }
        Expr::BinOp(format) if format.op == Operator::Mod => {
            let Expr::StringLiteral(template) = &*format.left else {
                return;
            };
            let values = match &*format.right {
                Expr::Tuple(tuple) => tuple.elts.iter().collect(),
                value => vec![value],
            };
            let mut values = values.into_iter();
            let mut pieces = template.value.to_str().split('%');
            parts.extend(pieces.next().map(|text| Part::Text(text.to_string())));
            while let Some(piece) = pieces.next() {
                if piece.is_empty() {
                    // `%%`
                    let text = pieces.next().unwrap_or_default();
                    parts.push(Part::Text(format!("%{text}")));
                    continue;
                }
                // `%s`, or a number such as `%02d`; not `%(name)s` or `%*d`.
                let at = piece.find(|c: char| c.is_ascii_alphabetic());
                let Some((flags, text)) = at.map(|at| piece.split_at(at)) else {
                    return;
                };
                if flags.contains(['(', '*']) {
                    return;
                }
                let value = values.next().filter(|_| text.starts_with('s'));
                parts.extend(value.map(Part::Value));
                parts.push(Part::Text(text[1..].to_string()));
            }
        }
        value => parts.push(Part::Value(value)),
    }
}

/// `int`, `bool | None`, `Optional[float]` and the like.
fn is_numeric_type(annotation: &Expr) -> bool {
    match annotation {
        Expr::Name(name) => matches!(name.id.as_str(), "int" | "float" | "bool" | "UUID"),
        Expr::Attribute(attribute) => attribute.attr.as_str() == "UUID",
        Expr::StringLiteral(quoted) => matches!(quoted.value.to_str(), "int" | "float" | "bool"),
        Expr::BinOp(union) if union.op == Operator::BitOr => {
            let sides = [&*union.left, &*union.right];
            sides
                .iter()
                .all(|side| side.is_none_literal_expr() || is_numeric_type(side))
        }
        Expr::Subscript(generic) => {
            let name = super::source::dotted(&generic.value);
            matches!(name.as_deref(), Some("Optional" | "typing.Optional"))
                && is_numeric_type(&generic.slice)
        }
        _ => false,
    }
}
