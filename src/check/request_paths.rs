//! Request values that become part of a file path without a check of the result.
//!
//! The path of each file operation is traced back through joins, assignments and calls.
//! A value from a request counts once it is an operand of a join: a program that opens
//! exactly the path it is given has no directory to stay in.
use super::evidence::EvidenceStep;
use super::source::{Sources, dotted, suites};
use super::syntax::{
    Class, Function, Program, Scope, argument, calls, expressions, for_each_stmt, keyword,
    mentions, string_literal,
};
use super::{CheckSeverity, Finding};
use crate::graph::ProgramIndex;
use crate::model::EdgeConfidence;
use ruff_python_ast::{
    CmpOp, Expr, ExprCall, InterpolatedStringElement, Operator, ParameterWithDefault, Stmt, StmtIf,
};
use ruff_text_size::Ranged;
use std::collections::{BTreeMap, BTreeSet};

const CHECK: &str = "request-path-traversal";

pub(super) fn check(
    index: &ProgramIndex,
    severity: CheckSeverity,
) -> (Vec<Finding>, BTreeMap<String, String>) {
    let sources = Sources::load(index, |_| true);
    let program = Program::new(index, &sources);
    let findings = Paths::new(&program).findings(severity);
    (findings, sources.unavailable)
}

/// Where a part of a path comes from.
enum Origin<'a> {
    Param(&'a str),
    Request(RequestValue),
}

/// A value that the client chooses.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct RequestValue {
    file: String,
    line: u32,
    column: u32,
    text: String,
    function: String,
}

/// A file operation.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Sink {
    file: String,
    line: u32,
    column: u32,
    api: String,
    function: String,
}

/// What an expression of the web framework stands for.
#[derive(Clone, PartialEq, Eq)]
enum Object {
    Request,
    /// Named values, such as a query or a JSON body.
    Values,
    Upload,
    /// A Pydantic model that is filled from the request body.
    Model(String),
}

struct Paths<'a> {
    program: &'a Program<'a>,
    /// Parameters of route handlers that take any text from the request.
    route_params: BTreeMap<&'a str, BTreeSet<&'a str>>,
    /// Names by function that are tested, looked up or sanitized.
    guarded: BTreeMap<&'a str, BTreeSet<String>>,
    /// Parameters that are part of the returned path, and whether they are joined.
    returned: BTreeMap<&'a str, BTreeSet<(&'a str, bool)>>,
}

impl<'a> Paths<'a> {
    fn new(program: &'a Program<'a>) -> Self {
        let mut paths = Self {
            program,
            route_params: BTreeMap::new(),
            guarded: BTreeMap::new(),
            returned: BTreeMap::new(),
        };
        for (name, function) in &program.functions {
            if let Some(params) = route_params(program, function) {
                paths.route_params.insert(name, params);
            }
        }
        for (name, function) in &program.functions {
            let guarded = paths.guards(function);
            paths.guarded.insert(name, guarded);
        }
        paths.guard_arguments();
        paths.summarize_returns();
        paths
    }

    /// A name is also guarded by passing it to a function that guards its parameter.
    fn guard_arguments(&mut self) {
        let mut passes = Vec::new();
        for (name, function) in &self.program.functions {
            for call in calls(function.scope()) {
                if let Some((callee, bound)) = self.program.run_by(function.scope(), call) {
                    for (param, value) in bound {
                        let mut names = BTreeSet::new();
                        self.path_names(function.scope(), value, &mut names);
                        if !names.is_empty() {
                            passes.push((name.as_str(), callee.qname.as_str(), param, names));
                        }
                    }
                }
            }
        }
        loop {
            let mut changed = false;
            for (caller, callee, param, names) in &passes {
                if self.guarded[callee].contains(*param) {
                    let guarded = self.guarded.get_mut(caller).unwrap();
                    for name in names {
                        changed |= guarded.insert(name.clone());
                    }
                }
            }
            if !changed {
                return;
            }
        }
    }

    fn summarize_returns(&mut self) {
        loop {
            let mut changed = false;
            for (name, function) in &self.program.functions {
                let mut found = BTreeSet::new();
                for value in self.program.returned(function).into_iter().flatten() {
                    for (origin, joined) in self.trace(function.scope(), value, false) {
                        if let Origin::Param(param) = origin {
                            found.insert((param, joined));
                        }
                    }
                }
                if !found.is_empty() {
                    let known = self.returned.entry(name).or_default();
                    changed |= found.iter().any(|param| !known.contains(param));
                    known.extend(found);
                }
            }
            if !changed {
                return;
            }
        }
    }

    fn findings(&self, severity: CheckSeverity) -> Vec<Finding> {
        let mut callers: BTreeMap<&str, Vec<_>> = BTreeMap::new();
        // Values that become part of the path of a sink.
        let mut pending = Vec::new();
        for function in self.program.functions.values() {
            let scope = function.scope();
            for call in calls(scope) {
                if let Some((callee, bound)) = self.program.run_by(scope, call) {
                    let calls = callers.entry(&callee.qname).or_default();
                    calls.push((scope, bound));
                }
                for (api, path) in self.sinks(scope, call) {
                    let (line, column) = scope.module.position(call);
                    let sink = Sink {
                        file: scope.module.file.clone(),
                        line,
                        column,
                        api,
                        function: scope.name(),
                    };
                    pending.push((scope, path, false, sink));
                }
            }
        }
        let mut found: BTreeMap<RequestValue, BTreeSet<Sink>> = BTreeMap::new();
        let mut seen = BTreeSet::new();
        while let Some((scope, path, joined, sink)) = pending.pop() {
            for (origin, joined) in self.trace(scope, path, joined) {
                match origin {
                    Origin::Request(value) if joined => {
                        found.entry(value).or_default().insert(sink.clone());
                    }
                    Origin::Request(_) => {}
                    Origin::Param(param) => {
                        let Some(function) = scope.function else {
                            continue;
                        };
                        let qname = function.qname.as_str();
                        if !seen.insert((qname, param, joined, sink.clone())) {
                            continue;
                        }
                        for (caller, bound) in callers.get(qname).into_iter().flatten() {
                            let mut bound = bound.iter();
                            if let Some((_, value)) = bound.find(|(name, _)| *name == param) {
                                pending.push((*caller, value, joined, sink.clone()));
                            }
                        }
                    }
                }
            }
        }
        found
            .into_iter()
            .map(|(value, sinks)| finding(value, sinks, severity))
            .collect()
    }

    /// Origins of the parts of a path, and whether each follows a join.
    fn trace(&self, scope: Scope<'a>, path: &'a Expr, joined: bool) -> Vec<(Origin<'a>, bool)> {
        let mut found = Vec::new();
        let mut pending = vec![(path, joined)];
        let mut seen = BTreeSet::new();
        while let Some((expr, joined)) = pending.pop() {
            if !seen.insert((std::ptr::from_ref(expr), joined)) || self.is_guarded(scope, expr) {
                continue;
            }
            if self.is_request_value(scope, expr) {
                let text = scope.module.text_of(expr).to_string();
                found.push((request_value(scope, expr, text), joined));
                continue;
            }
            if let (Expr::Name(name), Some(function)) = (expr, scope.function) {
                if let Some(param) = parameter(function, name.id.as_str()) {
                    let name = param.name().as_str();
                    let from_route = self.route_params.get(function.qname.as_str());
                    found.push(if from_route.is_some_and(|params| params.contains(name)) {
                        (request_value(scope, param, name.to_string()), joined)
                    } else {
                        (Origin::Param(name), joined)
                    });
                }
            }
            for (part, joins) in self.parts(scope, expr) {
                pending.push((part, joined || joins));
            }
        }
        found
    }

    fn is_guarded(&self, scope: Scope, expr: &Expr) -> bool {
        let guarded = scope
            .function
            .and_then(|function| self.guarded.get(function.qname.as_str()));
        guarded.is_some_and(|names| dotted(expr).is_some_and(|name| names.contains(&name)))
    }

    /// Expressions whose text is kept in the path that `expr` evaluates to, and whether
    /// each is joined to something before it. Text that follows other text inside one
    /// path component is left out: `prefix_../x` names no existing directory.
    fn parts(&self, scope: Scope<'a>, expr: &'a Expr) -> Vec<(&'a Expr, bool)> {
        let join = |first: Option<&'a Expr>, rest: &'a [Expr]| {
            let first = first.map(|expr| (expr, false));
            let rest = rest.iter().filter(|expr| !expr.is_starred_expr());
            Vec::from_iter(first.into_iter().chain(rest.map(|expr| (expr, true))))
        };
        match expr {
            Expr::Name(name) => {
                let values = self.program.local_values(scope, name.id.as_str());
                let same_function = values.filter(|(_, at)| {
                    at.function.map(|f| &f.qname) == scope.function.map(|f| &f.qname)
                });
                let (values, _) = same_function.unwrap_or((&[], scope));
                values.iter().map(|value| (*value, false)).collect()
            }
            Expr::Await(inner) => vec![(&inner.value, false)],
            Expr::Named(named) => vec![(&named.value, false)],
            Expr::BoolOp(op) => op.values.iter().map(|value| (value, false)).collect(),
            Expr::If(cond) => vec![(&*cond.body, false), (&*cond.orelse, false)],
            Expr::Attribute(attr) if attr.attr.as_str() == "parent" => vec![(&attr.value, false)],
            Expr::Subscript(item) if item.slice.is_slice_expr() => vec![(&item.value, false)],
            Expr::BinOp(op) if op.op == Operator::Div => {
                vec![(&op.left, false), (&op.right, true)]
            }
            Expr::BinOp(op) if op.op == Operator::Add => {
                let mut parts = vec![(&*op.left, false)];
                let before = match &*op.left {
                    Expr::BinOp(inner) if inner.op == Operator::Add => &*inner.right,
                    other => other,
                };
                let separates = string_literal(before).is_some_and(ends_component)
                    || self.program.resolve(scope, before).as_deref() == Some("os.sep");
                if separates {
                    parts.push((&op.right, true));
                }
                parts
            }
            Expr::FString(text) => {
                let mut parts = Vec::new();
                let mut before = Some(false);
                for element in text.value.elements() {
                    before = match element {
                        InterpolatedStringElement::Literal(literal) => {
                            ends_component(&literal.value).then_some(true)
                        }
                        InterpolatedStringElement::Interpolation(value) => {
                            parts.extend(before.map(|joins| (&*value.expression, joins)));
                            None
                        }
                    };
                }
                parts
            }
            Expr::Call(call) => {
                let args = &call.arguments.args;
                match self.program.resolve(scope, &call.func).as_deref() {
                    Some(
                        "os.path.join" | "pathlib.Path" | "pathlib.PurePath" | "pathlib.PosixPath",
                    ) => return join(args.first(), args.get(1..).unwrap_or_default()),
                    Some(
                        "str"
                        | "os.fspath"
                        | "os.path.abspath"
                        | "os.path.normpath"
                        | "os.path.realpath"
                        | "os.path.expanduser"
                        | "os.path.dirname"
                        | "urllib.parse.unquote",
                    ) => return join(args.first(), &[]),
                    _ => {}
                }
                if let Some((callee, bound)) = self.program.run_by(scope, call) {
                    let returned = self.returned.get(callee.qname.as_str());
                    let returned = returned.into_iter().flatten();
                    return returned
                        .filter_map(|(param, joined)| {
                            let (_, value) = bound.iter().find(|(name, _)| name == param)?;
                            Some((*value, *joined))
                        })
                        .collect();
                }
                let Expr::Attribute(method) = &*call.func else {
                    return Vec::new();
                };
                match method.attr.as_str() {
                    "joinpath" => join(Some(&method.value), args),
                    "resolve" | "absolute" | "expanduser" | "strip" | "lstrip" | "rstrip"
                    | "lower" | "upper" | "encode" | "decode" | "as_posix" | "with_suffix"
                    | "removeprefix" => join(Some(&method.value), &[]),
                    // `name.replace("/", "_")` and `name.replace("..", "")` sanitize.
                    "replace"
                        if args
                            .first()
                            .and_then(string_literal)
                            .is_some_and(|old| !old.contains(['/', '\\', '.'])) =>
                    {
                        join(Some(&method.value), &[])
                    }
                    _ => Vec::new(),
                }
            }
            _ => Vec::new(),
        }
    }

    /// Names whose text is kept in `expr`.
    fn path_names(&self, scope: Scope<'a>, expr: &'a Expr, names: &mut BTreeSet<String>) {
        let mut pending = vec![expr];
        let mut seen = BTreeSet::new();
        while let Some(expr) = pending.pop() {
            if seen.insert(std::ptr::from_ref(expr)) {
                names.extend(dotted(expr));
                pending.extend(self.parts(scope, expr).into_iter().map(|(part, _)| part));
            }
        }
    }

    fn is_request_value(&self, scope: Scope<'a>, expr: &'a Expr) -> bool {
        match expr {
            Expr::Attribute(attr) => match self.object(scope, &attr.value) {
                Some(Object::Upload) => attr.attr.as_str() == "filename",
                Some(Object::Model(class)) => {
                    is_free_text_field(self.program, &class, attr.attr.as_str())
                }
                _ => false,
            },
            Expr::Subscript(item) => self.object(scope, &item.value) == Some(Object::Values),
            Expr::Call(call) => matches!(&*call.func, Expr::Attribute(method)
                if method.attr.as_str() == "get"
                    && self.object(scope, &method.value) == Some(Object::Values)),
            _ => false,
        }
    }

    /// The part of a request that an expression stands for.
    fn object(&self, scope: Scope<'a>, expr: &'a Expr) -> Option<Object> {
        let mut pending = vec![(expr, Vec::<&str>::new())];
        let mut seen = BTreeSet::new();
        // Follow assignments to the request, keeping the accesses made on the way.
        while let Some((expr, mut accesses)) = pending.pop() {
            if !seen.insert(std::ptr::from_ref(expr)) {
                continue;
            }
            let root = match expr {
                Expr::Name(name) => {
                    let param = scope.function.and_then(|f| parameter(f, name.id.as_str()));
                    match param {
                        Some(param) => self.annotated(scope, param),
                        None => self.flask_request(scope, expr),
                    }
                }
                Expr::Attribute(_) => self.flask_request(scope, expr),
                _ => None,
            };
            if let Some(root) = root {
                return accesses.iter().rev().try_fold(root, access);
            }
            match expr {
                Expr::Name(name) => {
                    let id = name.id.as_str();
                    let values = self.parts(scope, expr).into_iter().map(|(value, _)| value);
                    let iterated = loop_iterable(scope, id);
                    pending.extend(values.map(|value| (value, accesses.clone())));
                    if let Some(iterated) = iterated {
                        accesses.push("[]");
                        pending.push((iterated, accesses));
                    }
                }
                Expr::Await(inner) => pending.push((&inner.value, accesses)),
                Expr::Named(named) => pending.push((&named.value, accesses)),
                Expr::BoolOp(op) => {
                    pending.extend(op.values.iter().map(|value| (value, accesses.clone())));
                }
                Expr::Attribute(attr) => {
                    accesses.push(attr.attr.as_str());
                    pending.push((&attr.value, accesses));
                }
                Expr::Subscript(item) => {
                    accesses.push("[]");
                    pending.push((&item.value, accesses));
                }
                Expr::Call(call) => {
                    if let Expr::Attribute(method) = &*call.func {
                        accesses.push(match method.attr.as_str() {
                            "get" | "getlist" | "values" => "[]",
                            other => other,
                        });
                        pending.push((&method.value, accesses));
                    }
                }
                _ => {}
            }
        }
        None
    }

    fn flask_request(&self, scope: Scope<'a>, expr: &Expr) -> Option<Object> {
        let name = self.program.resolve(scope, expr)?;
        matches!(name.as_str(), "flask.request" | "quart.request").then_some(Object::Request)
    }

    fn annotated(&self, scope: Scope<'a>, param: &'a ParameterWithDefault) -> Option<Object> {
        let annotation = param.annotation()?;
        let function = scope.function?;
        let enclosing = function.enclosing(self.program);
        let is_route = self.route_params.contains_key(function.qname.as_str());
        let mut pending = vec![annotation];
        while let Some(expr) = pending.pop() {
            match expr {
                Expr::Name(_) | Expr::Attribute(_) => {
                    let name = self.program.resolve(enclosing, expr)?;
                    let (module, class) = name.rsplit_once('.').unwrap_or(("", &name));
                    let package = module.split('.').next().unwrap_or(module);
                    match (package, class) {
                        ("fastapi" | "starlette", "UploadFile") | ("werkzeug", "FileStorage") => {
                            return Some(Object::Upload);
                        }
                        ("fastapi" | "starlette" | "aiohttp" | "flask", "Request") => {
                            return Some(Object::Request);
                        }
                        _ if is_route && is_model(self.program, &name) => {
                            return Some(Object::Model(name));
                        }
                        _ => {}
                    }
                }
                Expr::Subscript(item) => pending.push(&item.slice),
                Expr::Tuple(items) => pending.extend(&items.elts),
                Expr::BinOp(op) => pending.extend([&*op.left, &*op.right]),
                _ => {}
            }
        }
        None
    }

    /// Path operands of a call that reads, writes, creates or deletes a file.
    fn sinks(&self, scope: Scope<'a>, call: &'a ExprCall) -> Vec<(String, &'a Expr)> {
        let name = self.program.resolve(scope, &call.func);
        let name = name.as_deref().unwrap_or_default();
        let operands = match name {
            "open" | "io.open" | "aiofiles.open" => vec![argument(call, 0, "file")],
            "os.open" | "os.remove" | "os.unlink" | "os.rmdir" | "os.mkdir" | "shutil.rmtree" => {
                vec![argument(call, 0, "path")]
            }
            "os.makedirs" => vec![argument(call, 0, "name")],
            "os.rename" | "os.replace" | "shutil.move" | "shutil.copy" | "shutil.copy2"
            | "shutil.copyfile" | "shutil.copytree" => {
                vec![argument(call, 0, "src"), argument(call, 1, "dst")]
            }
            "flask.send_file" => vec![argument(call, 0, "path_or_file")],
            "fastapi.responses.FileResponse"
            | "starlette.responses.FileResponse"
            | "aiohttp.web.FileResponse" => vec![argument(call, 0, "path")],
            _ => {
                let Expr::Attribute(method) = &*call.func else {
                    return Vec::new();
                };
                match method.attr.as_str() {
                    "write_text" | "write_bytes" | "read_text" | "read_bytes" | "unlink"
                    | "mkdir" | "rmdir" | "touch" | "open" => {
                        return vec![(format!("Path.{}", method.attr), &method.value)];
                    }
                    "save" if self.object(scope, &method.value) == Some(Object::Upload) => {
                        let target = argument(call, 0, "dst");
                        let target = target.map(|path| ("FileStorage.save".to_string(), path));
                        return target.into_iter().collect();
                    }
                    _ => return Vec::new(),
                }
            }
        };
        let api = name.rsplit_once(".FileResponse");
        let api = api.map_or(name, |_| "FileResponse");
        let operands = operands.into_iter().flatten();
        operands.map(|path| (api.to_string(), path)).collect()
    }

    /// Names of a function that something tests, looks up or sanitizes.
    fn guards(&self, function: &'a Function<'a>) -> BTreeSet<String> {
        let scope = function.scope();
        let mut guards = Vec::new();
        for_each_stmt(scope.body(), &mut |stmt| match stmt {
            Stmt::If(branch) => {
                let tests = branch.elif_else_clauses.iter().map(|clause| &clause.test);
                for test in std::iter::once(&*branch.test).chain(tests.flatten()) {
                    self.tested(scope, test, is_normalization(branch), &mut guards);
                    if leaves(stmt) {
                        self.looked_up(scope, test, &mut guards);
                    }
                }
            }
            Stmt::While(s) => self.tested(scope, &s.test, false, &mut guards),
            Stmt::Assert(s) => self.tested(scope, &s.test, false, &mut guards),
            Stmt::Assign(assign) => {
                // `name = clean(name)`
                for target in &assign.targets {
                    let Expr::Name(target) = target else { continue };
                    let mut kept = BTreeSet::new();
                    for (part, _) in self.parts(scope, &assign.value) {
                        self.path_names(scope, part, &mut kept);
                    }
                    kept.extend(dotted(&assign.value));
                    let name = target.id.as_str();
                    if mentions(&*assign.value, name) && !kept.contains(name) {
                        guards.push(&assign.targets[0]);
                    }
                }
            }
            _ => {}
        });
        for expr in expressions(scope.body()) {
            match expr {
                Expr::If(cond) => self.tested(scope, &cond.test, false, &mut guards),
                Expr::ListComp(comp) => {
                    for test in comp.generators.iter().flat_map(|clause| &clause.ifs) {
                        self.tested(scope, test, false, &mut guards);
                    }
                }
                Expr::Call(call) => {
                    let name = match &*call.func {
                        Expr::Name(name) => name.id.as_str(),
                        Expr::Attribute(attr) => attr.attr.as_str(),
                        _ => continue,
                    };
                    if is_containment_test(name) || is_validator(name) {
                        guards.extend(operands(call));
                    }
                }
                _ => {}
            }
        }
        let mut names = BTreeSet::new();
        for guard in guards {
            self.path_names(scope, guard, &mut names);
        }
        names
    }

    /// Operands that a condition compares or passes to a predicate.
    fn tested(
        &self,
        scope: Scope<'a>,
        test: &'a Expr,
        only_normalizes: bool,
        guards: &mut Vec<&'a Expr>,
    ) {
        for expr in super::syntax::subexpressions(test) {
            match expr {
                Expr::Compare(compare) => {
                    let presence = compare
                        .ops
                        .iter()
                        .all(|op| matches!(op, CmpOp::Is | CmpOp::IsNot))
                        || compare.operands.iter().any(|operand| {
                            operand.is_none_literal_expr() || string_literal(operand) == Some("")
                        });
                    if !presence {
                        guards.extend(&compare.operands);
                    }
                }
                Expr::Call(call) => {
                    let name = self.program.resolve(scope, &call.func);
                    let name = name.as_deref().unwrap_or_default();
                    let method = match &*call.func {
                        Expr::Attribute(attr) => attr.attr.as_str(),
                        _ => name,
                    };
                    let says_nothing = matches!(
                        method,
                        "exists"
                            | "isfile"
                            | "isdir"
                            | "is_file"
                            | "is_dir"
                            | "endswith"
                            | "len"
                            | "isinstance"
                            | "hasattr"
                            | "bool"
                            | "str"
                            | "get"
                            | "strip"
                            | "lower"
                            | "join"
                            | "splitext"
                            | "split"
                            | "Path"
                            | "guess_type"
                    ) || only_normalizes && method == "startswith";
                    if !says_nothing {
                        guards.extend(operands(call));
                    }
                }
                _ => {}
            }
        }
    }

    /// `record = find(name)` followed by `if not record: raise ...`: only names of
    /// existing records continue.
    fn looked_up(&self, scope: Scope<'a>, test: &'a Expr, guards: &mut Vec<&'a Expr>) {
        for expr in super::syntax::subexpressions(test) {
            let Expr::Name(name) = expr else { continue };
            let Some((values, _)) = self.program.local_values(scope, name.id.as_str()) else {
                continue;
            };
            for value in values {
                let value = match value {
                    Expr::Await(inner) => &inner.value,
                    other => *other,
                };
                if let Expr::Call(call) = value {
                    let keeps_text = !self.parts(scope, value).is_empty()
                        || self.is_request_value(scope, value)
                        || !self.sinks(scope, call).is_empty();
                    if !keeps_text {
                        guards.extend(&call.arguments.args);
                        guards.extend(call.arguments.keywords.iter().map(|kw| &kw.value));
                    }
                }
            }
        }
    }
}

fn finding(value: RequestValue, sinks: BTreeSet<Sink>, severity: CheckSeverity) -> Finding {
    let first = sinks.first().unwrap();
    let others = match sinks.len() - 1 {
        0 => String::new(),
        1 => " and 1 other place".to_string(),
        n => format!(" and {n} other places"),
    };
    let mut finding = Finding::new(
        CHECK,
        "request_path_traversal",
        severity,
        &first.file,
        first.line,
        first.column,
        &first.function,
        vec![first.function.clone(), value.text.clone()],
        format!(
            "{}() uses a path that contains '{}' from a request ({}:{}){others}, and nothing checks that the path stays inside its directory; a value with '../' or an absolute path reaches other files",
            first.api, value.text, value.file, value.line,
        ),
        None,
    );
    let source = EvidenceStep {
        caller: value.function,
        callee: value.text,
        file: value.file,
        line: value.line,
        column: value.column,
        confidence: EdgeConfidence::Plausible,
    };
    let sinks = sinks.into_iter().map(|sink| EvidenceStep {
        caller: sink.function,
        callee: sink.api,
        file: sink.file,
        line: sink.line,
        column: sink.column,
        confidence: EdgeConfidence::Plausible,
    });
    finding.evidence = std::iter::once(source).chain(sinks).collect();
    finding
}

fn request_value<'a>(scope: Scope, node: &impl Ranged, text: String) -> Origin<'a> {
    let (line, column) = scope.module.position(node);
    Origin::Request(RequestValue {
        file: scope.module.file.clone(),
        line,
        column,
        text,
        function: scope.name(),
    })
}

fn parameter<'a>(function: &Function<'a>, name: &str) -> Option<&'a ParameterWithDefault> {
    let mut params = function.def.parameters.iter_non_variadic_params();
    params.find(|param| param.name().as_str() == name)
}

fn ends_component(text: &str) -> bool {
    text.ends_with(['/', '\\'])
}

/// Receiver and arguments of a call, with lists taken apart.
fn operands(call: &ExprCall) -> Vec<&Expr> {
    let receiver = match &*call.func {
        Expr::Attribute(method) => Some(&*method.value),
        _ => None,
    };
    let keywords = call.arguments.keywords.iter().map(|kw| &kw.value);
    let args = receiver.into_iter().chain(&call.arguments.args);
    let operands = args.chain(keywords);
    // `commonpath([root, path])`
    let items = operands.flat_map(|operand| match operand {
        Expr::List(list) => list.elts.iter().collect(),
        Expr::Tuple(tuple) => tuple.elts.iter().collect(),
        other => vec![other],
    });
    items.collect()
}

fn is_containment_test(function: &str) -> bool {
    matches!(
        function,
        "relative_to" | "is_relative_to" | "commonpath" | "commonprefix" | "samefile" | "UUID"
    )
}

/// Whether a function of any library is named as one that rejects bad values.
fn is_validator(function: &str) -> bool {
    let name = function.to_ascii_lowercase();
    let words = [
        "valid", "check", "ensure", "safe", "sanit", "secure", "verify", "assert",
    ];
    words.iter().any(|word| name.contains(word))
}

/// Whether some branch raises, returns or moves on.
fn leaves(stmt: &Stmt) -> bool {
    suites(stmt).iter().any(|suite| {
        matches!(
            suite.last(),
            Some(Stmt::Raise(_) | Stmt::Return(_) | Stmt::Continue(_) | Stmt::Break(_))
        )
    })
}

/// `if name.startswith(prefix): name = name[len(prefix):]`
fn is_normalization(branch: &StmtIf) -> bool {
    branch.elif_else_clauses.is_empty() && branch.body.iter().all(Stmt::is_assign_stmt)
}

/// The iterable of the `for` loop that binds `name`.
fn loop_iterable<'a>(scope: Scope<'a>, name: &str) -> Option<&'a Expr> {
    let mut found = None;
    for_each_stmt(scope.body(), &mut |stmt| {
        if let Stmt::For(s) = stmt {
            if matches!(&*s.target, Expr::Name(target) if target.id.as_str() == name) {
                found = found.or(Some(&*s.iter));
            }
        }
    });
    found
}

/// What reading an attribute, an item or a method result of `object` gives.
fn access(object: Object, name: &&str) -> Option<Object> {
    match (object, *name) {
        (
            Object::Request,
            "args" | "form" | "values" | "json" | "get_json" | "query_params" | "query" | "post",
        ) => Some(Object::Values),
        (Object::Request, "files") => Some(Object::Values),
        // An uploaded file in a form. Text values are recognized before this.
        (Object::Values, "[]") => Some(Object::Upload),
        // `request.json` is a method in Starlette, and `files` may be a list of uploads.
        (Object::Upload, "[]") => Some(Object::Upload),
        _ => None,
    }
}

/// Handler parameters that take unrestricted text from the request, or `None` if the
/// function is not a route handler.
fn route_params<'a>(
    program: &'a Program<'a>,
    function: &'a Function<'a>,
) -> Option<BTreeSet<&'a str>> {
    let mut found = None;
    for decorator in &function.def.decorator_list {
        let Expr::Call(call) = &decorator.expression else {
            continue;
        };
        let Expr::Attribute(method) = &*call.func else {
            continue;
        };
        let is_flask_style = method.attr.as_str() == "route";
        if !matches!(
            method.attr.as_str(),
            "route" | "api_route" | "get" | "post" | "put" | "patch" | "delete"
        ) {
            continue;
        }
        let path = argument(call, 0, "path").and_then(string_literal);
        let Some(path) = path.filter(|path| path.is_empty() || path.starts_with('/')) else {
            continue;
        };
        let params: &mut BTreeSet<&str> = found.get_or_insert_default();
        for param in function.def.parameters.iter_non_variadic_params() {
            let name = param.name().as_str();
            let takes_slashes = path.contains(&format!("{{{name}:path}}"))
                || path.contains(&format!("<path:{name}>"));
            let is_segment = path.contains(&format!("{{{name}}}"))
                || path.contains(&format!("{{{name}:"))
                || path.contains(&format!("<{name}>"))
                || path.contains(&format!(":{name}>"));
            let from_body = !is_flask_style
                && !is_segment
                && param.annotation().is_some_and(is_free_text)
                && param.default().is_none_or(|default| {
                    let Expr::Call(call) = default else {
                        return true;
                    };
                    let source = program.resolve(function.enclosing(program), &call.func);
                    let source = source.unwrap_or_default();
                    !(source.ends_with("Depends") || source.ends_with("Security"))
                        && !is_restricted(call)
                });
            if takes_slashes || from_body {
                params.insert(name);
            }
        }
    }
    found
}

/// `Query(pattern=...)` and similar.
fn is_restricted(call: &ExprCall) -> bool {
    keyword(call, "pattern").is_some() || keyword(call, "regex").is_some()
}

/// `str`, `Optional[str]`, `str | None` or `Annotated[str, ...]` without a pattern.
fn is_free_text(annotation: &Expr) -> bool {
    match annotation {
        Expr::Name(name) => name.id.as_str() == "str",
        Expr::BinOp(op) => is_free_text(&op.left) || is_free_text(&op.right),
        Expr::Subscript(item) => {
            let wrapper = dotted(&item.value).unwrap_or_default();
            match wrapper.rsplit('.').next().unwrap_or_default() {
                "Optional" => is_free_text(&item.slice),
                "Union" => item
                    .slice
                    .as_tuple_expr()
                    .is_some_and(|items| items.elts.iter().any(is_free_text)),
                "Annotated" => item.slice.as_tuple_expr().is_some_and(|items| {
                    let (first, rest) = items.elts.split_first().unwrap();
                    let known = ["Form", "Body", "Query", "Path", "File", "Field", "Doc"];
                    is_free_text(first)
                        && rest.iter().all(|metadata| {
                            matches!(metadata, Expr::Call(call) if !is_restricted(call)
                            && dotted(&call.func).is_some_and(|name| {
                                known.contains(&name.rsplit('.').next().unwrap_or_default())
                            }))
                        })
                }),
                _ => false,
            }
        }
        _ => false,
    }
}

fn is_model(program: &Program, class: &str) -> bool {
    program.classes.contains_key(class)
        && program.ancestors(class).iter().any(|base| {
            matches!(
                base.as_str(),
                "pydantic.BaseModel" | "pydantic.main.BaseModel" | "sqlmodel.SQLModel"
            )
        })
}

/// Whether a model field is text that no validator of the model restricts.
fn is_free_text_field(program: &Program, class: &str, field: &str) -> bool {
    for ancestor in program.ancestors(class) {
        let Some(Class { def, .. }) = program.classes.get(&ancestor) else {
            continue;
        };
        let has_validator = def.body.iter().any(|stmt| {
            matches!(stmt, Stmt::FunctionDef(method) if method.decorator_list.iter().any(|d| {
                let Expr::Call(call) = &d.expression else { return false };
                let name = dotted(&call.func).unwrap_or_default();
                name.ends_with("model_validator")
                    || name.ends_with("root_validator")
                    || name.ends_with("validator")
                        && call.arguments.args.iter().any(|arg| {
                            matches!(string_literal(arg), Some(name) if name == field || name == "*")
                        })
            }))
        });
        if has_validator {
            return false;
        }
        for stmt in &def.body {
            let Stmt::AnnAssign(assign) = stmt else {
                continue;
            };
            if matches!(&*assign.target, Expr::Name(name) if name.id.as_str() == field) {
                let default = assign.value.as_deref().and_then(Expr::as_call_expr);
                return is_free_text(&assign.annotation) && !default.is_some_and(is_restricted);
            }
        }
    }
    false
}
