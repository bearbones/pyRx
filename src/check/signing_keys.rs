//! Signing keys that fall back to a string literal from the source code.
use super::evidence::EvidenceStep;
use super::source::{self, Module, dotted};
use super::syntax::{
    Class, Program, Scope, argument, calls, expressions, for_each_stmt, keyword, string_literal,
    subexpressions,
};
use super::{CheckSeverity, Finding};
use crate::graph::ProgramIndex;
use crate::model::EdgeConfidence;
use ruff_python_ast::{CmpOp, Expr, ExprCall, Stmt};
use ruff_text_size::{Ranged, TextRange, TextSize};
use std::collections::{BTreeMap, BTreeSet};

const CHECK: &str = "signing-key-fallback";

/// `os.getenv("NAME", "literal")` and equivalents.
struct Fallback<'a> {
    variable: String,
    literal: &'a str,
    at: &'a Expr,
    scope: Scope<'a>,
    /// Expressions that hand the default on, nearest to it first.
    steps: Vec<Value<'a>>,
}

/// An expression evaluated in a scope.
type Value<'a> = (&'a Expr, Scope<'a>);

/// A literal that replaces a missing value, and the expression that says so: an
/// environment read, an `or`, or a settings field.
type Default<'a> = (&'a str, Value<'a>);

/// A key that some code gives to a signing API.
struct Key<'a> {
    value: Value<'a>,
    api: String,
    /// Where the API gets the key.
    given: Value<'a>,
}

impl<'a> Key<'a> {
    fn new(value: &'a Expr, scope: Scope<'a>, api: impl Into<String>) -> Self {
        Self {
            value: (value, scope),
            api: api.into(),
            given: (value, scope),
        }
    }
}

pub(super) fn check(
    index: &ProgramIndex,
    severity: CheckSeverity,
) -> (Vec<Finding>, BTreeMap<String, String>) {
    let sources = source::Sources::load(index, |_| true);
    let findings = findings(&Program::new(index, &sources), severity);
    (findings, sources.unavailable)
}

fn findings<'a>(program: &'a Program<'a>, severity: CheckSeverity) -> Vec<Finding> {
    let rejected = Rejected::new(program);
    // Uses by the position of the default. Each use is a path from the default to an API.
    let mut found: BTreeMap<(String, u32, u32), Report> = BTreeMap::new();
    for scope in program.scopes().filter(|s| !is_development(&s.module.file)) {
        for key in signing_keys(program, scope) {
            for fallback in fallbacks(program, key.value) {
                let file = &fallback.scope.module.file;
                if is_development(file) || rejected.refuses(program, &key, &fallback) {
                    continue;
                }
                let (line, column) = fallback.scope.module.position(fallback.at);
                let position = (file.clone(), line, column);
                let given = step(key.given, &key.api);
                let use_position = (given.file.clone(), given.line, given.column);
                let steps = fallback
                    .steps
                    .iter()
                    .map(|value| step(*value, "the default"));
                let report = found.entry(position).or_insert_with(|| Report {
                    owner: fallback.scope.name(),
                    variables: BTreeSet::new(),
                    uses: BTreeMap::new(),
                });
                report.variables.insert(fallback.variable);
                let path = report
                    .uses
                    .entry(use_position)
                    .or_insert_with(|| SigningPath {
                        steps: Vec::new(),
                        signing: given,
                    });
                let signing = &path.signing;
                path.steps.extend(steps.filter(|step| {
                    let at = (&step.file, step.line, step.column);
                    at != (&signing.file, signing.line, signing.column)
                        && at != (file, line, column)
                }));
            }
        }
    }
    found
        .into_iter()
        .map(|(position, report)| report.finding(position, severity))
        .collect()
}

/// A default that becomes a key.
struct Report {
    /// Scope that contains the default.
    owner: String,
    /// Variables that must all be unset for the default to count.
    variables: BTreeSet<String>,
    /// Steps from the default to each place that signs with it, by that place.
    uses: BTreeMap<(String, u32, u32), SigningPath>,
}

/// Several variables can lead to one signing step, which always comes last.
struct SigningPath {
    steps: Vec<EvidenceStep>,
    signing: EvidenceStep,
}

impl Report {
    fn finding(self, (file, line, column): (String, u32, u32), severity: CheckSeverity) -> Finding {
        let Self {
            owner,
            variables,
            uses,
        } = self;
        #[expect(
            clippy::unwrap_used,
            reason = "a report is created only when adding a signing path and paths are never removed"
        )]
        let first = &uses.values().next().unwrap().signing;
        let others = match uses.len() - 1 {
            0 => String::new(),
            1 => " and 1 other place".to_string(),
            n => format!(" and {n} other places"),
        };
        let names = Vec::from_iter(variables.iter().map(|name| format!("'{name}'")));
        let names = names.join(" and ");
        let (verb, whose) = match variables.len() {
            1 => ("is", "its"),
            _ => ("are", "their"),
        };
        let target = Vec::from_iter(variables).join(",");
        let mut finding = Finding::new(
            CHECK,
            "signing_key_fallback",
            severity,
            &file,
            line,
            column,
            &owner,
            vec![owner.clone(), target],
            format!(
                "When {names} {verb} unset, {whose} string default from the source code becomes the key for {} ({}:{}){others}; anyone who can read the source can forge signatures",
                first.callee, first.file, first.line,
            ),
            None,
        );
        let mut seen = BTreeSet::new();
        let steps = uses
            .into_values()
            .flat_map(|path| path.steps.into_iter().chain([path.signing]));
        finding.evidence = steps
            .filter(|step| {
                seen.insert((
                    step.file.clone(),
                    step.line,
                    step.column,
                    step.callee.clone(),
                ))
            })
            .collect();
        finding
    }
}

fn step((expr, scope): Value, callee: &str) -> EvidenceStep {
    let (line, column) = scope.module.position(expr);
    EvidenceStep {
        caller: scope.name(),
        callee: callee.to_string(),
        file: scope.module.file.clone(),
        line,
        column,
        confidence: EdgeConfidence::Plausible,
    }
}

/// Sample, test and local-development files legitimately carry throwaway keys.
fn is_development(file: &str) -> bool {
    file.split(['/', '.']).any(|part| {
        matches!(
            part.to_ascii_lowercase().as_str(),
            "dev"
                | "development"
                | "local"
                | "localdev"
                | "test"
                | "tests"
                | "testing"
                | "e2e"
                | "ci"
                | "demo"
                | "demos"
                | "example"
                | "examples"
                | "sample"
                | "samples"
                | "docs"
                | "docs_src"
                | "benchmark"
                | "benchmarks"
                | "conftest"
                | "sandbox"
        ) || part.starts_with("test_")
    }) || file.ends_with("_demo.py")
        || file.ends_with("_example.py")
}

/// Keys that `scope` gives to signing APIs, also in the class bodies inside it.
fn signing_keys<'a>(program: &'a Program<'a>, scope: Scope<'a>) -> Vec<Key<'a>> {
    let mut keys = Vec::new();
    let mut bodies = vec![(scope.body(), None)];
    // Values by the application that they are assigned to.
    let mut settings: BTreeMap<Option<String>, (&str, Vec<&Expr>)> = BTreeMap::new();
    for_each_stmt(scope.body(), &mut |stmt| {
        if let Stmt::ClassDef(def) = stmt {
            keys.extend(class_keys(program, scope, def));
            bodies.push((&def.body, Some(def)));
        }
        let (targets, value) = match stmt {
            Stmt::Assign(assign) => (&*assign.targets, &*assign.value),
            Stmt::AnnAssign(assign) => match &assign.value {
                Some(value) => (std::slice::from_ref(&*assign.target), &**value),
                None => return,
            },
            _ => return,
        };
        for target in targets {
            if let Some(name) = framework_key(program, scope, target) {
                // `app.config["SECRET_KEY"]` and `app.secret_key` are the same setting.
                let owner = match target {
                    Expr::Attribute(attr) => dotted(&attr.value),
                    Expr::Subscript(item) => dotted(&item.value)
                        .map(|config| config.trim_end_matches(".config").to_string()),
                    _ => None,
                };
                let (_, values) = settings.entry(owner).or_insert((name, Vec::new()));
                values.push(value);
            }
        }
    });
    for (name, values) in settings.into_values() {
        let values = reaching(&values, scope, None).into_iter();
        keys.extend(values.map(|value| Key::new(value, scope, name)));
    }
    for (body, class) in bodies {
        for expr in expressions(body) {
            let Expr::Call(call) = expr else { continue };
            for value in config_object_keys(program, scope, call) {
                keys.push(Key {
                    value,
                    api: "Flask's SECRET_KEY".to_string(),
                    given: (expr, scope),
                });
            }
            let Some((key, api)) = call_key(program, scope, call) else {
                continue;
            };
            // Names of the class body hide those of the module.
            let own = match (key, class) {
                (Expr::Name(name), Some(def)) => class_attribute(def, name.id.as_str()),
                _ => None,
            };
            keys.push(Key {
                value: (own.unwrap_or(key), scope),
                api,
                given: (key, scope),
            });
        }
    }
    keys
}

/// The key argument of a call of a signing API, with the API's name.
fn call_key<'a>(
    program: &'a Program<'a>,
    scope: Scope<'a>,
    call: &'a ExprCall,
) -> Option<(&'a Expr, String)> {
    if matches!(&*call.func, Expr::Attribute(method) if method.attr.as_str() == "add_middleware") {
        let middleware = program.resolve(scope, call.arguments.args.first()?)?;
        let key = keyword(call, "secret_key")?;
        return middleware
            .ends_with(".SessionMiddleware")
            .then(|| (key, "SessionMiddleware".to_string()));
    }
    let callee = program.resolve(scope, &call.func)?;
    let key = match callee.as_str() {
        "jwt.encode" | "jose.jwt.encode" | "jose.jws.sign" => argument(call, 1, "key"),
        "jwt.decode" | "jose.jwt.decode" | "jose.jws.verify" if verifies_with_secret(call) => {
            argument(call, 1, "key")
        }
        "authlib.jose.jwt.encode" => argument(call, 2, "key"),
        "authlib.jose.jwt.decode" => argument(call, 1, "key"),
        "hmac.new" | "hmac.digest" | "cryptography.fernet.Fernet" => argument(call, 0, "key"),
        _ => match constructor(program, &callee).as_deref() {
            Some("JWTStrategy") => argument(call, 0, "secret"),
            Some(
                "Serializer"
                | "TimedSerializer"
                | "URLSafeSerializer"
                | "URLSafeTimedSerializer"
                | "Signer"
                | "TimestampSigner",
            ) => argument(call, 0, "secret_key"),
            Some("SessionMiddleware") => argument(call, 1, "secret_key"),
            _ => None,
        },
    };
    Some((key?, format!("{callee}()")))
}

/// Whether a call that verifies a token may use a shared secret. The key of an
/// asymmetric algorithm is public, and some calls do not verify at all.
fn verifies_with_secret(call: &ExprCall) -> bool {
    let algorithms = argument(call, 2, "algorithms").map(elements);
    let only_public = algorithms.is_some_and(|names| {
        !names.is_empty()
            && names
                .iter()
                .all(|name| string_literal(name).is_some_and(|name| !name.starts_with("HS")))
    });
    let is_false = |expr: &Expr| matches!(expr, Expr::BooleanLiteral(value) if !value.value);
    let unverified = argument(call, 3, "verify").is_some_and(is_false)
        || matches!(argument(call, 3, "options"), Some(Expr::Dict(options))
        if options.items.iter().any(|item| {
            item.key.as_ref().and_then(string_literal) == Some("verify_signature")
                && is_false(&item.value)
        }));
    !only_public && !unverified
}

/// The library class that `callee` constructs, directly or through project subclasses.
fn constructor(program: &Program, callee: &str) -> Option<String> {
    program.ancestors(callee).into_iter().find_map(|class| {
        let (package, name) = class.rsplit_once('.')?;
        let root = package.split('.').next()?;
        matches!(
            root,
            "itsdangerous" | "fastapi_users" | "starlette" | "fastapi"
        )
        .then(|| name.to_string())
    })
}

fn is_flask_config(program: &Program, scope: Scope, expr: &Expr) -> bool {
    matches!(expr, Expr::Attribute(config)
        if config.attr.as_str() == "config" && is_flask(program, scope, &config.value))
}

fn is_flask(program: &Program, scope: Scope, app: &Expr) -> bool {
    named_values(program, scope, app).iter().any(|(value, at)| {
        matches!(value, Expr::Call(call)
            if program.resolve(*at, &call.func).as_deref() == Some("flask.Flask"))
    })
}

/// Values that a local, module-level or imported name may have where `expr` reads it.
fn named_values<'a>(program: &'a Program<'a>, scope: Scope<'a>, expr: &Expr) -> Vec<Value<'a>> {
    let local = match expr {
        Expr::Name(name) => program.local_values(scope, name.id.as_str()),
        _ => None,
    };
    if let Some((values, at)) = local {
        let is_same_scope = scope.function.map(|f| &f.qname) == at.function.map(|f| &f.qname);
        let values = reaching(values, at, is_same_scope.then(|| expr.range()));
        return values.into_iter().map(|value| (value, at)).collect();
    }
    let read = scope
        .function
        .is_none()
        .then(|| (scope.module, expr.range()));
    let name = program.resolve(scope, expr);
    name.map_or(Vec::new(), |name| constant_values(program, &name, read))
}

/// Values that a module-level name may have at a position in a module, or once its
/// module has run.
fn constant_values<'a>(
    program: &'a Program<'a>,
    name: &str,
    read: Option<(&Module, TextRange)>,
) -> Vec<Value<'a>> {
    // Files of two source roots may define the same module.
    let mut by_file: BTreeMap<&str, (Scope, Vec<&Expr>)> = BTreeMap::new();
    for constant in program.constant(name).unwrap_or_default() {
        let (value, at) = at_module(constant);
        let (_, values) = by_file.entry(&at.module.file).or_insert((at, Vec::new()));
        values.push(value);
    }
    let mut found = Vec::new();
    for (at, values) in by_file.into_values() {
        let read = read.filter(|(module, _)| module.file == at.module.file);
        let values = reaching(&values, at, read.map(|(_, range)| range));
        found.extend(values.into_iter().map(|value| (value, at)));
    }
    found
}

/// The values that a name assigned in `scope` may have at `read`, or at the end of the
/// scope. Assignments that a later one always overwrites are left out.
fn reaching<'a>(values: &[&'a Expr], scope: Scope<'a>, read: Option<TextRange>) -> Vec<&'a Expr> {
    let mut always = BTreeSet::new();
    let mut is_repeated = false;
    for stmt in scope.body() {
        match stmt {
            Stmt::Assign(assign) => {
                always.insert(assign.value.start());
            }
            Stmt::AnnAssign(assign) => {
                always.extend(assign.value.as_deref().map(Ranged::start));
            }
            Stmt::For(_) | Stmt::While(_) => {
                is_repeated |= read.is_some_and(|read| stmt.range().contains_range(read));
            }
            _ => {}
        }
    }
    // Functions assign to `global` names at any time.
    let is_in_order = |value: &Expr| {
        scope.body().iter().any(|stmt| {
            !matches!(stmt, Stmt::FunctionDef(_)) && stmt.range().contains_range(value.range())
        })
    };
    let mut kept: Vec<&Expr> = Vec::new();
    for value in values {
        if is_in_order(value) {
            if read.is_some_and(|read| value.end() > read.start()) && !is_repeated {
                continue;
            }
            if always.contains(&value.start()) {
                kept.retain(|earlier| !is_in_order(earlier));
            }
        }
        kept.push(value);
    }
    kept
}

/// `SECRET_KEY` of the class or module that `app.config.from_object(...)` loads. The
/// object may be a parameter with a default, as in `create_app(config=Config)`.
fn config_object_keys<'a>(
    program: &'a Program<'a>,
    scope: Scope<'a>,
    call: &'a ExprCall,
) -> Vec<Value<'a>> {
    let Expr::Attribute(method) = &*call.func else {
        return Vec::new();
    };
    if method.attr.as_str() != "from_object" || !is_flask_config(program, scope, &method.value) {
        return Vec::new();
    }
    let Some(object) = call.arguments.args.first() else {
        return Vec::new();
    };
    let default = scope.function.and_then(|function| {
        let Expr::Name(name) = object else {
            return None;
        };
        let mut params = function.def.parameters.iter_non_variadic_params();
        params
            .find(|param| param.parameter.name.as_str() == name.id.as_str())?
            .default
            .as_deref()
    });
    let (object, at) = match (default, scope.function) {
        (Some(default), Some(function)) => (default, function.enclosing(program)),
        _ => (object, scope),
    };
    let name = match string_literal(object) {
        Some(path) => Some(program.canonical(path)),
        None => program.resolve(at, object),
    };
    let Some(name) = name else {
        return Vec::new();
    };
    let assigned = constant_values(program, &format!("{name}.SECRET_KEY"), None);
    if !assigned.is_empty() {
        return assigned;
    }
    let ancestors = program.ancestors(&name);
    let mut classes = ancestors
        .iter()
        .filter_map(|name| program.classes.get(name));
    let value = classes.find_map(|Class { def, module }| {
        let value = class_attribute(def, "SECRET_KEY")?;
        Some(at_module(&(value, module)))
    });
    value.into_iter().collect()
}

/// Flask and Django settings that sign sessions and tokens.
fn framework_key(program: &Program, scope: Scope, target: &Expr) -> Option<&'static str> {
    match target {
        // A Django settings module defines both names at module level.
        Expr::Name(name) if name.id.as_str() == "SECRET_KEY" && scope.function.is_none() => {
            (!program
                .constant(&format!("{}.INSTALLED_APPS", scope.module.name))
                .unwrap_or_default()
                .is_empty())
            .then_some("Django's SECRET_KEY")
        }
        Expr::Attribute(attr)
            if attr.attr.as_str() == "secret_key" && is_flask(program, scope, &attr.value) =>
        {
            Some("Flask's secret_key")
        }
        Expr::Subscript(item)
            if string_literal(&item.slice) == Some("SECRET_KEY")
                && is_flask_config(program, scope, &item.value) =>
        {
            Some("Flask's SECRET_KEY")
        }
        _ => None,
    }
}

/// `fastapi_users` managers take their token secrets from class attributes.
fn class_keys<'a>(
    program: &'a Program<'a>,
    scope: Scope<'a>,
    def: &'a ruff_python_ast::StmtClassDef,
) -> Vec<Key<'a>> {
    let class = match scope.function {
        Some(function) => format!("{}.{}", function.qname, def.name),
        None => format!("{}.{}", scope.module.name, def.name),
    };
    if !program
        .ancestors(&class)
        .iter()
        .any(|base| base.starts_with("fastapi_users.") && base.ends_with(".BaseUserManager"))
    {
        return Vec::new();
    }
    ["reset_password_token_secret", "verification_token_secret"]
        .into_iter()
        .filter_map(|name| {
            let value = class_attribute(def, name)?;
            Some(Key::new(value, scope, format!("BaseUserManager.{name}")))
        })
        .collect()
}

fn class_attribute<'a>(def: &'a ruff_python_ast::StmtClassDef, name: &str) -> Option<&'a Expr> {
    super::syntax::assignments(&def.body)
        .into_iter()
        .rfind(|(target, _)| *target == name)
        .map(|(_, value)| value)
}

fn at_module<'a>((value, module): &(&'a Expr, &'a Module)) -> (&'a Expr, Scope<'a>) {
    (
        value,
        Scope {
            module,
            function: None,
        },
    )
}

/// Trace a key back to environment reads with a string default: their own, or a
/// literal later in an `or` around them.
fn fallbacks<'a>(program: &'a Program<'a>, key: Value<'a>) -> Vec<Fallback<'a>> {
    // Every value seen, with the position of the one that led to it.
    let mut values: Vec<(Value, Option<usize>)> = vec![(key, None)];
    let mut pending: Vec<(usize, Option<Default>)> = vec![(0, None)];
    let mut seen = BTreeSet::new();
    let mut found = Vec::new();
    while let Some((position, otherwise)) = pending.pop() {
        let ((expr, scope), _) = values[position];
        let context = otherwise.map(|(_, (at, _))| std::ptr::from_ref(at));
        if !seen.insert((std::ptr::from_ref(expr), context)) {
            continue;
        }
        let mut follow = |value: Value<'a>, otherwise| {
            values.push((value, Some(position)));
            (values.len() - 1, otherwise)
        };
        if let Expr::BoolOp(op) = expr {
            if op.op.is_and() {
                continue;
            }
            let mut otherwise = otherwise;
            let mut operands = Vec::new();
            for value in op.values.iter().rev() {
                if is_never_empty(program, scope, value) {
                    // Nothing after this operand is evaluated.
                    operands.clear();
                    otherwise = string_literal(value).map(|literal| (literal, (expr, scope)));
                } else {
                    operands.push(follow((value, scope), otherwise));
                }
            }
            pending.extend(operands);
            continue;
        }
        match sources(program, scope, expr) {
            Origin::Variable { name, default } => {
                let own = default.filter(|(literal, _)| !literal.trim().is_empty());
                if let Some((literal, (at, scope))) = own.or(otherwise) {
                    let mut steps = Vec::new();
                    let mut next = Some(position);
                    while let Some((value, from)) = next.map(|position| values[position]) {
                        steps.push(value);
                        next = from;
                    }
                    found.push(Fallback {
                        variable: name,
                        literal,
                        at,
                        scope,
                        steps,
                    });
                }
            }
            Origin::Values(sources) => {
                pending.extend(
                    sources
                        .into_iter()
                        .rev()
                        .map(|value| follow(value, otherwise)),
                );
            }
        }
    }
    found
}

/// Whether the left side of an `or` always decides its value.
fn is_never_empty(program: &Program, scope: Scope, expr: &Expr) -> bool {
    match expr {
        Expr::Call(call) => program.resolve(scope, &call.func).is_some_and(|callee| {
            callee.starts_with("secrets.")
                || callee.starts_with("uuid.")
                || callee == "os.urandom"
                || callee.ends_with(".Fernet.generate_key")
        }),
        _ => string_literal(expr).is_some_and(|literal| !literal.trim().is_empty()),
    }
}

enum Origin<'a> {
    Variable {
        name: String,
        default: Option<Default<'a>>,
    },
    /// Expressions of which one gives the value. Empty if the value is unknown.
    Values(Vec<Value<'a>>),
}

/// Where the value of `expr` comes from, one step back.
fn sources<'a>(program: &'a Program<'a>, scope: Scope<'a>, expr: &'a Expr) -> Origin<'a> {
    let values = match expr {
        Expr::If(cond) => vec![(&*cond.body, scope), (&*cond.orelse, scope)],
        Expr::Call(call) => return called(program, scope, expr, call),
        Expr::Await(awaited) => vec![(&*awaited.value, scope)],
        Expr::Name(_) => named_values(program, scope, expr),
        Expr::Attribute(attr) => {
            let values = named_values(program, scope, expr);
            if values.is_empty() {
                let name = attr.attr.as_str();
                let Some(instance) = instance(program, scope, &attr.value) else {
                    return Origin::Values(Vec::new());
                };
                // `Settings(secret=...)` replaces the default of the field.
                if let Some((call, at)) = instance.made_by {
                    if let Some(value) = keyword(call, name) {
                        return Origin::Values(vec![(value, at)]);
                    }
                }
                return attribute(program, &instance.class, name);
            }
            values
        }
        _ => Vec::new(),
    };
    Origin::Values(values)
}

fn called<'a>(
    program: &'a Program<'a>,
    scope: Scope<'a>,
    whole: &'a Expr,
    call: &'a ExprCall,
) -> Origin<'a> {
    if let Expr::Attribute(attr) = &*call.func {
        if matches!(
            attr.attr.as_str(),
            "encode" | "strip" | "get_secret_value" | "decode"
        ) {
            return Origin::Values(vec![(&attr.value, scope)]);
        }
    }
    if let Some(function) = program.callee(scope, call) {
        let returned = program.returned(function).into_iter().flatten();
        return Origin::Values(returned.map(|value| (value, function.scope())).collect());
    }
    let Some(callee) = program.resolve(scope, &call.func) else {
        return Origin::Values(Vec::new());
    };
    if let Some((name, default)) = environment_read(program, scope, &callee, call) {
        let is_computed = default.is_some_and(|default| {
            string_literal(default).is_none() && is_never_empty(program, scope, default)
        });
        if is_computed {
            return Origin::Values(Vec::new());
        }
        return Origin::Variable {
            name: name.to_string(),
            default: default
                .and_then(string_literal)
                .map(|literal| (literal, (whole, scope))),
        };
    }
    if matches!(callee.as_str(), "str" | "bytes")
        || callee.ends_with(".SecretStr")
        || callee.ends_with(".Secret")
    {
        let wrapped = call.arguments.args.first();
        return Origin::Values(wrapped.map(|value| (value, scope)).into_iter().collect());
    }
    Origin::Values(Vec::new())
}

/// Variable name and default of a call that reads one environment variable.
fn environment_read<'a>(
    program: &'a Program<'a>,
    scope: Scope<'a>,
    callee: &str,
    call: &'a ExprCall,
) -> Option<(&'a str, Option<&'a Expr>)> {
    if matches!(callee, "os.getenv" | "os.environ.get") {
        let name = argument(call, 0, "key").and_then(string_literal)?;
        return Some((name, argument(call, 1, "default")));
    }
    let name = call.arguments.args.first().and_then(string_literal)?;
    let is_reader = |callee: &str| {
        matches!(
            callee,
            "decouple.config" | "environ.Env" | "environs.Env" | "starlette.config.Config"
        )
    };
    let reader = match &*call.func {
        Expr::Attribute(attr) if attr.attr.as_str() == "str" => &attr.value,
        other => other,
    };
    let known = is_reader(callee)
        || program.resolve(scope, reader).is_some_and(|name| {
            program
                .constant(&name)
                .unwrap_or_default()
                .iter()
                .any(|(value, module)| {
                    let at = Scope {
                        module,
                        function: None,
                    };
                    matches!(value, Expr::Call(made)
                    if program.resolve(at, &made.func).is_some_and(|made| is_reader(&made)))
                })
        });
    // environs takes the default positionally; the others accept both forms.
    known.then(|| (name, argument(call, 1, "default")))
}

/// An object used as `settings.KEY`, `self.KEY` or `get_settings().KEY`.
struct Instance<'a> {
    class: String,
    /// The constructor call, if it is known.
    made_by: Option<(&'a ExprCall, Scope<'a>)>,
}

fn instance<'a>(
    program: &'a Program<'a>,
    scope: Scope<'a>,
    expr: &'a Expr,
) -> Option<Instance<'a>> {
    let is_class = |name: &String| program.classes.contains_key(name);
    let constructed = |(value, at): Value<'a>| {
        let Expr::Call(call) = value else { return None };
        let callee = program.resolve(at, &call.func)?;
        if is_class(&callee) {
            return Some(Instance {
                class: callee,
                made_by: Some((call, at)),
            });
        }
        let function = program.functions.get(&callee)?;
        let returned = function.def.returns.as_deref()?;
        let class = program.resolve(function.enclosing(program), returned)?;
        is_class(&class).then_some(Instance {
            class,
            made_by: None,
        })
    };
    let of_class = |class: String| Instance {
        class,
        made_by: None,
    };
    match expr {
        Expr::Name(name) if matches!(name.id.as_str(), "self" | "cls") => {
            scope.function?.class.clone().map(of_class)
        }
        Expr::Name(_) | Expr::Attribute(_) => {
            let class = program.resolve(scope, expr).filter(is_class);
            class.map(of_class).or_else(|| {
                let values = named_values(program, scope, expr);
                values.into_iter().find_map(constructed)
            })
        }
        Expr::Call(_) => constructed((expr, scope)),
        _ => None,
    }
}

/// Values of an instance or class attribute, or the variable of a pydantic settings
/// field.
fn attribute<'a>(program: &'a Program<'a>, class: &str, name: &str) -> Origin<'a> {
    let ancestors = program.ancestors(class);
    let is_settings = ancestors
        .iter()
        .any(|base| base.starts_with("pydantic") && base.ends_with(".BaseSettings"));
    for ancestor in &ancestors {
        let Some(Class { def, module }) = program.classes.get(ancestor) else {
            continue;
        };
        let at = Scope {
            module,
            function: None,
        };
        // An instance attribute hides that of the class.
        let mut stored = Vec::new();
        for stmt in &def.body {
            let Stmt::FunctionDef(method) = stmt else {
                continue;
            };
            let Some(function) = program
                .functions
                .get(&format!("{ancestor}.{}", method.name))
            else {
                continue;
            };
            let mut values = Vec::new();
            for_each_stmt(&method.body, &mut |stmt| {
                let is_attribute = |target: &Expr| {
                    matches!(target, Expr::Attribute(attr) if attr.attr.as_str() == name
                        && matches!(&*attr.value, Expr::Name(base) if base.id.as_str() == "self"))
                };
                let value = match stmt {
                    Stmt::Assign(assign) if assign.targets.iter().any(is_attribute) => {
                        Some(&*assign.value)
                    }
                    Stmt::AnnAssign(assign) if is_attribute(&assign.target) => {
                        assign.value.as_deref()
                    }
                    _ => None,
                };
                values.extend(value);
            });
            let values = reaching(&values, function.scope(), None).into_iter();
            stored.extend(values.map(|value| (value, function.scope())));
        }
        if !stored.is_empty() {
            return Origin::Values(stored);
        }
        if let Some(value) = class_attribute(def, name) {
            let default = match value {
                Expr::Call(field)
                    if program
                        .resolve(at, &field.func)
                        .is_some_and(|callee| callee.ends_with(".Field")) =>
                {
                    argument(field, 0, "default")
                }
                other => Some(other),
            };
            if let (true, Some(literal)) = (is_settings, default.and_then(string_literal)) {
                return Origin::Variable {
                    name: settings_variable(program, &ancestors, name, value),
                    default: Some((literal, (value, at))),
                };
            }
            return Origin::Values(default.map(|value| (value, at)).into_iter().collect());
        }
    }
    Origin::Values(Vec::new())
}

/// Name of the environment variable that a pydantic settings field reads.
fn settings_variable(program: &Program, classes: &[String], field: &str, value: &Expr) -> String {
    if let Expr::Call(call) = value {
        let alias = ["validation_alias", "alias", "env"];
        let mut alias = alias.iter().filter_map(|name| keyword(call, name));
        if let Some(name) = alias.find_map(string_literal) {
            return name.to_string();
        }
    }
    let mut prefix = "";
    for Class { def, .. } in classes
        .iter()
        .filter_map(|class| program.classes.get(class))
    {
        // `model_config = SettingsConfigDict(env_prefix=...)` or `class Config`.
        let config = match class_attribute(def, "model_config") {
            Some(Expr::Call(call)) => keyword(call, "env_prefix"),
            _ => def.body.iter().find_map(|stmt| match stmt {
                Stmt::ClassDef(inner) if inner.name.as_str() == "Config" => {
                    class_attribute(inner, "env_prefix")
                }
                _ => None,
            }),
        };
        if let Some(found) = config.and_then(string_literal) {
            prefix = found;
            break;
        }
    }
    format!("{prefix}{field}").to_ascii_uppercase()
}

/// Defaults that the program refuses or replaces, as in
/// `if SECRET == "changeme": raise ...`: each literal with the name compared to it.
struct Rejected<'a> {
    comparisons: BTreeSet<(&'a str, String)>,
    /// Functions that return early instead, with the end of the `if`. This protects only
    /// the code after it.
    returns: BTreeSet<(&'a str, &'a str, String, TextSize)>,
}

impl<'a> Rejected<'a> {
    fn new(program: &'a Program<'a>) -> Self {
        let mut comparisons = BTreeSet::new();
        let mut returns = BTreeSet::new();
        // Names passed to each parameter.
        let mut arguments: BTreeMap<(&str, &str), BTreeSet<String>> = BTreeMap::new();
        for scope in program.scopes().filter(|s| !is_development(&s.module.file)) {
            for call in calls(scope) {
                let Some((callee, bound)) = program.run_by(scope, call) else {
                    continue;
                };
                for (param, value) in bound {
                    let names = arguments.entry((&callee.qname, param)).or_default();
                    names.extend(identity(program, scope, value));
                }
            }
        }
        for scope in program.scopes().filter(|s| !is_development(&s.module.file)) {
            for_each_stmt(scope.body(), &mut |stmt| {
                let Stmt::If(branch) = stmt else { return };
                let others = branch.elif_else_clauses.iter();
                let others = others.filter_map(|clause| clause.test.as_ref());
                let tests = std::iter::once(&*branch.test).chain(others);
                for expr in tests.flat_map(subexpressions) {
                    let Expr::Compare(compare) = expr else {
                        continue;
                    };
                    let [left, right] = &*compare.operands else {
                        continue;
                    };
                    for (key, other) in [(left, right), (right, left)] {
                        let Some(name) = last_name(key) else { continue };
                        for literal in literals(program, scope, other) {
                            // The first branch whose condition the default does not fail.
                            let clauses = branch.elif_else_clauses.iter();
                            let clauses =
                                clauses.map(|clause| (clause.test.as_ref(), &clause.body));
                            let mut clauses =
                                std::iter::once((Some(&*branch.test), &branch.body)).chain(clauses);
                            let taken = clauses.find(|(test, _)| {
                                test.is_none_or(|test| {
                                    holds(program, scope, test, name, literal) == Some(true)
                                })
                            });
                            let Some((_, suite)) = taken else { continue };
                            if refuses(program, scope, suite, key) {
                                let names = known_as(program, scope, key, &arguments);
                                let names = names.into_iter().map(|name| (literal, name));
                                comparisons.extend(names);
                            } else if let (Some(function), Some(Stmt::Return(_))) =
                                (scope.function, suite.last())
                            {
                                let names = identity(program, scope, key);
                                returns.extend(
                                    names.map(|name| (&*function.qname, literal, name, stmt.end())),
                                );
                            }
                        }
                    }
                }
            });
        }
        Self {
            comparisons,
            returns,
        }
    }

    /// Whether a comparison of the variable, or of a name on the way from the default to
    /// the signing API, refuses the default.
    fn refuses(&self, program: &'a Program<'a>, key: &Key<'a>, fallback: &Fallback<'a>) -> bool {
        let mut names = vec![format!(".{}", fallback.variable)];
        for (expr, scope) in &fallback.steps {
            names.extend(identity(program, *scope, expr));
            // The name that the default is assigned to.
            let assigned = super::syntax::assignments(scope.body());
            let targets = assigned.iter().filter(|(_, value)| value == expr);
            names.extend(targets.map(|(name, _)| owned_by(*scope, name)));
        }
        // Expressions evaluated after an early return.
        let later = fallback.steps.iter().chain([&key.given]);
        let returned = self.returns.iter().filter(|(function, literal, _, end)| {
            *literal == fallback.literal
                && later.clone().any(|(expr, scope)| {
                    scope.function.is_some_and(|at| at.qname == *function) && *end <= expr.start()
                })
        });
        let returned = BTreeSet::from_iter(returned.map(|(_, _, name, _)| name));
        names.into_iter().any(|name| {
            returned.contains(&name) || self.comparisons.contains(&(fallback.literal, name))
        })
    }
}

/// Name of a key that is the same wherever the key is used: a qualified name, or the
/// attribute or item alone if its object is unknown.
fn identity<'a>(program: &'a Program<'a>, scope: Scope<'a>, expr: &'a Expr) -> Option<String> {
    if let Expr::Name(name) = expr {
        let name = name.id.as_str();
        if let Some((_, at)) = program.local_values(scope, name) {
            return Some(owned_by(at, name));
        }
    }
    let resolved = program.resolve(scope, expr);
    let constant = resolved.filter(|name| program.constant(name).is_some());
    constant.or_else(|| last_name(expr).map(|name| format!(".{name}")))
}

fn owned_by(scope: Scope, name: &str) -> String {
    match scope.function {
        Some(function) => format!("{}.{name}", function.qname),
        None => format!("{}.{name}", scope.module.name),
    }
}

fn is_parameter(scope: Scope, expr: &Expr) -> bool {
    scope.function.is_some_and(|function| {
        let mut params = function.def.parameters.iter();
        expr.as_name_expr()
            .is_some_and(|name| params.any(|param| param.name().as_str() == name.id.as_str()))
    })
}

/// Names of the keys that `expr` may stand for. A parameter stands for its arguments, and
/// for the field that a pydantic validator checks.
fn known_as<'a>(
    program: &'a Program<'a>,
    scope: Scope<'a>,
    expr: &'a Expr,
    arguments: &BTreeMap<(&str, &str), BTreeSet<String>>,
) -> BTreeSet<String> {
    let mut names = BTreeSet::from_iter(identity(program, scope, expr));
    let (Some(function), true, Some(name)) =
        (scope.function, is_parameter(scope, expr), last_name(expr))
    else {
        return names;
    };
    for decorator in &function.def.decorator_list {
        if let Expr::Call(call) = &decorator.expression {
            let decorated = program.resolve(function.enclosing(program), &call.func);
            if decorated.is_some_and(|name| name.ends_with("validator")) {
                let fields = call.arguments.args.iter().filter_map(string_literal);
                names.extend(fields.map(|field| format!(".{field}")));
            }
        }
    }
    let passed = arguments.get(&(function.qname.as_str(), name));
    names.extend(passed.into_iter().flatten().cloned());
    names
}

/// Value of a condition when the key `name` has the value `literal`. Other parts of an
/// `and` count as true: many programs refuse a default only in production.
fn holds(program: &Program, scope: Scope, test: &Expr, name: &str, literal: &str) -> Option<bool> {
    let evaluate = |expr| holds(program, scope, expr, name, literal);
    match test {
        Expr::BoolOp(op) => {
            let values = Vec::from_iter(op.values.iter().map(evaluate));
            let decides = op.op.is_or();
            let is_known = values.iter().any(Option::is_some);
            if values.contains(&Some(decides)) {
                Some(decides)
            } else if is_known && (op.op.is_and() || !values.contains(&None)) {
                Some(!decides)
            } else {
                None
            }
        }
        Expr::UnaryOp(op) if op.op.is_not() => evaluate(&op.operand).map(|value| !value),
        Expr::Compare(compare) => {
            let ([op], [left, right]) = (&*compare.ops, &*compare.operands) else {
                return None;
            };
            let expected = match op {
                CmpOp::Eq | CmpOp::In => true,
                CmpOp::NotEq | CmpOp::NotIn => false,
                _ => return None,
            };
            let other = match (
                last_name(left) == Some(name),
                last_name(right) == Some(name),
            ) {
                (true, _) => right,
                (_, true) => left,
                _ => return None,
            };
            let is_equal = literals(program, scope, other).contains(&literal);
            Some(is_equal == expected)
        }
        _ => (last_name(test) == Some(name)).then_some(true),
    }
}

/// Whether a suite raises, exits or assigns a new value to the key. A new value for a
/// parameter does not change the key of the caller.
fn refuses(program: &Program, scope: Scope, suite: &[Stmt], key: &Expr) -> bool {
    suite.iter().any(|stmt| match stmt {
        Stmt::Raise(_) => true,
        Stmt::Assign(assign) => {
            let mut targets = assign.targets.iter();
            !is_parameter(scope, key) && targets.any(|target| last_name(target) == last_name(key))
        }
        Stmt::Expr(expr) => matches!(&*expr.value, Expr::Call(call) if matches!(
            program.resolve(scope, &call.func).as_deref(),
            Some("sys.exit" | "exit" | "os._exit")
        )),
        _ => false,
    })
}

fn last_name(expr: &Expr) -> Option<&str> {
    match expr {
        Expr::Name(name) => Some(name.id.as_str()),
        Expr::Attribute(attr) => Some(attr.attr.as_str()),
        Expr::Subscript(item) => string_literal(&item.slice),
        _ => None,
    }
}

/// Strings in a comparison operand: a literal, a collection, or a constant that holds
/// one of them.
fn literals<'a>(program: &'a Program<'a>, scope: Scope<'a>, expr: &'a Expr) -> Vec<&'a str> {
    let direct = Vec::from_iter(elements(expr).into_iter().filter_map(string_literal));
    if !direct.is_empty() {
        return direct;
    }
    let values = named_values(program, scope, expr);
    let values = values.into_iter().flat_map(|(value, _)| match value {
        Expr::Call(call) => {
            let name = last_name(&call.func).unwrap_or_default();
            let is_collection = matches!(name, "frozenset" | "set" | "tuple" | "list");
            let items = call.arguments.args.first().filter(|_| is_collection);
            items.map(elements).unwrap_or_default()
        }
        other => elements(other),
    });
    values.filter_map(string_literal).collect()
}

fn elements(expr: &Expr) -> Vec<&Expr> {
    match expr {
        Expr::Tuple(items) => items.elts.iter().collect(),
        Expr::List(items) => items.elts.iter().collect(),
        Expr::Set(items) => items.elts.iter().collect(),
        other => vec![other],
    }
}
