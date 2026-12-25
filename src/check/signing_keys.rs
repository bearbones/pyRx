//! Signing keys that fall back to a string literal from the source code.
use super::evidence::EvidenceStep;
use super::source::{self, Module, suites};
use super::syntax::{
    Class, Program, Scope, ancestors, argument, expressions, for_each_stmt, keyword, string_literal,
};
use super::{CheckSeverity, Finding};
use crate::graph::ProgramIndex;
use crate::model::EdgeConfidence;
use ruff_python_ast::{Expr, ExprCall, Stmt};
use std::collections::{BTreeMap, BTreeSet};

const CHECK: &str = "signing-key-fallback";

/// `os.getenv("NAME", "literal")` and equivalents.
struct Fallback<'a> {
    variable: String,
    literal: &'a str,
    at: &'a Expr,
    scope: Scope<'a>,
}

/// An expression evaluated in a scope.
type Value<'a> = (&'a Expr, Scope<'a>);

/// A literal that replaces a missing value, and the expression that says so: an
/// environment read, an `or`, or a settings field.
type Default<'a> = (&'a str, Value<'a>);

struct Use {
    api: String,
    scope: String,
    file: String,
    line: u32,
    column: u32,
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
    let rejected = rejected_literals(program);
    let mut found: BTreeMap<(String, u32, u32), (Fallback, Vec<Use>)> = BTreeMap::new();
    for scope in program.scopes().filter(|s| !is_development(&s.module.file)) {
        for ((key, at), api) in signing_keys(program, scope) {
            let Some(fallback) = fallback(program, at, key) else {
                continue;
            };
            if is_development(&fallback.scope.module.file) || rejected.contains(fallback.literal) {
                continue;
            }
            let (line, column) = fallback.scope.module.position(fallback.at);
            let (use_line, use_column) = at.module.position(key);
            found
                .entry((fallback.scope.module.file.clone(), line, column))
                .or_insert_with(|| (fallback, Vec::new()))
                .1
                .push(Use {
                    api,
                    scope: at.name(),
                    file: at.module.file.clone(),
                    line: use_line,
                    column: use_column,
                });
        }
    }
    found
        .into_iter()
        .map(|((file, line, column), (fallback, mut uses))| {
            uses.sort_by(|a, b| (&a.file, a.line, a.column).cmp(&(&b.file, b.line, b.column)));
            let owner = fallback.scope.name();
            let first = &uses[0];
            let others = match uses.len() - 1 {
                0 => String::new(),
                1 => " and 1 other place".to_string(),
                n => format!(" and {n} other places"),
            };
            let mut finding = Finding::new(
                CHECK,
                "signing_key_fallback",
                severity,
                &file,
                line,
                column,
                &owner,
                vec![owner.clone(), fallback.variable.clone()],
                format!(
                    "When '{}' is unset, its string default from the source code becomes the key for {} ({}:{}){others}; anyone who can read the source can forge signatures",
                    fallback.variable, first.api, first.file, first.line,
                ),
                None,
            );
            finding.evidence = uses
                .iter()
                .map(|site| EvidenceStep {
                    caller: site.scope.clone(),
                    callee: site.api.clone(),
                    file: site.file.clone(),
                    line: site.line,
                    column: site.column,
                    confidence: EdgeConfidence::Plausible,
                })
                .collect();
            finding
        })
        .collect()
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
        ) || part.starts_with("test_")
    })
}

/// Keys that `scope` gives to signing APIs, with the API's name.
fn signing_keys<'a>(program: &'a Program<'a>, scope: Scope<'a>) -> Vec<(Value<'a>, String)> {
    let mut keys = Vec::new();
    for expr in expressions(scope.body()) {
        let Expr::Call(call) = expr else { continue };
        if let Some(key) = config_object_key(program, scope, call) {
            keys.push((key, "Flask's SECRET_KEY".to_string()));
        }
        let Some(callee) = program.resolve(scope, &call.func) else {
            continue;
        };
        if callee.ends_with(".add_middleware") {
            let middleware = call.arguments.args.first();
            if middleware
                .and_then(|m| program.resolve(scope, m))
                .is_some_and(|m| m.ends_with(".SessionMiddleware"))
            {
                let key = keyword(call, "secret_key");
                keys.extend(key.map(|key| ((key, scope), "SessionMiddleware".to_string())));
            }
            continue;
        }
        let key = match callee.as_str() {
            "jwt.encode" | "jwt.decode" | "jose.jwt.encode" | "jose.jwt.decode"
            | "jose.jws.sign" | "jose.jws.verify" => argument(call, 1, "key"),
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
        keys.extend(key.map(|key| ((key, scope), format!("{callee}()"))));
    }
    for_each_stmt(scope.body(), &mut |stmt| {
        if let Stmt::Assign(assign) = stmt {
            for target in &assign.targets {
                if let Some(name) = framework_key(program, scope, target) {
                    keys.push(((&assign.value, scope), name.to_string()));
                }
            }
        }
        if let Stmt::ClassDef(def) = stmt {
            keys.extend(class_keys(program, scope, def));
        }
    });
    keys
}

/// The library class that `callee` constructs, directly or through project subclasses.
fn constructor(program: &Program, callee: &str) -> Option<String> {
    ancestors(program.index, callee)
        .into_iter()
        .find_map(|class| {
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

/// Values assigned to a local, module-level or imported name.
fn named_values<'a>(program: &'a Program<'a>, scope: Scope<'a>, expr: &Expr) -> Vec<Value<'a>> {
    let local = match expr {
        Expr::Name(name) => program.local_values(scope, name.id.as_str()),
        _ => None,
    };
    if let Some((values, at)) = local {
        return values.iter().map(|value| (*value, at)).collect();
    }
    let name = program.resolve(scope, expr);
    let values = name.and_then(|name| program.constant(&name));
    values.unwrap_or_default().iter().map(at_module).collect()
}

/// `SECRET_KEY` of the class or module that `app.config.from_object(...)` loads. The
/// object may be a parameter with a default, as in `create_app(config=Config)`.
fn config_object_key<'a>(
    program: &'a Program<'a>,
    scope: Scope<'a>,
    call: &'a ExprCall,
) -> Option<Value<'a>> {
    let Expr::Attribute(method) = &*call.func else {
        return None;
    };
    if method.attr.as_str() != "from_object" || !is_flask_config(program, scope, &method.value) {
        return None;
    }
    let object = call.arguments.args.first()?;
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
        Some(path) => program.canonical(path),
        None => program.resolve(at, object)?,
    };
    let assigned = program.constant(&format!("{name}.SECRET_KEY"));
    if let Some(last) = assigned.and_then(<[_]>::last) {
        return Some(at_module(last));
    }
    ancestors(program.index, &name).iter().find_map(|class| {
        let Class { def, module } = program.classes.get(class)?;
        Some(at_module(&(class_attribute(def, "SECRET_KEY")?, module)))
    })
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
) -> Vec<(Value<'a>, String)> {
    let class = match scope.function {
        Some(function) => format!("{}.{}", function.qname, def.name),
        None => format!("{}.{}", scope.module.name, def.name),
    };
    if !ancestors(program.index, &class)
        .iter()
        .any(|base| base.starts_with("fastapi_users.") && base.ends_with(".BaseUserManager"))
    {
        return Vec::new();
    }
    ["reset_password_token_secret", "verification_token_secret"]
        .into_iter()
        .filter_map(|name| {
            Some((
                (class_attribute(def, name)?, scope),
                format!("BaseUserManager.{name}"),
            ))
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

/// Trace a key back to an environment read with a string default: its own, or a
/// literal later in an `or` around it.
fn fallback<'a>(program: &'a Program<'a>, scope: Scope<'a>, key: &'a Expr) -> Option<Fallback<'a>> {
    let mut pending: Vec<(Value, Option<Default>)> = vec![((key, scope), None)];
    let mut seen = BTreeSet::new();
    while let Some(((expr, scope), otherwise)) = pending.pop() {
        let context = otherwise.map(|(_, (at, _))| std::ptr::from_ref(at));
        if !seen.insert((std::ptr::from_ref(expr), context)) {
            continue;
        }
        let sources = match expr {
            Expr::BoolOp(op) if op.op.is_or() => {
                let mut otherwise = otherwise;
                for value in op.values.iter().rev() {
                    match string_literal(value) {
                        Some(literal) if !literal.trim().is_empty() => {
                            otherwise = Some((literal, (expr, scope)));
                        }
                        _ => pending.push(((value, scope), otherwise)),
                    }
                }
                continue;
            }
            _ => sources(program, scope, expr),
        };
        match sources {
            Origin::Variable { name, default } => {
                let own = default.filter(|(literal, _)| !literal.trim().is_empty());
                if let Some((literal, (at, scope))) = own.or(otherwise) {
                    return Some(Fallback {
                        variable: name,
                        literal,
                        at,
                        scope,
                    });
                }
            }
            Origin::Values(values) => {
                pending.extend(values.into_iter().rev().map(|value| (value, otherwise)));
            }
        }
    }
    None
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
        Expr::Subscript(item) => {
            let is_environ = program.resolve(scope, &item.value).as_deref() == Some("os.environ");
            if let (true, Some(name)) = (is_environ, string_literal(&item.slice)) {
                return Origin::Variable {
                    name: name.to_string(),
                    default: None,
                };
            }
            Vec::new()
        }
        Expr::Name(_) => named_values(program, scope, expr),
        Expr::Attribute(attr) => {
            let values = named_values(program, scope, expr);
            if values.is_empty() {
                let class = instance_class(program, scope, &attr.value);
                return class.map_or(Origin::Values(Vec::new()), |class| {
                    attribute(program, &class, attr.attr.as_str())
                });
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
    let Some(callee) = program.resolve(scope, &call.func) else {
        return Origin::Values(Vec::new());
    };
    if let Some((name, default)) = environment_read(program, scope, &callee, call) {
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
    let mut returned = Vec::new();
    if let Some(function) = program.functions.get(&callee) {
        for_each_stmt(&function.def.body, &mut |stmt| {
            if let Stmt::Return(ret) = stmt {
                returned.extend(ret.value.as_deref().map(|value| (value, function.scope())));
            }
        });
    }
    Origin::Values(returned)
}

/// Variable name and default of a call that reads one environment variable.
fn environment_read<'a>(
    program: &'a Program<'a>,
    scope: Scope<'a>,
    callee: &str,
    call: &'a ExprCall,
) -> Option<(&'a str, Option<&'a Expr>)> {
    let name = call.arguments.args.first().and_then(string_literal)?;
    if matches!(callee, "os.getenv" | "os.environ.get") {
        return Some((name, argument(call, 1, "default")));
    }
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

/// Class of an object used as `settings.KEY`, `self.KEY` or `get_settings().KEY`.
fn instance_class<'a>(
    program: &'a Program<'a>,
    scope: Scope<'a>,
    expr: &'a Expr,
) -> Option<String> {
    let constructed = |value: &'a Expr, at: Scope<'a>| {
        let Expr::Call(call) = value else { return None };
        let callee = program.resolve(at, &call.func)?;
        if program.classes.contains_key(&callee) {
            return Some(callee);
        }
        let function = program.functions.get(&callee)?;
        let at = Scope {
            module: function.module,
            function: None,
        };
        let class = program.resolve(at, function.def.returns.as_deref()?)?;
        program.classes.contains_key(&class).then_some(class)
    };
    match expr {
        Expr::Name(name) => {
            if matches!(name.id.as_str(), "self" | "cls") {
                return scope.function?.class.clone();
            }
            if let Some((values, at)) = program.local_values(scope, name.id.as_str()) {
                return values.iter().find_map(|value| constructed(value, at));
            }
            let name = program.resolve(scope, expr)?;
            if program.classes.contains_key(&name) {
                return Some(name);
            }
            program
                .constant(&name)
                .unwrap_or_default()
                .iter()
                .map(at_module)
                .find_map(|(value, at)| constructed(value, at))
        }
        Expr::Attribute(_) => {
            let name = program.resolve(scope, expr)?;
            program
                .constant(&name)
                .unwrap_or_default()
                .iter()
                .map(at_module)
                .find_map(|(value, at)| constructed(value, at))
        }
        Expr::Call(_) => constructed(expr, scope),
        _ => None,
    }
}

/// Values of an instance or class attribute, or the variable of a pydantic settings
/// field.
fn attribute<'a>(program: &'a Program<'a>, class: &str, name: &str) -> Origin<'a> {
    let ancestors = ancestors(program.index, class);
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
                    name: name.to_ascii_uppercase(),
                    default: Some((literal, (value, at))),
                };
            }
            return Origin::Values(default.map(|value| (value, at)).into_iter().collect());
        }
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
            for_each_stmt(&method.body, &mut |stmt| {
                if let Stmt::Assign(assign) = stmt {
                    if assign.targets.iter().any(|target| {
                        matches!(target, Expr::Attribute(attr) if attr.attr.as_str() == name
                            && matches!(&*attr.value, Expr::Name(base) if base.id.as_str() == "self"))
                    }) {
                        stored.push((&*assign.value, function.scope()));
                    }
                }
            });
        }
        if !stored.is_empty() {
            return Origin::Values(stored);
        }
    }
    Origin::Values(Vec::new())
}

/// Literals that some condition tests before raising, exiting or replacing the
/// key, such as `if SECRET == "changeme": raise ...`.
fn rejected_literals<'a>(program: &'a Program<'a>) -> BTreeSet<&'a str> {
    let mut rejected = BTreeSet::new();
    for scope in program.scopes() {
        for_each_stmt(scope.body(), &mut |stmt| {
            let Stmt::If(branch) = stmt else { return };
            let acts = suites(stmt).iter().any(|suite| {
                suite.iter().any(|stmt| {
                    matches!(stmt, Stmt::Raise(_) | Stmt::Assign(_))
                        || matches!(stmt, Stmt::Expr(e) if matches!(&*e.value, Expr::Call(call)
                            if program.resolve(scope, &call.func).as_deref() == Some("sys.exit")))
                })
            });
            if !acts {
                return;
            }
            let mut pending: Vec<&Expr> = Vec::new();
            let mut literals = |expr: &'a Expr, pending: &mut Vec<&'a Expr>| {
                rejected.extend(string_literal(expr));
                if matches!(expr, Expr::Name(_) | Expr::Attribute(_)) {
                    pending.push(expr);
                }
            };
            let mut stack: Vec<&'a Expr> = vec![&branch.test];
            while let Some(expr) = stack.pop() {
                match expr {
                    Expr::BoolOp(op) => stack.extend(&op.values),
                    Expr::UnaryOp(op) => stack.push(&op.operand),
                    Expr::Compare(compare) => {
                        for operand in &compare.operands {
                            for inner in elements(operand) {
                                literals(inner, &mut pending);
                            }
                        }
                    }
                    _ => {}
                }
            }
            for name in pending {
                let Some(name) = program.resolve(scope, name) else {
                    continue;
                };
                for (value, _) in program.constant(&name).unwrap_or_default() {
                    rejected.extend(elements(value).into_iter().filter_map(string_literal));
                }
            }
        });
    }
    rejected
}

fn elements(expr: &Expr) -> Vec<&Expr> {
    match expr {
        Expr::Tuple(items) => items.elts.iter().collect(),
        Expr::List(items) => items.elts.iter().collect(),
        Expr::Set(items) => items.elts.iter().collect(),
        Expr::Call(call) => call.arguments.args.iter().flat_map(elements).collect(),
        other => vec![other],
    }
}
