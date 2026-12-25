//! Addresses checked for SSRF and then resolved a second time by the HTTP client.
//!
//! A validator resolves the host of a URL and rejects private addresses. If the
//! request is then sent to the URL itself, the client performs its own lookup, and
//! a DNS server under the attacker's control can answer differently.
use super::evidence::EvidenceStep;
use super::source::{Sources, dotted};
use super::syntax::{Function, Program, Scope, argument, expressions, for_each_stmt, keyword};
use super::{CheckSeverity, Finding};
use crate::graph::ProgramIndex;
use crate::model::EdgeConfidence;
use ruff_python_ast::{Expr, ExprCall, InterpolatedStringElement, Operator, Stmt};
use ruff_text_size::Ranged;
use std::collections::{BTreeMap, BTreeSet};

const CHECK: &str = "ssrf-dns-rebinding";

/// Parameters by function that reach some operation.
type Params<'a> = BTreeMap<&'a str, BTreeSet<&'a str>>;

/// Calls of each project function, to follow a client passed as an argument.
struct Clients<'a> {
    program: &'a Program<'a>,
    callers: BTreeMap<&'a str, Vec<(Scope<'a>, &'a ExprCall)>>,
}

struct Summaries<'a> {
    /// URL or host parameters that are resolved, in functions that also classify
    /// the resulting address.
    validated: Params<'a>,
    /// URL parameters that are requested through a client that resolves them again.
    requested: Params<'a>,
    /// Functions that replace `socket.getaddrinfo` to pin an address.
    pins_lookup: BTreeSet<&'a str>,
    clients: Clients<'a>,
}

pub(super) fn check(
    index: &ProgramIndex,
    severity: CheckSeverity,
) -> (Vec<Finding>, BTreeMap<String, String>) {
    let sources = Sources::load(index, |_| true);
    let program = Program::new(index, &sources);
    let summaries = Summaries::new(&program);
    let mut found = Vec::new();
    if !summaries.validated.is_empty() && !program.scopes().any(replaces_lookup) {
        for function in program.functions.values() {
            found.extend(findings(&program, &summaries, function, severity));
        }
    }
    (found, sources.unavailable)
}

/// Whether the scope replaces `socket.getaddrinfo` without restoring it. Every lookup of
/// the project then passes through the replacement.
fn replaces_lookup(scope: Scope) -> bool {
    let assigned = expressions(scope.body());
    let assigned = assigned.into_iter().filter(|expr| {
        matches!(expr, Expr::Attribute(attr)
            if attr.attr.as_str() == "getaddrinfo" && attr.ctx.is_store())
    });
    assigned.count() == 1
}

fn findings<'a>(
    program: &'a Program<'a>,
    summaries: &Summaries<'a>,
    function: &'a Function<'a>,
    severity: CheckSeverity,
) -> Vec<Finding> {
    let scope = function.scope();
    let calls = calls(scope);
    let mut validations = Vec::new();
    for call in &calls {
        let Some((callee, bound)) = run_by(program, scope, call) else {
            continue;
        };
        if summaries.pins_lookup.contains(callee.qname.as_str()) {
            return Vec::new();
        }
        if let Some(params) = summaries.validated.get(callee.qname.as_str()) {
            for (param, value) in bound {
                if params.contains(param) {
                    validations.push((*call, callee, hosts(program, scope, value)));
                }
            }
        }
    }
    let mut requests: BTreeMap<usize, Vec<(&ExprCall, String)>> = BTreeMap::new();
    for call in calls {
        let Some((url, client)) = request(program, summaries, scope, call) else {
            continue;
        };
        let requested = hosts(program, scope, url);
        let validation = validations.iter().position(|(validation, _, hosts)| {
            validation.start() < call.start() && !hosts.is_disjoint(&requested)
        });
        if let Some(validation) = validation {
            requests.entry(validation).or_default().push((call, client));
        }
    }
    let module = scope.module;
    let step = |call: &ExprCall, callee: &str, confidence| {
        let (line, column) = module.position(call);
        EvidenceStep {
            caller: scope.name(),
            callee: callee.to_string(),
            file: module.file.clone(),
            line,
            column,
            confidence,
        }
    };
    let mut findings = Vec::new();
    for (validation, requests) in requests {
        let (validation, validator, _) = &validations[validation];
        let checked = step(validation, &validator.qname, EdgeConfidence::Proven);
        let (first, client) = &requests[0];
        let (line, column) = module.position(*first);
        let others = match requests.len() - 1 {
            0 => String::new(),
            1 => ", as does 1 later request".to_string(),
            n => format!(", as do {n} later requests"),
        };
        let mut finding = Finding::new(
            CHECK,
            "ssrf_dns_rebinding",
            severity,
            &module.file,
            line,
            column,
            scope.name(),
            vec![validator.qname.clone(), client.clone()],
            format!(
                "{client} resolves the host again after '{}' resolved and checked it (line {}){others}; a DNS answer that changes in between reaches a private address. Connect to the checked address instead",
                validator.qname, checked.line,
            ),
            None,
        );
        let sent = requests
            .iter()
            .map(|(call, client)| step(call, client, EdgeConfidence::Plausible));
        finding.evidence = std::iter::once(checked).chain(sent).collect();
        findings.push(finding);
    }
    findings
}

impl<'a> Summaries<'a> {
    fn new(program: &'a Program<'a>) -> Self {
        let mut callees: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        let mut classifies = BTreeSet::new();
        let mut callers: BTreeMap<&str, Vec<_>> = BTreeMap::new();
        let mut pins_lookup = BTreeSet::new();
        for (name, function) in &program.functions {
            let scope = function.scope();
            let mut tests_membership = false;
            let mut parses_address = false;
            for expr in expressions(scope.body()) {
                match expr {
                    Expr::Compare(compare) => {
                        tests_membership |= compare.ops.iter().any(|op| op.is_in());
                    }
                    Expr::Attribute(attr) if is_address_property(attr.attr.as_str()) => {
                        classifies.insert(name.as_str());
                    }
                    Expr::Attribute(attr)
                        if attr.attr.as_str() == "getaddrinfo" && attr.ctx.is_store() =>
                    {
                        pins_lookup.insert(name.as_str());
                    }
                    Expr::Call(call) => {
                        parses_address |= program.resolve(scope, &call.func).as_deref()
                            == Some("ipaddress.ip_address");
                        if let Some((callee, _)) = run_by(program, scope, call) {
                            callees.entry(name).or_default().insert(&callee.qname);
                            callers
                                .entry(&callee.qname)
                                .or_default()
                                .push((scope, call));
                        }
                    }
                    _ => {}
                }
            }
            // `address in network` for each blocked range.
            if parses_address && tests_membership {
                classifies.insert(name);
            }
        }
        reach_callers(&callees, &mut classifies);
        reach_callers(&callees, &mut pins_lookup);

        let mut validated = Params::new();
        propagate(program, &mut validated, |_, scope, call| {
            Vec::from_iter(resolved_host(program, scope, call))
        });
        validated.retain(|name, _| classifies.contains(name));
        let mut summaries = Self {
            validated,
            requested: Params::new(),
            pins_lookup,
            clients: Clients { program, callers },
        };
        if summaries.validated.is_empty() {
            return summaries;
        }
        let mut requested = Params::new();
        propagate(program, &mut requested, |function, scope, call| {
            // A function that validates its own URL is reported by itself.
            if summaries.validated.contains_key(function) {
                return Vec::new();
            }
            let request = summaries.clients.request(scope, call);
            Vec::from_iter(request.map(|(url, _)| url))
        });
        requested.retain(|name, _| {
            let validates = callees.get(name).is_some_and(|callees| {
                let mut callees = callees.iter();
                callees.any(|callee| summaries.validated.contains_key(callee))
            });
            !validates && !summaries.validated.contains_key(name)
        });
        summaries.requested = requested;
        summaries
    }
}

/// Extend `names` with every function that calls one of them, at any depth.
fn reach_callers<'a>(
    callees: &BTreeMap<&'a str, BTreeSet<&'a str>>,
    names: &mut BTreeSet<&'a str>,
) {
    loop {
        let before = names.len();
        for (caller, callees) in callees {
            if !callees.is_disjoint(names) {
                names.insert(caller);
            }
        }
        if names.len() == before {
            return;
        }
    }
}

/// Find the parameters that reach the operands selected by `operands`, directly or
/// through calls of other project functions.
fn propagate<'a>(
    program: &'a Program<'a>,
    params: &mut Params<'a>,
    operands: impl Fn(&str, Scope<'a>, &'a ExprCall) -> Vec<&'a Expr>,
) {
    let mut passes: Vec<(
        &'a Function<'a>,
        &'a Function<'a>,
        &'a str,
        BTreeSet<String>,
    )> = Vec::new();
    for (name, function) in &program.functions {
        let scope = function.scope();
        let own: BTreeSet<&str> = function
            .def
            .parameters
            .iter_non_variadic_params()
            .map(|param| param.parameter.name.as_str())
            .collect();
        for call in calls(scope) {
            for operand in operands(name, scope, call) {
                let sources = hosts(program, scope, operand);
                let reached = own.iter().filter(|param| sources.contains(**param));
                params.entry(name).or_default().extend(reached);
                // A nested function that reads a parameter of the enclosing one.
                let outer = function.parent.as_ref();
                if let Some(outer) = outer.and_then(|outer| program.functions.get(outer)) {
                    let outer_params = outer.def.parameters.iter_non_variadic_params();
                    let reached = outer_params
                        .map(|param| param.name().as_str())
                        .filter(|param| sources.contains(*param) && !function.binds(param));
                    params.entry(&outer.qname).or_default().extend(reached);
                }
            }
            if let Some((callee, bound)) = run_by(program, scope, call) {
                for (param, value) in bound {
                    let sources = hosts(program, scope, value);
                    if own.iter().any(|name| sources.contains(*name)) {
                        passes.push((function, callee, param, sources));
                    }
                }
            }
        }
    }
    params.retain(|_, names| !names.is_empty());
    loop {
        let mut changed = false;
        for (caller, callee, param, sources) in &passes {
            let reaches = params
                .get(callee.qname.as_str())
                .is_some_and(|names| names.contains(param));
            if !reaches {
                continue;
            }
            for own in caller.def.parameters.iter_non_variadic_params() {
                let own = own.parameter.name.as_str();
                if sources.contains(own) {
                    changed |= params.entry(&caller.qname).or_default().insert(own);
                }
            }
        }
        if !changed {
            return;
        }
    }
}

/// The project function that a call runs, with its arguments. A call may also hand the
/// function to a thread: `await asyncio.to_thread(function, argument)`.
fn run_by<'a>(
    program: &'a Program<'a>,
    scope: Scope<'a>,
    call: &'a ExprCall,
) -> Option<(&'a Function<'a>, Vec<(&'a str, &'a Expr)>)> {
    if let Some(callee) = program.callee(scope, call) {
        return Some((callee, callee.bind(call)));
    }
    let position = match program.resolve(scope, &call.func).as_deref() {
        Some(
            "asyncio.to_thread"
            | "anyio.to_thread.run_sync"
            | "starlette.concurrency.run_in_threadpool"
            | "fastapi.concurrency.run_in_threadpool",
        ) => 0,
        _ => match &*call.func {
            Expr::Attribute(method) if method.attr.as_str() == "submit" => 0,
            Expr::Attribute(method) if method.attr.as_str() == "run_in_executor" => 1,
            _ => return None,
        },
    };
    let function = call.arguments.args.get(position)?;
    let callee = program.function(scope, function)?;
    Some((callee, callee.bind_from(call, position + 1)))
}

fn calls<'a>(scope: Scope<'a>) -> Vec<&'a ExprCall> {
    let mut calls: Vec<_> = expressions(scope.body())
        .into_iter()
        .filter_map(Expr::as_call_expr)
        .collect();
    calls.sort_by_key(|call| call.start());
    calls
}

fn is_address_property(name: &str) -> bool {
    matches!(
        name,
        "is_private" | "is_global" | "is_loopback" | "is_link_local" | "is_reserved"
    )
}

/// The host operand of a DNS lookup.
fn resolved_host<'a>(
    program: &'a Program<'a>,
    scope: Scope<'a>,
    call: &'a ExprCall,
) -> Option<&'a Expr> {
    let is_lookup = match &*call.func {
        // `loop.getaddrinfo` is a method of an event loop.
        Expr::Attribute(attr) if attr.attr.as_str() == "getaddrinfo" => true,
        func => matches!(
            program.resolve(scope, func).as_deref(),
            Some("socket.getaddrinfo" | "socket.gethostbyname" | "socket.gethostbyname_ex")
        ),
    };
    is_lookup.then(|| argument(call, 0, "host")).flatten()
}

/// URL operand and name of the client if `call` sends a request that resolves the
/// URL's host again, directly or through a project function.
fn request<'a>(
    program: &'a Program<'a>,
    summaries: &Summaries<'a>,
    scope: Scope<'a>,
    call: &'a ExprCall,
) -> Option<(&'a Expr, String)> {
    if let Some(found) = summaries.clients.request(scope, call) {
        return Some(found);
    }
    let (callee, bound) = run_by(program, scope, call)?;
    if let Some(params) = summaries.requested.get(callee.qname.as_str()) {
        let url = bound.iter().find(|(param, _)| params.contains(param));
        if let Some((_, url)) = url {
            return Some((url, format!("'{}'", callee.qname)));
        }
    }
    // A helper that receives both the client and the URL.
    let (client, name) = bound.iter().find_map(|(param, value)| {
        let client = summaries.clients.default_client(scope, value)?;
        Some((*param, client))
    })?;
    let inner = callee.scope();
    calls(inner).into_iter().find_map(|call| {
        let Expr::Attribute(method) = &*call.func else {
            return None;
        };
        if !matches!(&*method.value, Expr::Name(object) if object.id.as_str() == client) {
            return None;
        }
        let sources = hosts(program, inner, method_url(method.attr.as_str(), call)?);
        let url = bound.iter().find(|(param, _)| sources.contains(*param))?;
        Some((url.1, name.clone()))
    })
}

impl<'a> Clients<'a> {
    /// A request sent by a library function or by a client that resolves names itself.
    fn request(&self, scope: Scope<'a>, call: &'a ExprCall) -> Option<(&'a Expr, String)> {
        if let Some(name) = library_name(self.program, scope, &call.func) {
            if name == "urllib.request.urlopen" || name == "urllib.request.urlretrieve" {
                return Some((argument(call, 0, "url")?, format!("{name}()")));
            }
            if let Some((package @ ("requests" | "httpx" | "aiohttp"), method)) =
                name.rsplit_once('.')
            {
                // A proxy performs the lookup in place of this process.
                if keyword(call, "proxies")
                    .or(keyword(call, "proxy"))
                    .is_some()
                {
                    return None;
                }
                return Some((method_url(method, call)?, format!("{package}.{method}()")));
            }
        }
        let Expr::Attribute(method) = &*call.func else {
            return None;
        };
        let url = match method.attr.as_str() {
            "open" => argument(call, 0, "fullurl")?,
            name => method_url(name, call)?,
        };
        let client = self.default_client(scope, &method.value)?;
        ((client == "urllib.request.build_opener()") == (method.attr.as_str() == "open"))
            .then_some((url, client))
    }

    /// Name of the constructor if every value of `expr` is an HTTP client that resolves
    /// names itself.
    fn default_client(&self, scope: Scope<'a>, expr: &'a Expr) -> Option<String> {
        let program = self.program;
        let mut pending = vec![(expr, scope)];
        let mut seen = BTreeSet::new();
        let mut found = None;
        while let Some((expr, at)) = pending.pop() {
            if !seen.insert(std::ptr::from_ref(expr)) {
                continue;
            }
            match expr {
                // A placeholder until the client is created.
                Expr::NoneLiteral(_) => {}
                Expr::Name(name) => {
                    let id = name.id.as_str();
                    if mounts_custom_adapter(program, at, id) {
                        return None;
                    }
                    let mut values = bindings(program, at, id);
                    if values.is_empty() {
                        values = self.arguments(at, id)?;
                    }
                    if values
                        .iter()
                        .any(|(_, at)| mounts_custom_adapter(program, *at, id))
                    {
                        return None;
                    }
                    pending.extend(values);
                }
                Expr::Call(call) => {
                    let name = library_name(program, at, &call.func)?;
                    if let Some(factory) = program.functions.get(&name) {
                        for value in program.returned(factory) {
                            pending.push((value?, factory.scope()));
                        }
                        continue;
                    }
                    if !resolves_names(program, at, &name, call) {
                        return None;
                    }
                    found = Some(format!("{name}()"));
                }
                _ => return None,
            }
        }
        found
    }

    /// Values that every known caller passes as the parameter `name`.
    fn arguments(&self, scope: Scope<'a>, name: &str) -> Option<Vec<(&'a Expr, Scope<'a>)>> {
        let function = scope.function?;
        let mut params = function.def.parameters.iter_non_variadic_params();
        params.find(|param| param.name().as_str() == name)?;
        let callers = self.callers.get(function.qname.as_str())?;
        let values = callers.iter().map(|(at, call)| {
            let (_, bound) = run_by(self.program, *at, call)?;
            let (_, value) = bound.into_iter().find(|(param, _)| *param == name)?;
            Some((value, *at))
        });
        values.collect()
    }
}

/// Whether the client that a library constructor makes looks up host names itself.
fn resolves_names(program: &Program, scope: Scope, constructor: &str, call: &ExprCall) -> bool {
    let has = |names: &[&str]| {
        let mut keywords = call.arguments.keywords.iter();
        keywords.any(|kw| match &kw.arg {
            Some(arg) => names.contains(&arg.as_str()),
            None => true,
        })
    };
    match constructor {
        "aiohttp.ClientSession" => !has(&["connector", "proxy"]),
        "httpx.Client" | "httpx.AsyncClient" => {
            !has(&["transport", "mounts", "proxy", "proxies", "app"])
        }
        "requests.Session" | "requests.session" => true,
        "urllib.request.build_opener" => !replaces_http_handler(program, scope),
        _ => false,
    }
}

/// Dotted name of a library object, also when a project function returns the imported
/// module: `httpx = _import_httpx()`.
fn library_name<'a>(program: &'a Program<'a>, scope: Scope<'a>, expr: &Expr) -> Option<String> {
    if let Some(name) = program.resolve(scope, expr) {
        return Some(name);
    }
    let Expr::Attribute(attr) = expr else {
        return None;
    };
    let Expr::Name(object) = &*attr.value else {
        return None;
    };
    let (values, at) = program.local_values(scope, object.id.as_str())?;
    let [Expr::Call(call)] = values else {
        return None;
    };
    let factory = program.callee(at, call)?;
    match program.returned(factory).as_slice() {
        [Some(module @ Expr::Name(_))] => {
            let module = program.resolve(factory.scope(), module)?;
            Some(format!("{module}.{}", attr.attr))
        }
        _ => None,
    }
}

/// URL operand of an HTTP client method.
fn method_url<'a>(method: &str, call: &'a ExprCall) -> Option<&'a Expr> {
    match method {
        "get" | "post" | "put" | "patch" | "delete" | "head" | "options" | "ws_connect" => {
            argument(call, 0, "url")
        }
        "request" | "stream" => argument(call, 1, "url"),
        _ => None,
    }
}

/// Values of a local or module-level name, including `with VALUE as name`.
fn bindings<'a>(
    program: &'a Program<'a>,
    scope: Scope<'a>,
    name: &str,
) -> Vec<(&'a Expr, Scope<'a>)> {
    let Some((values, at)) = program.local_values(scope, name) else {
        let global = format!("{}.{name}", scope.module.name);
        let values = program.constant(&global).unwrap_or_default().iter();
        return values
            .map(|(value, module)| {
                let at = Scope {
                    module,
                    function: None,
                };
                (*value, at)
            })
            .collect();
    };
    let mut found: Vec<_> = values.iter().map(|value| (*value, at)).collect();
    for_each_stmt(at.body(), &mut |stmt| {
        if let Stmt::With(with) = stmt {
            for item in &with.items {
                let target = item.optional_vars.as_deref();
                if matches!(target, Some(Expr::Name(target)) if target.id.as_str() == name) {
                    found.push((&item.context_expr, at));
                }
            }
        }
    });
    found
}

/// Whether `client.mount(prefix, adapter)` installs anything but the stock adapter.
fn mounts_custom_adapter(program: &Program, scope: Scope, client: &str) -> bool {
    calls(scope).into_iter().any(|call| {
        let on_client = |object: &Expr| matches!(object, Expr::Name(object) if object.id.as_str() == client);
        match &*call.func {
            Expr::Attribute(method) if method.attr.as_str() == "mount" && on_client(&method.value) => {
                let Some(adapter) = argument(call, 1, "adapter") else {
                    return true;
                };
                let values = match adapter {
                    Expr::Name(name) => bindings(program, scope, name.id.as_str()),
                    other => vec![(other, scope)],
                };
                values.is_empty()
                    || !values.iter().all(|(value, at)| {
                        matches!(value, Expr::Call(made) if matches!(
                            program.resolve(*at, &made.func).as_deref(),
                            Some("requests.adapters.HTTPAdapter")
                        ))
                    })
            }
            // A project helper that receives the client may mount an adapter on it.
            _ => program.callee(scope, call).is_some_and(|callee| {
                let bound = callee.bind(call);
                let param = bound.iter().find(|(_, value)| on_client(value));
                param.is_some_and(|(param, _)| {
                    calls(callee.scope()).iter().any(|inner| {
                        matches!(&*inner.func, Expr::Attribute(method) if method.attr.as_str() == "mount"
                            && matches!(&*method.value, Expr::Name(object) if object.id.as_str() == *param))
                    })
                })
            }),
        }
    })
}

/// Whether the scope mentions a project handler that opens connections itself.
fn replaces_http_handler<'a>(program: &'a Program<'a>, scope: Scope<'a>) -> bool {
    expressions(scope.body()).into_iter().any(|expr| {
        (expr.is_name_expr() || expr.is_attribute_expr())
            && program
                .resolve(scope, expr)
                .filter(|name| program.classes.contains_key(name))
                .is_some_and(|name| {
                    program.ancestors(&name).iter().any(|base| {
                        matches!(
                            base.as_str(),
                            "urllib.request.HTTPHandler"
                                | "urllib.request.HTTPSHandler"
                                | "urllib.request.AbstractHTTPHandler"
                        )
                    })
                })
    })
}

/// Names that determine the host of a URL expression: `url` for `url`, `str(url)`,
/// `url + path`, `f"{url}/path"` and `urlparse(url).hostname`, with local
/// assignments followed.
fn hosts<'a>(program: &'a Program<'a>, scope: Scope<'a>, expr: &'a Expr) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let mut pending = vec![expr];
    while let Some(expr) = pending.pop() {
        match expr {
            Expr::Name(name) => {
                if found.insert(name.id.to_string()) {
                    if let Some((values, _)) = program.local_values(scope, name.id.as_str()) {
                        pending.extend(values);
                    }
                }
            }
            Expr::Attribute(attr) => {
                found.extend(dotted(expr));
                // `parsed.hostname`, but not every other attribute of an object.
                if matches!(
                    attr.attr.as_str(),
                    "hostname" | "netloc" | "full_url" | "host"
                ) {
                    pending.push(&attr.value);
                }
            }
            Expr::Await(inner) => pending.push(&inner.value),
            Expr::Named(named) => pending.extend([&*named.target, &*named.value]),
            Expr::If(cond) => pending.extend([&*cond.body, &*cond.orelse]),
            Expr::BoolOp(op) => pending.extend(&op.values),
            Expr::BinOp(op) if matches!(op.op, Operator::Add | Operator::Div) => {
                pending.push(&op.left);
            }
            Expr::Subscript(item) => pending.push(&item.value),
            Expr::FString(text) => {
                let mut elements = text.value.elements();
                let first = elements.next();
                let host = match first {
                    Some(InterpolatedStringElement::Literal(scheme))
                        if matches!(&*scheme.value, "http://" | "https://") =>
                    {
                        elements.next()
                    }
                    other => other,
                };
                if let Some(InterpolatedStringElement::Interpolation(value)) = host {
                    pending.push(&value.expression);
                }
            }
            Expr::Call(call) => {
                let first = call.arguments.args.first();
                match &*call.func {
                    Expr::Attribute(method) => match method.attr.as_str() {
                        "strip" | "rstrip" | "lstrip" | "lower" | "split" | "rsplit" | "encode"
                        | "decode" | "removesuffix" | "replace" | "partition" | "geturl" => {
                            pending.push(&method.value)
                        }
                        "urlparse" | "urlsplit" | "urljoin" | "Request" | "URL" | "quote" => {
                            pending.extend(first);
                        }
                        _ => {}
                    },
                    Expr::Name(function)
                        if matches!(
                            function.id.as_str(),
                            "str"
                                | "urlparse"
                                | "urlsplit"
                                | "urljoin"
                                | "Request"
                                | "URL"
                                | "cast"
                        ) =>
                    {
                        pending.extend(first);
                    }
                    _ => pending.extend(
                        // A validator usually returns the URL it was given.
                        program
                            .callee(scope, call)
                            .filter(|callee| returns_own_param(callee))
                            .and(first),
                    ),
                }
            }
            _ => {}
        }
    }
    found
}

/// Whether some `return` hands back a parameter, perhaps reassigned.
fn returns_own_param(function: &Function) -> bool {
    let mut returns = false;
    for_each_stmt(&function.def.body, &mut |stmt| {
        if let Stmt::Return(ret) = stmt {
            returns |= matches!(ret.value.as_deref(), Some(Expr::Name(name))
                if function.def.parameters.iter().any(|param| param.name().as_str() == name.id.as_str()));
        }
    });
    returns
}
