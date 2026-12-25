//! Addresses checked for SSRF and then resolved a second time by the HTTP client.
//!
//! A validator resolves the host of a URL and rejects private addresses. If the
//! request is then sent to the URL itself, the client performs its own lookup, and
//! a DNS server under the attacker's control can answer differently.
use super::evidence::EvidenceStep;
use super::source::{Sources, dotted, suites};
use super::syntax::{
    Function, Program, Scope, argument, calls, expressions, for_each_stmt, keyword, last_overwrite,
    string_literal,
};
use super::{CheckSeverity, Finding};
use crate::graph::ProgramIndex;
use crate::model::EdgeConfidence;
use ruff_python_ast::{Expr, ExprCall, ExprName, InterpolatedStringElement, Operator, Stmt};
use ruff_text_size::Ranged;
use std::collections::{BTreeMap, BTreeSet};

const CHECK: &str = "ssrf-dns-rebinding";

/// Parameters by function that reach some operation, each with the call that takes it
/// there.
type Params<'a> = BTreeMap<&'a str, BTreeMap<&'a str, Link<'a>>>;

struct Link<'a> {
    call: &'a ExprCall,
    scope: Scope<'a>,
    /// Name of the operation, or of the project function that leads to it.
    callee: String,
    /// The function and parameter that lead to the operation.
    next: Option<(&'a str, &'a str)>,
}

impl Link<'_> {
    fn step(&self, confidence: EdgeConfidence) -> EvidenceStep {
        let (line, column) = self.scope.module.position(self.call);
        EvidenceStep {
            caller: self.scope.name(),
            callee: self.callee.clone(),
            file: self.scope.module.file.clone(),
            line,
            column,
            confidence,
        }
    }
}

/// Calls from a parameter to the operation that it reaches.
fn path<'a>(
    params: &Params<'a>,
    mut next: Option<(&'a str, &'a str)>,
    confidence: EdgeConfidence,
) -> Vec<EvidenceStep> {
    let mut steps = Vec::new();
    // Each link was recorded after the one that it leads to, so the path ends.
    while let Some((function, param)) = next {
        let link = &params[function][param];
        steps.push(link.step(confidence));
        next = link.next;
    }
    steps
}

/// A request that looks up the host of its URL.
struct Request<'a> {
    url: &'a Expr,
    client: String,
    /// Calls from the project function that receives the URL to the request.
    sent: Vec<EvidenceStep>,
}

/// A place where the host of a URL is resolved and checked.
struct Validation<'a> {
    link: Link<'a>,
    hosts: BTreeSet<String>,
}

/// Calls of each project function, to follow a client passed as an argument.
struct Clients<'a> {
    program: &'a Program<'a>,
    callers: BTreeMap<&'a str, Vec<(Scope<'a>, &'a ExprCall)>>,
}

struct Summaries<'a> {
    /// Functions that classify an address, also through a function that they call.
    classifies: BTreeSet<&'a str>,
    /// URL or host parameters that are resolved.
    resolved: Params<'a>,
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
    // A project with only one assignment never restores the resolver, so every later lookup
    // passes through the replacement.
    let stores = program.scopes().map(|scope| lookup_stores(&program, scope));
    let replaced = stores.sum::<usize>() == 1;
    if !replaced {
        for function in program.functions.values() {
            found.extend(findings(&program, &summaries, function, severity));
        }
    }
    (found, sources.unavailable)
}

/// Number of assignments to `socket.getaddrinfo`.
fn lookup_stores<'a>(program: &'a Program<'a>, scope: Scope<'a>) -> usize {
    let assigned = expressions(scope.body()).into_iter();
    assigned
        .filter(|expr| is_lookup_store(program, scope, expr))
        .count()
}

fn is_lookup_store<'a>(program: &'a Program<'a>, scope: Scope<'a>, expr: &Expr) -> bool {
    matches!(expr, Expr::Attribute(attr) if attr.attr.as_str() == "getaddrinfo" && attr.ctx.is_store())
        && program.resolve(scope, expr).as_deref() == Some("socket.getaddrinfo")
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
    let name = function.qname.as_str();
    if summaries.pins_lookup.contains(name) {
        return Vec::new();
    }
    let classifies = summaries.classifies.contains(name);
    for call in &calls {
        if classifies {
            if let Some((host, lookup)) = resolved_host(program, scope, call) {
                validations.push(Validation {
                    link: Link {
                        call,
                        scope,
                        callee: lookup,
                        next: None,
                    },
                    hosts: hosts(program, scope, host),
                });
            }
        }
        let Some((callee, bound)) = program.run_by(scope, call) else {
            continue;
        };
        for (param, value) in bound {
            // A helper may do only the lookup and leave the check to this function.
            let resolves = has(&summaries.resolved, &callee.qname, param);
            if resolves && (classifies || summaries.classifies.contains(&*callee.qname)) {
                validations.push(Validation {
                    link: Link {
                        call,
                        scope,
                        callee: callee.qname.clone(),
                        next: Some((&callee.qname, param)),
                    },
                    hosts: hosts(program, scope, value),
                });
            }
        }
    }
    if validations.is_empty() {
        return Vec::new();
    }
    let mut requests: BTreeMap<usize, Vec<(Link, Vec<EvidenceStep>)>> = BTreeMap::new();
    for call in calls {
        for request in requests_of(program, summaries, scope, call) {
            let requested = hosts(program, scope, request.url);
            // `get(check(url))` checks first. The last check before the request counts.
            let validation = validations.iter().rposition(|validation| {
                let checked = validation.link.call;
                checked.start() != call.start()
                    && checked.end() <= call.end()
                    && !is_exclusive(scope.body(), checked, call)
                    && !validation.hosts.is_disjoint(&requested)
            });
            if let Some(validation) = validation {
                let link = Link {
                    call,
                    scope,
                    callee: request.client,
                    next: None,
                };
                let requests = requests.entry(validation).or_default();
                requests.push((link, request.sent));
            }
        }
    }
    let module = scope.module;
    let mut findings = Vec::new();
    for (validation, requests) in requests {
        let checked = &validations[validation].link;
        let (first, _) = &requests[0];
        let client = &first.callee;
        let (line, column) = module.position(first.call);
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
            vec![checked.callee.clone(), client.clone()],
            format!(
                "{client} resolves the host again after '{}' resolved and checked it (line {}){others}; a DNS answer that changes in between reaches a private address. Connect to the checked address instead",
                checked.callee,
                module.position(checked.call).0,
            ),
            None,
        );
        let confidence = EdgeConfidence::Proven;
        finding.evidence = vec![checked.step(confidence)];
        let checks = path(&summaries.resolved, checked.next, confidence);
        finding.evidence.extend(checks);
        for (request, sent) in requests {
            finding
                .evidence
                .push(request.step(EdgeConfidence::Plausible));
            finding.evidence.extend(sent);
        }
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
        let knows_addresses = modules_with_addresses(program);
        for (name, function) in &program.functions {
            let scope = function.scope();
            let mut tests_membership = false;
            let mut parses_address = false;
            for expr in expressions(scope.body()) {
                match expr {
                    Expr::Compare(compare) => {
                        tests_membership |=
                            compare.ops.iter().any(|op| op.is_in() || op.is_not_in());
                    }
                    Expr::Attribute(attr)
                        if is_address_property(attr.attr.as_str())
                            && knows_addresses.contains(scope.module.name.as_str()) =>
                    {
                        classifies.insert(name.as_str());
                    }
                    Expr::Attribute(_) if is_lookup_store(program, scope, expr) => {
                        pins_lookup.insert(name.as_str());
                    }
                    Expr::Call(call) => {
                        parses_address |= program.resolve(scope, &call.func).as_deref()
                            == Some("ipaddress.ip_address");
                        if let Some((callee, _)) = program.run_by(scope, call) {
                            callees.entry(name).or_default().insert(&callee.qname);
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
        for scope in program.scopes() {
            for call in calls(scope) {
                if let Some((callee, _)) = program.run_by(scope, call) {
                    let calls = callers.entry(callee.qname.as_str()).or_default();
                    calls.push((scope, call));
                }
            }
        }
        reach_callers(&callees, &mut classifies);
        reach_callers(&callees, &mut pins_lookup);

        let mut resolved = Params::new();
        propagate(
            program,
            &mut resolved,
            |_, _| true,
            |scope, call| Vec::from_iter(resolved_host(program, scope, call)),
        );
        let mut summaries = Self {
            classifies,
            resolved,
            requested: Params::new(),
            pins_lookup,
            clients: Clients { program, callers },
        };
        // A parameter that its own function validates is reported there.
        let mut requested = Params::new();
        let counts = |function: &str, param: &str| !summaries.validates(function, param);
        propagate(program, &mut requested, counts, |scope, call| {
            let request = summaries.clients.request(scope, call);
            Vec::from_iter(request.map(|request| (request.url, request.client)))
        });
        summaries.requested = requested;
        summaries
    }

    /// Whether the function resolves the host in `param` and checks the address.
    fn validates(&self, function: &str, param: &str) -> bool {
        self.classifies.contains(function) && has(&self.resolved, function, param)
    }
}

fn has(params: &Params, function: &str, param: &str) -> bool {
    params
        .get(function)
        .is_some_and(|params| params.contains_key(param))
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
/// through calls of other project functions. Only parameters that
/// satisfy `counts` are recorded.
fn propagate<'a>(
    program: &'a Program<'a>,
    params: &mut Params<'a>,
    counts: impl Fn(&str, &str) -> bool,
    operands: impl Fn(Scope<'a>, &'a ExprCall) -> Vec<(&'a Expr, String)>,
) {
    let add =
        |params: &mut Params<'a>, function: &'a Function<'a>, param: &'a str, link: Link<'a>| {
            let function = function.qname.as_str();
            let is_new = counts(function, param) && !has(params, function, param);
            if is_new {
                params.entry(function).or_default().insert(param, link);
            }
            is_new
        };
    let mut passes = Vec::new();
    for function in program.functions.values() {
        let scope = function.scope();
        let own = Vec::from_iter(parameters(function));
        for call in calls(scope) {
            for (operand, callee) in operands(scope, call) {
                let sources = hosts(program, scope, operand);
                let link = || Link {
                    call,
                    scope,
                    callee: callee.clone(),
                    next: None,
                };
                for param in own.iter().filter(|param| sources.contains(**param)) {
                    add(params, function, param, link());
                }
                // A nested function that reads a parameter of the enclosing one.
                let outer = function.parent.as_ref();
                if let Some(outer) = outer.and_then(|outer| program.functions.get(outer)) {
                    for param in parameters(outer) {
                        if sources.contains(param) && !function.binds(param) {
                            add(params, outer, param, link());
                        }
                    }
                }
            }
            if let Some((callee, bound)) = program.run_by(scope, call) {
                for (param, value) in bound {
                    let sources = hosts(program, scope, value);
                    for own in own.iter().filter(|own| sources.contains(**own)) {
                        passes.push((function, *own, call, callee.qname.as_str(), param));
                    }
                }
            }
        }
    }
    // The links of one round use only those of earlier rounds and passes.
    loop {
        let mut changed = false;
        for (caller, own, call, callee, param) in &passes {
            if !has(params, callee, param) {
                continue;
            }
            let link = Link {
                call,
                scope: caller.scope(),
                callee: callee.to_string(),
                next: Some((callee, param)),
            };
            changed |= add(params, caller, own, link);
        }
        if !changed {
            return;
        }
    }
}

fn parameters<'a>(function: &Function<'a>) -> impl Iterator<Item = &'a str> {
    let params = function.def.parameters.iter_non_variadic_params();
    params.map(|param| param.name().as_str())
}

fn is_address_property(name: &str) -> bool {
    matches!(
        name,
        "is_private" | "is_global" | "is_loopback" | "is_link_local" | "is_reserved"
    )
}

/// The host operand and the name of a DNS lookup.
fn resolved_host<'a>(
    program: &'a Program<'a>,
    scope: Scope<'a>,
    call: &'a ExprCall,
) -> Option<(&'a Expr, String)> {
    let name = match (program.resolve(scope, &call.func), &*call.func) {
        (Some(name), _) if is_lookup(&name) => name,
        // `loop.getaddrinfo` is a method of an event loop.
        (_, Expr::Attribute(attr)) if attr.attr.as_str() == "getaddrinfo" => attr.attr.to_string(),
        _ => {
            // `asyncio.to_thread(socket.getaddrinfo, host, None)`
            let (function, given) = program.handed_to_thread(scope, call)?;
            let name = program
                .resolve(scope, function)
                .filter(|name| is_lookup(name))?;
            return Some((call.arguments.args.get(given)?, format!("{name}()")));
        }
    };
    Some((argument(call, 0, "host")?, format!("{name}()")))
}

fn is_lookup(name: &str) -> bool {
    matches!(
        name,
        "socket.getaddrinfo" | "socket.gethostbyname" | "socket.gethostbyname_ex"
    )
}

/// Requests that `call` sends directly or through a project function, if they resolve the
/// host of their URL again.
fn requests_of<'a>(
    program: &'a Program<'a>,
    summaries: &Summaries<'a>,
    scope: Scope<'a>,
    call: &'a ExprCall,
) -> Vec<Request<'a>> {
    if let Some(found) = summaries.clients.request(scope, call) {
        return vec![found];
    }
    let Some((callee, bound)) = program.run_by(scope, call) else {
        return Vec::new();
    };
    if let Some(params) = summaries.requested.get(callee.qname.as_str()) {
        let urls = bound.iter().filter(|(param, _)| params.contains_key(param));
        return Vec::from_iter(urls.map(|(param, url)| Request {
            url,
            client: format!("'{}'", callee.qname),
            sent: path(
                &summaries.requested,
                Some((callee.qname.as_str(), param)),
                EdgeConfidence::Plausible,
            ),
        }));
    }
    // A helper that receives both the client and the URL.
    let client = bound.iter().find_map(|(param, value)| {
        let client = summaries.clients.default_client(scope, value)?;
        Some((*param, client))
    });
    let Some((client, name)) = client else {
        return Vec::new();
    };
    let inner = callee.scope();
    if mounts_custom_adapter(program, inner, client) {
        return Vec::new();
    }
    let found = calls(inner).into_iter().find_map(|call| {
        let Expr::Attribute(method) = &*call.func else {
            return None;
        };
        if !matches!(&*method.value, Expr::Name(object) if object.id.as_str() == client)
            || uses_proxy(call)
        {
            return None;
        }
        let sources = hosts(program, inner, method_url(method.attr.as_str(), call, 0)?);
        let (_, url) = bound.iter().find(|(param, _)| sources.contains(*param))?;
        let sent = Link {
            call,
            scope: inner,
            callee: name.clone(),
            next: None,
        };
        Some(Request {
            url,
            client: name.clone(),
            sent: vec![sent.step(EdgeConfidence::Plausible)],
        })
    });
    Vec::from_iter(found)
}

/// A proxy performs the lookup in place of this process, and a connector in its own way.
fn uses_proxy(call: &ExprCall) -> bool {
    let mut names = ["proxies", "proxy", "connector"].into_iter();
    names.any(|name| keyword(call, name).is_some())
}

impl<'a> Clients<'a> {
    /// A request sent by a library function or by a client that resolves names itself.
    fn request(&self, scope: Scope<'a>, call: &'a ExprCall) -> Option<Request<'a>> {
        let (function, given) = self
            .program
            .handed_to_thread(scope, call)
            .unwrap_or((&call.func, 0));
        let (url, client) = self.requested_url(scope, function, call, given)?;
        if uses_proxy(call) {
            return None;
        }
        Some(Request {
            url,
            client,
            sent: Vec::new(),
        })
    }

    /// URL and client of a call of `function`, whose arguments start at the position
    /// `given` of `call`.
    fn requested_url(
        &self,
        scope: Scope<'a>,
        function: &'a Expr,
        call: &'a ExprCall,
        given: usize,
    ) -> Option<(&'a Expr, String)> {
        if let Some(name) = library_name(self.program, scope, function) {
            if name == "urllib.request.urlopen" || name == "urllib.request.urlretrieve" {
                return Some((argument(call, given, "url")?, format!("{name}()")));
            }
            if let Some((package @ ("requests" | "httpx" | "aiohttp"), method)) =
                name.rsplit_once('.')
            {
                let url = method_url(method, call, given)?;
                return Some((url, format!("{package}.{method}()")));
            }
        }
        let Expr::Attribute(method) = function else {
            return None;
        };
        let url = match method.attr.as_str() {
            "open" => argument(call, given, "fullurl")?,
            name => method_url(name, call, given)?,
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
                    let mut values = bindings(program, at, name);
                    if values.is_empty() {
                        values = self.arguments(at, id)?;
                    }
                    // An imported client may have another name where it is created.
                    let global = program.resolve(at, expr);
                    let own = global.as_deref().and_then(|name| name.rsplit('.').next());
                    let own = own.unwrap_or(id);
                    if values
                        .iter()
                        .any(|(_, at)| mounts_custom_adapter(program, *at, own))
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
            let (_, bound) = self.program.run_by(*at, call)?;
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

/// URL operand of an HTTP client method whose arguments start at the position `given`.
fn method_url<'a>(method: &str, call: &'a ExprCall, given: usize) -> Option<&'a Expr> {
    match method {
        "get" | "post" | "put" | "patch" | "delete" | "head" | "options" | "ws_connect" => {
            argument(call, given, "url")
        }
        "request" | "stream" => argument(call, given + 1, "url"),
        _ => None,
    }
}

/// Values of a local or module-level name, including `with VALUE as name`.
fn bindings<'a>(
    program: &'a Program<'a>,
    scope: Scope<'a>,
    name: &'a ExprName,
) -> Vec<(&'a Expr, Scope<'a>)> {
    let id = name.id.as_str();
    let Some((values, at)) = program.local_values(scope, id) else {
        let resolved = program.resolve(scope, &Expr::Name(name.clone()));
        let values = resolved.and_then(|name| program.constant(&name));
        return values
            .unwrap_or_default()
            .iter()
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
                if matches!(target, Some(Expr::Name(target)) if target.id.as_str() == id) {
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
                    Expr::Name(name) => bindings(program, scope, name),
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
                let id = name.id.as_str();
                // A name that is always replaced stands for another URL after that.
                let function = scope.function;
                let replaced = function.and_then(|function| last_overwrite(function, name));
                let since = replaced.map(Ranged::start);
                let identity = since.map_or(id.to_string(), |at| format!("{id}@{at:?}"));
                if found.insert(identity) {
                    let Some((values, at)) = program.local_values(scope, id) else {
                        continue;
                    };
                    let own = function.filter(|function| {
                        at.function.is_some_and(|at| at.qname == function.qname)
                    });
                    let is_past = |value: &Expr| {
                        value.end() <= name.start()
                            || own.is_none_or(|function| is_repeated(function, name))
                    };
                    pending.extend(values.iter().filter(|value| {
                        since.is_none_or(|at| value.start() >= at) && is_past(value)
                    }));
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
                let is_scheme = matches!(string_literal(&op.left), Some("http://" | "https://"));
                pending.push(if is_scheme { &op.right } else { &op.left });
            }
            // `data["url"]` is one value of the mapping; `parts[0]` is a part of the URL.
            Expr::Subscript(item) => match (dotted(&item.value), string_literal(&item.slice)) {
                (Some(mapping), Some(key)) => {
                    found.insert(format!("{mapping}[{key}]"));
                }
                _ => pending.push(&item.value),
            },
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
                let name = match &*call.func {
                    Expr::Attribute(method) => method.attr.as_str(),
                    _ => "",
                };
                let resolved = program.resolve(scope, &call.func).unwrap_or_default();
                let function = resolved.rsplit('.').next().unwrap_or_default();
                let keeps_host = |name: &str| {
                    matches!(
                        name,
                        "urlparse" | "urlsplit" | "urljoin" | "Request" | "URL" | "quote"
                    )
                };
                if let Some(callee) = program.callee(scope, call) {
                    // A validator usually returns the URL it was given.
                    let returned = returned_params(callee);
                    let bound = callee.bind(call).into_iter();
                    let bound = bound.filter(|(param, _)| returned.contains(param));
                    pending.extend(bound.map(|(_, value)| value));
                    if keeps_host(&callee.def.name) {
                        pending.extend(first);
                    }
                } else if resolved == "typing.cast" {
                    pending.extend(call.arguments.args.get(1));
                } else if keeps_host(function) || keeps_host(name) || function == "str" {
                    pending.extend(first);
                } else if let Expr::Attribute(method) = &*call.func {
                    if keeps_text(name, first) {
                        pending.push(&method.value);
                    }
                }
            }
            _ => {}
        }
    }
    found
}

/// Whether a string method keeps the host of a URL. `url.replace(host, address)` may insert
/// the checked address.
fn keeps_text(method: &str, first: Option<&Expr>) -> bool {
    match method {
        "strip" | "rstrip" | "lstrip" | "lower" | "split" | "rsplit" | "encode" | "decode"
        | "removesuffix" | "partition" | "geturl" => true,
        "replace" => first.is_some_and(Expr::is_string_literal_expr),
        _ => false,
    }
}

/// Parameters that some `return` hands back with the same host.
fn returned_params<'a>(function: &Function<'a>) -> BTreeSet<&'a str> {
    let mut returned = BTreeSet::new();
    for_each_stmt(&function.def.body, &mut |stmt| {
        let Stmt::Return(ret) = stmt else { return };
        let Some(Expr::Name(name)) = ret.value.as_deref() else {
            return;
        };
        let changes_host = match last_overwrite(function, name) {
            Some(Stmt::Assign(assign)) => match &*assign.value {
                Expr::Call(call) => matches!(&*call.func, Expr::Attribute(method)
                    if !keeps_text(method.attr.as_str(), call.arguments.args.first())),
                _ => false,
            },
            _ => false,
        };
        if !changes_host {
            returned.extend(parameters(function).find(|param| *param == name.id.as_str()));
        }
    });
    returned
}

/// Whether a loop of the function may run `node` again.
fn is_repeated(function: &Function, node: &impl Ranged) -> bool {
    let mut found = false;
    for_each_stmt(&function.def.body, &mut |stmt| {
        found |= matches!(stmt, Stmt::For(_) | Stmt::While(_))
            && stmt.range().contains_range(node.range());
    });
    found
}

/// Whether no execution reaches `after` once it has reached `before`: they are in different
/// branches, or the branch of `before` ends the function.
fn is_exclusive(body: &[Stmt], before: &ExprCall, after: &ExprCall) -> bool {
    let holds = |suite: &[Stmt], call: &ExprCall| {
        suite
            .iter()
            .any(|stmt| stmt.range().contains_range(call.range()))
    };
    let mut found = false;
    for_each_stmt(body, &mut |stmt| {
        if matches!(stmt, Stmt::If(_) | Stmt::Match(_)) {
            let suites = suites(stmt);
            let own = suites.iter().find(|suite| holds(suite, before));
            found |= own.is_some_and(|own| {
                let leaves = matches!(own.last(), Some(Stmt::Return(_) | Stmt::Raise(_)));
                !holds(own, after) && (leaves || suites.iter().any(|suite| holds(suite, after)))
            });
        }
    });
    found
}

/// Modules that import `ipaddress`. Elsewhere, `is_private` may belong to a repository.
fn modules_with_addresses<'a>(program: &'a Program<'a>) -> BTreeSet<&'a str> {
    let mut found = BTreeSet::new();
    for scope in program.scopes() {
        for_each_stmt(scope.body(), &mut |stmt| {
            let imports = match stmt {
                Stmt::Import(import) => import.names.iter().any(|name| &*name.name == "ipaddress"),
                Stmt::ImportFrom(import) => import.module.as_deref() == Some("ipaddress"),
                _ => false,
            };
            if imports {
                found.insert(scope.module.name.as_str());
            }
        });
    }
    found
}
