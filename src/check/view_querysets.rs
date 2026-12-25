//! Django REST framework views that fetch an object around their own `get_queryset`.
//!
//! A view that builds its queryset from the request restricts which objects each user can
//! reach. A handler that looks the same model up by an identifier from the URL, without
//! `get_object()`, reaches all of them.
use super::evidence::EvidenceStep;
use super::source::{Sources, dotted};
use super::syntax::{
    Function, Program, Scope, argument, calls, expressions, for_each_stmt, keyword, last_overwrite,
    string_literal, subexpressions,
};
use super::{CheckSeverity, Finding, compute_finding_fingerprint};
use crate::graph::ProgramIndex;
use crate::model::EdgeConfidence;
use ruff_python_ast::{Expr, ExprCall, Stmt};
use std::collections::{BTreeMap, BTreeSet};

const CHECK: &str = "drf-queryset-bypass";

pub(super) fn check(
    index: &ProgramIndex,
    severity: CheckSeverity,
) -> (Vec<Finding>, BTreeMap<String, String>) {
    let sources = Sources::load(index, |_| true);
    let program = Program::new(index, &sources);
    // Views that inherit one handler share its findings.
    let mut findings: BTreeMap<_, (Finding, Vec<String>)> = BTreeMap::new();
    for class in program.classes.keys() {
        let ancestors = program.ancestors(class);
        if !ancestors.iter().any(|base| is_generic_view(base)) {
            continue;
        }
        let view = View::new(&program, ancestors);
        let Some(restriction) = Restriction::of(&view) else {
            continue;
        };
        for handler in methods(&program, &view.ancestors) {
            for finding in bypasses(&view, handler, &restriction, severity) {
                let position = (finding.file.clone(), finding.line, finding.column);
                let queryset = &restriction.function.qname;
                let known = findings.entry((position, queryset));
                let (_, views) = known.or_insert((finding, Vec::new()));
                views.push(class.clone());
            }
        }
    }
    let findings = findings.into_values().map(|(mut finding, views)| {
        // Any of the views may be the one that combines the two methods.
        finding.entities.extend(views);
        finding.fingerprint = compute_finding_fingerprint(
            CHECK,
            &finding.kind,
            &finding.file,
            &finding.scope,
            &finding.entities,
        );
        finding
    });
    (findings.collect(), sources.unavailable)
}

/// Methods that Python finds in a class or its bases, if the project defines them.
fn methods<'a>(program: &'a Program<'a>, ancestors: &[String]) -> Vec<&'a Function<'a>> {
    let mut found = BTreeMap::new();
    for class in ancestors {
        for name in framework_handlers(class) {
            found.entry(name).or_insert(None);
        }
        let prefix = format!("{class}.");
        let functions = program.functions.range(prefix.clone()..);
        for (_, function) in functions.take_while(|(name, _)| name.starts_with(&prefix)) {
            if function.class.as_ref() == Some(class) {
                let name = function.def.name.as_str();
                found.entry(name).or_insert(Some(function));
            }
        }
    }
    found.into_values().flatten().collect()
}

/// Handlers that a class of the framework defines. They hide those of later bases.
fn framework_handlers(class: &str) -> Vec<&'static str> {
    if !is_generic_view(class) {
        return Vec::new();
    }
    let name = class.rsplit('.').next().unwrap_or_default();
    let mut found = vec!["get_object"];
    match name {
        "ModelViewSet" => found.extend(["retrieve", "update", "partial_update", "destroy"]),
        "ReadOnlyModelViewSet" => found.push("retrieve"),
        _ => {
            for (part, handlers) in [
                ("Retrieve", &["get"][..]),
                ("List", &["get"]),
                ("Create", &["post"]),
                ("Update", &["put", "patch"]),
                ("Destroy", &["delete"]),
            ] {
                if name.contains(part) {
                    found.extend(handlers);
                }
            }
        }
    }
    found
}

/// Views that offer `get_object()` and `get_queryset()`.
fn is_generic_view(class: &str) -> bool {
    class.strip_prefix("rest_framework.generics.").is_some()
        || matches!(
            class.strip_prefix("rest_framework.viewsets."),
            Some("GenericViewSet" | "ModelViewSet" | "ReadOnlyModelViewSet")
        )
}

struct View<'a> {
    program: &'a Program<'a>,
    /// The view and its bases, in the order in which Python searches them.
    ancestors: Vec<String>,
    /// Model of the class attribute `queryset`.
    attribute: Option<String>,
}

impl<'a> View<'a> {
    fn new(program: &'a Program<'a>, ancestors: Vec<String>) -> Self {
        let mut view = Self {
            program,
            ancestors,
            attribute: None,
        };
        let classes = view.ancestors.iter();
        let mut classes = classes.filter_map(|name| program.classes.get(name));
        let attribute = classes.find_map(|class| {
            let assigned = super::syntax::assignments(&class.def.body);
            let queryset = assigned.into_iter().rfind(|(name, _)| *name == "queryset");
            let at = Scope {
                module: class.module,
                function: None,
            };
            queryset.map(|(_, value)| view.extent(at, value))
        });
        view.attribute = attribute.and_then(|extent| extent.models.into_iter().next());
        view
    }
}

/// A `get_queryset` that selects objects by the request.
struct Restriction<'a> {
    function: &'a Function<'a>,
    /// Models that the queryset may contain.
    models: BTreeSet<String>,
    /// The field and the part of the URL that it is compared with, if the queryset has no
    /// other condition.
    only_condition: Option<(&'a str, &'a str)>,
}

impl<'a> Restriction<'a> {
    fn of(view: &View<'a>) -> Option<Self> {
        let function = nearest(view.program, &view.ancestors)?;
        let returned = view.program.returned(function).into_iter().flatten();
        let extents = returned.map(|value| view.extent(function.scope(), value));
        let extents = Vec::from_iter(extents);
        let mut functions = vec![function];
        functions.extend(extents.iter().flat_map(|extent| &extent.inherited));
        if !selects_by_client(&functions, &extents) {
            return None;
        }
        let models = extents.into_iter().flat_map(|extent| extent.models);
        let models = BTreeSet::from_iter(models);
        (!models.is_empty()).then_some(Self {
            function,
            models,
            only_condition: only_condition(&functions),
        })
    }
}

/// The field of the only condition of a queryset and the part of the URL that it must have.
fn only_condition<'a>(functions: &[&'a Function<'a>]) -> Option<(&'a str, &'a str)> {
    let all = functions
        .iter()
        .flat_map(|function| calls(function.scope()));
    let mut conditions = all.filter(|call| {
        matches!(&*call.func, Expr::Attribute(method)
            if matches!(method.attr.as_str(), "get" | "filter" | "exclude")
                && !is_request_mapping(&method.value))
    });
    let (Some(call), None) = (conditions.next(), conditions.next()) else {
        return None;
    };
    let ([], [condition]) = (&*call.arguments.args, &*call.arguments.keywords) else {
        return None;
    };
    let is_excluded = matches!(&*call.func, Expr::Attribute(method)
        if method.attr.as_str() == "exclude");
    let field = condition.arg.as_ref().filter(|_| !is_excluded)?;
    Some((field.as_str(), url_part(&condition.value)?))
}

/// `pk` for `self.kwargs["pk"]` and `self.kwargs.get("pk")`.
fn url_part(expr: &Expr) -> Option<&str> {
    let (mapping, key) = match expr {
        Expr::Subscript(item) => (&*item.value, &*item.slice),
        Expr::Call(call) => match &*call.func {
            Expr::Attribute(method) if method.attr.as_str() == "get" => {
                (&*method.value, argument(call, 0, "key")?)
            }
            _ => return None,
        },
        _ => return None,
    };
    let is_url = matches!(dotted(mapping).as_deref(), Some("kwargs" | "self.kwargs"));
    string_literal(key).filter(|_| is_url)
}

/// The `get_queryset` that Python finds in these classes, if the project defines it.
fn nearest<'a>(program: &'a Program<'a>, classes: &[String]) -> Option<&'a Function<'a>> {
    let mut classes = classes.iter().take_while(|class| !is_generic_view(class));
    classes.find_map(|class| program.functions.get(&format!("{class}.get_queryset")))
}

/// Whether the functions read the URL or the request, other than the options that the
/// client gives to search or page through the results. If some kinds of request get all
/// objects, the handler may serve one of them, so the functions do not count.
fn selects_by_client(functions: &[&Function], extents: &[Extent]) -> bool {
    let mut reads = 0;
    let mut options = 0;
    let mut depends_on_kind = false;
    let mut unused = BTreeSet::new();
    for function in functions {
        // `log(self.request.user)` selects nothing.
        for_each_stmt(function.scope().body(), &mut |stmt| {
            if let Stmt::Expr(stmt) = stmt {
                let parts = subexpressions(&stmt.value).into_iter();
                unused.extend(parts.map(std::ptr::from_ref::<Expr>));
            }
        });
    }
    let all = functions.iter();
    let all = all.flat_map(|function| expressions(function.scope().body()));
    for expr in all.filter(|expr| !unused.contains(&std::ptr::from_ref::<Expr>(expr))) {
        match dotted(expr).as_deref() {
            Some("self.request" | "self.kwargs") => reads += 1,
            Some("self.request.query_params" | "self.request.GET") => options += 1,
            Some("self.request.method") => {
                options += 1;
                depends_on_kind = true;
            }
            Some("self.action") => depends_on_kind = true,
            _ => {}
        }
    }
    let is_restricted = extents.iter().any(|extent| extent.is_restricted);
    let is_open = extents.iter().any(|extent| extent.is_open);
    reads > options && is_restricted && !(depends_on_kind && is_open)
}

/// What a queryset may contain, depending on the path that led to it.
#[derive(Default)]
struct Extent<'a> {
    models: BTreeSet<String>,
    /// All objects: `Model.objects.all().select_related(...)` or `self.queryset`.
    is_open: bool,
    /// Some of them, or something unknown.
    is_restricted: bool,
    /// Methods of base classes that take part.
    inherited: Vec<&'a Function<'a>>,
}

impl<'a> View<'a> {
    fn extent(&self, scope: Scope<'a>, queryset: &'a Expr) -> Extent<'a> {
        let mut found = Extent::default();
        let mut pending = vec![(queryset, scope, false)];
        let mut seen = BTreeSet::new();
        while let Some((expr, scope, is_narrowed)) = pending.pop() {
            if !seen.insert((std::ptr::from_ref(expr), is_narrowed)) {
                continue;
            }
            // Where the queryset starts.
            let mut start = |model: Option<String>| {
                found.models.extend(model);
                found.is_open |= !is_narrowed;
                found.is_restricted |= is_narrowed;
            };
            match expr {
                Expr::Call(call) if is_super_queryset(call) => {
                    let class = scope.function.and_then(|function| function.class.as_ref());
                    let own = self.ancestors.iter().position(|name| Some(name) == class);
                    let bases = own.map_or(&[][..], |own| &self.ancestors[own + 1..]);
                    match nearest(self.program, bases) {
                        Some(base) => {
                            found.inherited.push(base);
                            let values = self.program.returned(base).into_iter().flatten();
                            pending.extend(values.map(|value| (value, base.scope(), is_narrowed)));
                        }
                        // The framework returns `self.queryset`.
                        None => start(self.attribute.clone()),
                    }
                }
                Expr::Call(call) => pending.push((&call.func, scope, is_narrowed)),
                Expr::Attribute(attr) if is_manager(&attr.attr) => {
                    start(self.program.resolve(scope, &attr.value));
                }
                Expr::Attribute(_) if dotted(expr).as_deref() == Some("self.queryset") => {
                    start(self.attribute.clone());
                }
                Expr::Attribute(attr) if attr.attr.as_str() == "none" => {}
                Expr::Attribute(attr) => {
                    let is_narrowed = is_narrowed || !keeps_extent(&attr.attr);
                    pending.push((&attr.value, scope, is_narrowed));
                }
                Expr::If(cond) => {
                    let values = [&*cond.body, &*cond.orelse];
                    pending.extend(values.map(|value| (value, scope, is_narrowed)));
                }
                Expr::Name(name) => {
                    let values = self.program.reaching(scope, name);
                    found.is_restricted |= values.is_empty();
                    pending.extend(values.into_iter().map(|value| (value, scope, is_narrowed)));
                }
                _ => found.is_restricted = true,
            }
        }
        found
    }
}

/// `super().get_queryset()`
fn is_super_queryset(call: &ExprCall) -> bool {
    let Expr::Attribute(method) = &*call.func else {
        return false;
    };
    let Expr::Call(object) = &*method.value else {
        return false;
    };
    method.attr.as_str() == "get_queryset"
        && matches!(&*object.func, Expr::Name(name) if name.id.as_str() == "super")
}

/// Queryset methods that return a queryset of the same objects.
fn keeps_extent(method: &str) -> bool {
    matches!(
        method,
        "all"
            | "select_related"
            | "prefetch_related"
            | "select_for_update"
            | "order_by"
            | "annotate"
            | "distinct"
            | "only"
            | "defer"
            | "using"
    )
}

fn is_manager(attribute: &str) -> bool {
    attribute == "objects" || attribute.ends_with("_objects")
}

fn bypasses<'a>(
    view: &View<'a>,
    function: &'a Function<'a>,
    restriction: &Restriction<'a>,
    severity: CheckSeverity,
) -> Vec<Finding> {
    let program = view.program;
    let name = function.def.name.as_str();
    if !is_handler(program, function) || is_restricted(program, function) {
        return Vec::new();
    }
    let scope = function.scope();
    let calls = calls(scope);
    let refined = refined(program, scope, &calls);
    let mut findings = Vec::new();
    for call in calls {
        if refined.contains(&std::ptr::from_ref(call)) {
            continue;
        }
        let Some(model) = looked_up(view, scope, call, restriction) else {
            continue;
        };
        let model = model.rsplit('.').next().unwrap_or_default();
        let (line, column) = scope.module.position(call);
        let queryset = restriction.function;
        let (queryset_line, queryset_column) = queryset.module.position(&queryset.def.name);
        let advice = match name {
            "get_object" => "",
            _ => "use self.get_object(), or ",
        };
        let mut finding = Finding::new(
            CHECK,
            "drf_queryset_bypass",
            severity,
            &scope.module.file,
            line,
            column,
            &function.qname,
            vec![
                function.qname.clone(),
                queryset.qname.clone(),
                model.to_string(),
            ],
            format!(
                "{name}() looks up {model} by an identifier from the request, outside the objects that get_queryset() ({}:{queryset_line}) allows for this request; {advice}look it up in self.get_queryset() and check the object permissions",
                queryset.module.file,
            ),
            None,
        );
        finding.evidence = vec![EvidenceStep {
            caller: function.class.clone().unwrap_or_default(),
            callee: queryset.qname.clone(),
            file: queryset.module.file.clone(),
            line: queryset_line,
            column: queryset_column,
            confidence: EdgeConfidence::Plausible,
        }];
        findings.push(finding);
    }
    findings
}

/// Calls whose result another condition narrows: the first call of
/// `Model.objects.filter(pk=pk).get(owner=user)`.
fn refined<'a>(
    program: &'a Program<'a>,
    scope: Scope<'a>,
    calls: &[&'a ExprCall],
) -> BTreeSet<*const ExprCall> {
    let mut found = BTreeSet::new();
    for call in calls {
        let narrowed = match &*call.func {
            Expr::Attribute(method)
                if matches!(method.attr.as_str(), "get" | "filter" | "exclude")
                    && !(call.arguments.args.is_empty() && call.arguments.keywords.is_empty()) =>
            {
                &*method.value
            }
            // `get_object_or_404(Model.objects.filter(pk=pk), owner=user)`
            func if !call.arguments.keywords.is_empty() && is_shortcut(program, scope, func) => {
                match call.arguments.args.first() {
                    Some(source) => source,
                    None => continue,
                }
            }
            _ => continue,
        };
        // Only querysets take part: `get(pk=pk).data.get("name")` narrows nothing.
        let mut pending = vec![narrowed];
        let mut seen = BTreeSet::new();
        while let Some(expr) = pending.pop() {
            if !seen.insert(std::ptr::from_ref(expr)) {
                continue;
            }
            match expr {
                Expr::Call(inner) => {
                    let Expr::Attribute(method) = &*inner.func else {
                        continue;
                    };
                    let name = method.attr.as_str();
                    let is_queryset = matches!(name, "filter" | "exclude") || keeps_extent(name);
                    if is_queryset && found.insert(std::ptr::from_ref(inner)) {
                        pending.push(&method.value);
                    }
                }
                // Querysets are lazy: `found = Model.objects.filter(pk=pk)`.
                Expr::Name(name) => {
                    let values = program.reaching(scope, name);
                    // Another use of the queryset may fetch the object without the condition.
                    let uses = expressions(scope.body()).into_iter().filter(|expr| {
                        matches!(expr, Expr::Name(other) if other.id == name.id
                        && other.ctx.is_load()
                        && program.reaching(scope, other).iter().any(
                            |value| values.iter().any(|own| std::ptr::eq(*own, *value))
                        ))
                    });
                    if uses.count() == 1 {
                        pending.extend(values);
                    }
                }
                _ => {}
            }
        }
    }
    found
}

fn is_shortcut<'a>(program: &'a Program<'a>, scope: Scope<'a>, func: &'a Expr) -> bool {
    matches!(
        program.resolve(scope, func).as_deref(),
        Some("django.shortcuts.get_object_or_404" | "rest_framework.generics.get_object_or_404")
    )
}

/// `invoice.owner != request.user`, or a local name for the user.
fn names_user(expr: &Expr) -> bool {
    match expr {
        Expr::Attribute(attr) => attr.attr.as_str().contains("user"),
        Expr::Name(name) => name.id.as_str().contains("user"),
        _ => false,
    }
}

/// A method that serves requests for one object, or `get_object` itself.
fn is_handler<'a>(program: &'a Program<'a>, function: &'a Function<'a>) -> bool {
    let name = function.def.name.as_str();
    let is_action = function.def.decorator_list.iter().any(|decorator| {
        let Expr::Call(call) = &decorator.expression else {
            return false;
        };
        let name = program.resolve(function.enclosing(program), &call.func);
        name.as_deref() == Some("rest_framework.decorators.action")
    });
    is_action
        || matches!(
            name,
            "get"
                | "post"
                | "put"
                | "patch"
                | "delete"
                | "retrieve"
                | "update"
                | "partial_update"
                | "destroy"
                | "get_object"
        )
}

/// Whether the method uses the queryset after all, or has a permission test of its own.
fn is_restricted(program: &Program, function: &Function) -> bool {
    let has_own_permissions = function.def.decorator_list.iter().any(|decorator| {
        let expr = &decorator.expression;
        subexpressions(expr).into_iter().any(|expr| match expr {
            Expr::Call(call) => {
                keyword(call, "permission_classes").is_some()
                    || dotted(&call.func).is_some_and(|name| is_permission_name(&name))
            }
            _ => dotted(expr).is_some_and(|name| is_permission_name(&name)),
        })
    });
    if has_own_permissions {
        return true;
    }
    let scope = function.scope();
    let mut is_restricted = false;
    for_each_stmt(scope.body(), &mut |stmt| {
        if let Stmt::If(branch) = stmt {
            let others = branch.elif_else_clauses.iter();
            let others = others.filter_map(|clause| clause.test.as_ref());
            is_restricted |= std::iter::once(&*branch.test)
                .chain(others)
                .flat_map(subexpressions)
                .any(names_user);
        }
    });
    is_restricted
        || calls(scope).into_iter().any(|call| {
            let name = match &*call.func {
                Expr::Attribute(method) => method.attr.as_str(),
                Expr::Name(name) => name.id.as_str(),
                _ => return false,
            };
            matches!(name, "get_queryset" | "filter_queryset")
                || name == "get_object" && function.def.name.as_str() != "get_object"
                || is_permission_name(name)
                || program
                    .resolve(scope, &call.func)
                    .is_some_and(|name| is_permission_name(&name))
        })
}

fn is_permission_name(name: &str) -> bool {
    // The function itself, not the model or module that it belongs to.
    let name = name.rsplit('.').next().unwrap_or(name).to_ascii_lowercase();
    ["perm", "access", "authorize", "allow", "can_"]
        .iter()
        .any(|word| name.contains(word))
}

/// The restricted model, if `call` looks it up by one value from the request alone.
fn looked_up<'a>(
    view: &View<'a>,
    scope: Scope<'a>,
    call: &'a ExprCall,
    restriction: &Restriction<'a>,
) -> Option<String> {
    let program = view.program;
    let (model, skipped) = if is_shortcut(program, scope, &call.func) {
        // `Model`, or a queryset of all its objects.
        let source = call.arguments.args.first()?;
        let extent = view.extent(scope, source);
        let model = if extent.is_open && !extent.is_restricted {
            extent.models.into_iter().next()
        } else {
            program.resolve(scope, source)
        };
        (model, 1)
    } else {
        let Expr::Attribute(method) = &*call.func else {
            return None;
        };
        if !matches!(method.attr.as_str(), "get" | "filter") {
            return None;
        }
        match &*method.value {
            Expr::Attribute(attr) if is_manager(&attr.attr) => {
                (program.resolve(scope, &attr.value), 0)
            }
            value if dotted(value).as_deref() == Some("self.queryset") => {
                (view.attribute.clone(), 0)
            }
            _ => return None,
        }
    };
    let model = model.filter(|model| restriction.models.contains(model))?;
    let [lookup] = &*call.arguments.keywords else {
        return None;
    };
    let is_alone = call.arguments.args.len() == skipped;
    let field = lookup.arg.as_ref()?.as_str();
    let is_identifier = matches!(field, "pk" | "id" | "uuid" | "slug") || field.ends_with("_id");
    let part = match &lookup.value {
        // A parameter of the handler has the name of its part of the URL.
        Expr::Name(name) if program.reaching(scope, name).is_empty() => Some(name.id.as_str()),
        value => url_part(value),
    };
    let repeats_queryset =
        part.is_some_and(|part| restriction.only_condition == Some((field, part)));
    (is_alone
        && is_identifier
        && !repeats_queryset
        && is_request_value(program, scope, &lookup.value))
    .then_some(model)
}

/// A URL parameter of the handler, `kwargs["pk"]` or a value in the request's data.
fn is_request_value<'a>(program: &'a Program<'a>, scope: Scope<'a>, expr: &'a Expr) -> bool {
    let mut pending = vec![expr];
    let mut seen = BTreeSet::new();
    while let Some(expr) = pending.pop() {
        if !seen.insert(std::ptr::from_ref(expr)) {
            continue;
        }
        match expr {
            Expr::Name(name) => {
                let id = name.id.as_str();
                let params = scope.function.map(|function| &function.def.parameters);
                let is_param = params.is_some_and(|params| {
                    let mut names = params.iter_non_variadic_params();
                    names.any(|param| param.name().as_str() == id)
                });
                let replaced = scope.function.and_then(|at| last_overwrite(at, name));
                if is_param && replaced.is_none() && !matches!(id, "self" | "request") {
                    return true;
                }
                pending.extend(program.reaching(scope, name));
            }
            Expr::Subscript(item) => {
                if maps_request(program, scope, &item.value) {
                    return true;
                }
            }
            Expr::Call(call) => {
                if matches!(&*call.func, Expr::Attribute(method)
                    if method.attr.as_str() == "get" && maps_request(program, scope, &method.value))
                {
                    return true;
                }
                // `to_uuid(pk)`
                pending.extend(argument(call, 0, ""));
            }
            _ => {}
        }
    }
    false
}

/// The parts of the URL or the values that the client sent, also by a local name.
fn maps_request<'a>(program: &'a Program<'a>, scope: Scope<'a>, expr: &'a Expr) -> bool {
    let Expr::Name(name) = expr else {
        return is_request_mapping(expr);
    };
    let variadic = scope.function.and_then(|f| f.def.parameters.kwarg.as_ref());
    let is_variadic = variadic.is_some_and(|param| param.name.id == name.id)
        && scope
            .function
            .is_some_and(|at| last_overwrite(at, name).is_none());
    let values = program.reaching(scope, name);
    is_variadic || values.into_iter().any(is_request_mapping)
}

fn is_request_mapping(expr: &Expr) -> bool {
    matches!(
        dotted(expr).as_deref(),
        Some(
            "kwargs"
                | "self.kwargs"
                | "request.data"
                | "self.request.data"
                | "request.query_params"
                | "self.request.query_params"
                | "request.GET"
                | "self.request.GET"
        )
    )
}
