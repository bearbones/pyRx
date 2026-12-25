//! Django REST framework views that fetch an object around their own `get_queryset`.
//!
//! A view that builds its queryset from the request restricts which objects each user can
//! reach. A handler that looks the same model up by an identifier from the URL, without
//! `get_object()`, reaches all of them.
use super::evidence::EvidenceStep;
use super::source::{Sources, dotted};
use super::syntax::{
    Function, Program, Scope, argument, calls, expressions, for_each_stmt, keyword, last_overwrite,
    subexpressions,
};
use super::{CheckSeverity, Finding};
use crate::graph::ProgramIndex;
use crate::model::EdgeConfidence;
use ruff_python_ast::{Expr, ExprCall, ExprName, Stmt};
use ruff_text_size::Ranged;
use std::collections::{BTreeMap, BTreeSet};

const CHECK: &str = "drf-queryset-bypass";

pub(super) fn check(
    index: &ProgramIndex,
    severity: CheckSeverity,
) -> (Vec<Finding>, BTreeMap<String, String>) {
    let sources = Sources::load(index, |_| true);
    let program = Program::new(index, &sources);
    // Views that inherit one handler share its findings.
    let mut findings: BTreeMap<_, Finding> = BTreeMap::new();
    for class in program.classes.keys() {
        let ancestors = program.ancestors(class);
        if !ancestors.iter().any(|base| is_generic_view(base)) {
            continue;
        }
        let Some(restriction) = Restriction::of(&program, &ancestors) else {
            continue;
        };
        for handler in methods(&program, &ancestors) {
            for finding in bypasses(&program, handler, &restriction, severity) {
                let position = (finding.file.clone(), finding.line, finding.column);
                // Any of the views may be the one that combines the two methods.
                let known = findings.entry(position).or_insert(finding);
                known.entities.push(class.clone());
            }
        }
    }
    (findings.into_values().collect(), sources.unavailable)
}

/// Methods of a class, inherited ones included, that no nearer class overrides.
fn methods<'a>(program: &'a Program<'a>, ancestors: &[String]) -> Vec<&'a Function<'a>> {
    let mut found = BTreeMap::new();
    for class in ancestors {
        let prefix = format!("{class}.");
        let functions = program.functions.range(prefix.clone()..);
        for (_, function) in functions.take_while(|(name, _)| name.starts_with(&prefix)) {
            if function.class.as_ref() == Some(class) {
                let name = function.def.name.as_str();
                found.entry(name).or_insert(function);
            }
        }
    }
    found.into_values().collect()
}

/// Views that offer `get_object()` and `get_queryset()`.
fn is_generic_view(class: &str) -> bool {
    class.strip_prefix("rest_framework.generics.").is_some()
        || matches!(
            class.strip_prefix("rest_framework.viewsets."),
            Some("GenericViewSet" | "ModelViewSet" | "ReadOnlyModelViewSet")
        )
}

/// A `get_queryset` that selects objects by the request.
struct Restriction<'a> {
    function: &'a Function<'a>,
    /// Models that the queryset may contain.
    models: BTreeSet<String>,
    /// Model of the class attribute `queryset`.
    attribute: Option<String>,
    /// The field compared with a part of the URL, if the queryset has no other condition.
    only_condition: Option<String>,
}

impl<'a> Restriction<'a> {
    fn of(program: &'a Program<'a>, ancestors: &[String]) -> Option<Self> {
        let function = nearest(program, ancestors, "get_queryset")?;
        if !selects_by_client(program, ancestors, function) {
            return None;
        }
        let mut models = BTreeSet::new();
        for value in program.returned(function).into_iter().flatten() {
            models.extend(model_of(program, function.scope(), value));
        }
        let classes = ancestors
            .iter()
            .filter_map(|name| program.classes.get(name));
        let attribute = classes.flat_map(|class| {
            let at = Scope {
                module: class.module,
                function: None,
            };
            let assigned = super::syntax::assignments(&class.def.body);
            let queryset = assigned.into_iter().rfind(|(name, _)| *name == "queryset");
            queryset.map(|(_, value)| model_of(program, at, value))
        });
        let attribute = attribute.into_iter().next().flatten();
        let uses_attribute = expressions(function.scope().body()).iter().any(|expr| {
            // `super().get_queryset()` returns the attribute.
            dotted(expr).as_deref() == Some("self.queryset")
                || matches!(expr, Expr::Name(name) if name.id.as_str() == "super")
        });
        if uses_attribute {
            models.extend(attribute.clone());
        }
        (!models.is_empty()).then_some(Self {
            function,
            models,
            attribute,
            only_condition: only_condition(function),
        })
    }
}

/// The field of the only condition of a queryset, if its value comes from the URL.
fn only_condition(function: &Function) -> Option<String> {
    let mut conditions = calls(function.scope()).into_iter().filter(|call| {
        matches!(&*call.func, Expr::Attribute(method)
            if matches!(method.attr.as_str(), "get" | "filter" | "exclude"))
    });
    let (Some(call), None) = (conditions.next(), conditions.next()) else {
        return None;
    };
    let ([], [condition]) = (&*call.arguments.args, &*call.arguments.keywords) else {
        return None;
    };
    let mut parts = subexpressions(&condition.value).into_iter();
    let is_from_url = parts.any(|part| dotted(part).as_deref() == Some("self.kwargs"));
    let field = condition.arg.as_ref().filter(|_| is_from_url)?;
    Some(field.to_string())
}

/// The method that a lookup of `name` in these classes finds.
fn nearest<'a>(
    program: &'a Program<'a>,
    classes: &[String],
    name: &str,
) -> Option<&'a Function<'a>> {
    let mut methods = classes.iter().map(|class| format!("{class}.{name}"));
    methods.find_map(|name| program.functions.get(&name))
}

/// Whether the function reads the URL or the request, other than the options that the
/// client gives to search or page through the results. If some kinds of request get all
/// objects, the handler may serve one of them, so the function does not count.
fn selects_by_client<'a>(
    program: &'a Program<'a>,
    ancestors: &[String],
    function: &'a Function<'a>,
) -> bool {
    let mut reads = 0;
    let mut options = 0;
    let mut depends_on_kind = false;
    for expr in expressions(function.scope().body()) {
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
    let returned = program.returned(function).into_iter().flatten();
    let extents = returned.map(|value| Extent::of(program, ancestors, function.scope(), value));
    let extents = Vec::from_iter(extents);
    let is_restricted = extents.iter().any(|extent| extent.is_restricted);
    let is_open = extents.iter().any(|extent| extent.is_open);
    reads > options && is_restricted && !(depends_on_kind && is_open)
}

/// What a queryset may contain, depending on the path that led to it.
#[derive(Default)]
struct Extent {
    /// All objects: `Model.objects.all().select_related(...)` or `self.queryset`.
    is_open: bool,
    /// Some of them, or something unknown.
    is_restricted: bool,
}

impl Extent {
    fn of<'a>(
        program: &'a Program<'a>,
        ancestors: &[String],
        scope: Scope<'a>,
        queryset: &'a Expr,
    ) -> Self {
        let mut found = Self::default();
        let mut pending = vec![(queryset, scope)];
        let mut seen = BTreeSet::new();
        while let Some((expr, scope)) = pending.pop() {
            if !seen.insert(std::ptr::from_ref(expr)) {
                continue;
            }
            match expr {
                Expr::Call(call) if is_super_queryset(call) => {
                    let class = scope.function.and_then(|function| function.class.as_ref());
                    let own = ancestors.iter().position(|name| Some(name) == class);
                    let bases = own.map_or(&[][..], |own| &ancestors[own + 1..]);
                    match nearest(program, bases, "get_queryset") {
                        Some(base) => {
                            let values = program.returned(base).into_iter().flatten();
                            pending.extend(values.map(|value| (value, base.scope())));
                        }
                        // The framework returns `self.queryset`.
                        None => found.is_open = true,
                    }
                }
                Expr::Call(call) => pending.push((&call.func, scope)),
                Expr::Attribute(attr)
                    if is_manager(&attr.attr) || attr.attr.as_str() == "queryset" =>
                {
                    found.is_open = true;
                }
                Expr::Attribute(attr) if keeps_extent(&attr.attr) => {
                    pending.push((&attr.value, scope));
                }
                Expr::Name(name) => {
                    let values = reaching(program, scope, name);
                    found.is_restricted |= values.is_empty();
                    pending.extend(values.into_iter().map(|value| (value, scope)));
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

/// Values that `name` may have where it is read. Assignments later in a loop are left out.
fn reaching<'a>(program: &'a Program<'a>, scope: Scope<'a>, name: &ExprName) -> Vec<&'a Expr> {
    let Some((values, at)) = program.local_values(scope, name.id.as_str()) else {
        return Vec::new();
    };
    let is_own = at.function.map(|f| &f.qname) == scope.function.map(|f| &f.qname);
    let replaced = scope.function.and_then(|at| last_overwrite(at, name));
    let reaches = |value: &&&Expr| {
        value.end() <= name.start() && replaced.is_none_or(|stmt| value.start() >= stmt.start())
    };
    let values = values.iter().filter(|value| !is_own || reaches(value));
    values.copied().collect()
}

/// The model at the start of `Model.objects.filter(...).order_by(...)`.
fn model_of<'a>(program: &'a Program<'a>, scope: Scope<'a>, expr: &'a Expr) -> Option<String> {
    // The manager directly follows the model, which may be `models.Model`.
    let mut current = expr;
    let mut seen = BTreeSet::new();
    while seen.insert(std::ptr::from_ref(current)) {
        match current {
            Expr::Call(call) => current = &call.func,
            Expr::Attribute(attr) if is_manager(&attr.attr) => {
                return program.resolve(scope, &attr.value);
            }
            Expr::Attribute(attr) => current = &attr.value,
            Expr::Name(name) => {
                let (values, _) = program.local_values(scope, name.id.as_str())?;
                current = values.first()?;
            }
            _ => return None,
        }
    }
    None
}

fn is_manager(attribute: &str) -> bool {
    attribute == "objects" || attribute.ends_with("_objects")
}

fn bypasses<'a>(
    program: &'a Program<'a>,
    function: &'a Function<'a>,
    restriction: &Restriction<'a>,
    severity: CheckSeverity,
) -> Vec<Finding> {
    let name = function.def.name.as_str();
    if !is_handler(program, function) || is_restricted(program, function) {
        return Vec::new();
    }
    let scope = function.scope();
    let calls = calls(scope);
    let refined = refined(&calls);
    let mut findings = Vec::new();
    for call in calls {
        if refined.contains(&std::ptr::from_ref(call)) {
            continue;
        }
        let Some(model) = looked_up(program, scope, call, restriction) else {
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
fn refined(calls: &[&ExprCall]) -> BTreeSet<*const ExprCall> {
    let mut found = BTreeSet::new();
    for call in calls {
        let Expr::Attribute(method) = &*call.func else {
            continue;
        };
        let has_condition = matches!(method.attr.as_str(), "get" | "filter" | "exclude")
            && !(call.arguments.args.is_empty() && call.arguments.keywords.is_empty());
        if !has_condition {
            continue;
        }
        // Only querysets take part: `get(pk=pk).data.get("name")` narrows nothing.
        let mut receiver = &*method.value;
        while let Expr::Call(inner) = receiver {
            let Expr::Attribute(method) = &*inner.func else {
                break;
            };
            let name = method.attr.as_str();
            if !matches!(name, "filter" | "exclude") && !keeps_extent(name) {
                break;
            }
            found.insert(std::ptr::from_ref(inner));
            receiver = &method.value;
        }
    }
    found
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
                .any(|expr| matches!(expr, Expr::Attribute(attr) if attr.attr.as_str().contains("user")));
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
    program: &'a Program<'a>,
    scope: Scope<'a>,
    call: &'a ExprCall,
    restriction: &Restriction<'a>,
) -> Option<String> {
    let resolved = program.resolve(scope, &call.func);
    let (model, skipped) = match resolved.as_deref() {
        Some(
            "django.shortcuts.get_object_or_404" | "rest_framework.generics.get_object_or_404",
        ) => {
            let source = call.arguments.args.first()?;
            // `Model`, or a queryset of all its objects.
            let model = if dotted(source).as_deref() == Some("self.queryset") {
                restriction.attribute.clone()
            } else {
                let extent = Extent::of(program, &[], scope, source);
                let queryset = (extent.is_open && !extent.is_restricted)
                    .then(|| model_of(program, scope, source));
                queryset.unwrap_or_else(|| program.resolve(scope, source))
            };
            (model, 1)
        }
        _ => {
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
                    (restriction.attribute.clone(), 0)
                }
                _ => return None,
            }
        }
    };
    let model = model.filter(|model| restriction.models.contains(model))?;
    let [lookup] = &*call.arguments.keywords else {
        return None;
    };
    let is_alone = call.arguments.args.len() == skipped;
    let field = lookup.arg.as_ref()?.as_str();
    let is_identifier = matches!(field, "pk" | "id" | "uuid" | "slug") || field.ends_with("_id");
    let repeats_queryset = restriction.only_condition.as_deref() == Some(field);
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
                pending.extend(reaching(program, scope, name));
            }
            Expr::Subscript(item) => {
                if is_request_mapping(&item.value) {
                    return true;
                }
            }
            Expr::Call(call) => {
                if matches!(&*call.func, Expr::Attribute(method)
                    if method.attr.as_str() == "get" && is_request_mapping(&method.value))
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
