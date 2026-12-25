//! Django REST framework views that fetch an object around their own `get_queryset`.
//!
//! A view that builds its queryset from the request restricts which objects each user can
//! reach. A handler that looks the same model up by an identifier from the URL, without
//! `get_object()`, reaches all of them.
use super::evidence::EvidenceStep;
use super::source::{Sources, dotted};
use super::syntax::{
    Function, Program, Scope, argument, calls, expressions, for_each_stmt, keyword, string_literal,
    subexpressions,
};
use super::{CheckSeverity, Finding};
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
    let mut findings = Vec::new();
    for class in program.classes.keys() {
        let ancestors = program.ancestors(class);
        if !ancestors.iter().any(|base| is_generic_view(base)) {
            continue;
        }
        let Some(restriction) = Restriction::of(&program, &ancestors) else {
            continue;
        };
        let prefix = format!("{class}.");
        for function in program.functions.range(prefix.clone()..) {
            let (name, function) = function;
            if !name.starts_with(&prefix) {
                break;
            }
            if function.class.as_ref() == Some(class) {
                findings.extend(bypass(&program, function, &restriction, severity));
            }
        }
    }
    (findings, sources.unavailable)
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
}

impl<'a> Restriction<'a> {
    fn of(program: &'a Program<'a>, ancestors: &[String]) -> Option<Self> {
        let nearest = |name: &str| {
            let methods = ancestors.iter().map(|class| format!("{class}.{name}"));
            methods
                .filter_map(|name| program.functions.get(&name))
                .next()
        };
        let function = nearest("get_queryset")?;
        if !selects_by_client(program, function) {
            return None;
        }
        let mut models = BTreeSet::new();
        for value in program.returned(function).into_iter().flatten() {
            models.extend(model_of(program, function.scope(), value));
        }
        // `super().get_queryset()` and `self.queryset` start from the class attribute.
        for class in ancestors
            .iter()
            .filter_map(|name| program.classes.get(name))
        {
            let at = Scope {
                module: class.module,
                function: None,
            };
            let assigned = super::syntax::assignments(&class.def.body);
            let queryset = assigned.into_iter().rfind(|(name, _)| *name == "queryset");
            if let Some((_, value)) = queryset {
                models.extend(model_of(program, at, value));
                break;
            }
        }
        (!models.is_empty()).then_some(Self { function, models })
    }
}

/// Whether the function reads the URL or the request, other than the options that the
/// client gives to search or page through the results. If some kinds of request get all
/// objects, the handler may serve one of them, so the function does not count.
fn selects_by_client<'a>(program: &'a Program<'a>, function: &'a Function<'a>) -> bool {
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
    let mut returned = program.returned(function).into_iter().flatten();
    reads > options && !(depends_on_kind && returned.any(selects_all))
}

/// `Model.objects.all().select_related(...)`
fn selects_all(queryset: &Expr) -> bool {
    let mut current = queryset;
    loop {
        match current {
            Expr::Call(call) => current = &call.func,
            Expr::Attribute(attr) if is_manager(&attr.attr) => return true,
            Expr::Attribute(attr)
                if matches!(
                    attr.attr.as_str(),
                    "all" | "select_related" | "prefetch_related" | "order_by" | "annotate"
                ) =>
            {
                current = &attr.value;
            }
            _ => return false,
        }
    }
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

fn bypass<'a>(
    program: &'a Program<'a>,
    function: &'a Function<'a>,
    restriction: &Restriction<'a>,
    severity: CheckSeverity,
) -> Option<Finding> {
    let name = function.def.name.as_str();
    if !is_handler(function) || is_restricted(program, function) {
        return None;
    }
    let scope = function.scope();
    let (call, model) = calls(scope).into_iter().find_map(|call| {
        let model = looked_up(program, scope, call, restriction)?;
        Some((call, model))
    })?;
    let model = model.rsplit('.').next().unwrap_or_default().to_string();
    let (line, column) = scope.module.position(call);
    let class = function.class.clone().unwrap_or_default();
    let queryset = restriction.function;
    let (queryset_line, queryset_column) = queryset.module.position(&queryset.def.name);
    let mut finding = Finding::new(
        CHECK,
        "drf_queryset_bypass",
        severity,
        &scope.module.file,
        line,
        column,
        &function.qname,
        vec![function.qname.clone(), model.clone()],
        format!(
            "{name}() looks up {model} by an identifier from the request, outside the objects that get_queryset() ({}:{queryset_line}) allows for this request; use self.get_object()",
            queryset.module.file,
        ),
        None,
    );
    finding.evidence = vec![EvidenceStep {
        caller: class,
        callee: queryset.qname.clone(),
        file: queryset.module.file.clone(),
        line: queryset_line,
        column: queryset_column,
        confidence: EdgeConfidence::Plausible,
    }];
    Some(finding)
}

/// A method that serves requests for one object, or `get_object` itself.
fn is_handler(function: &Function) -> bool {
    let name = function.def.name.as_str();
    let is_action = function.def.decorator_list.iter().any(|decorator| {
        matches!(&decorator.expression, Expr::Call(call)
            if dotted(&call.func).is_some_and(|name| name.ends_with("action")))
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
            is_restricted |= subexpressions(&branch.test).into_iter().any(
                |expr| matches!(expr, Expr::Attribute(attr) if attr.attr.as_str().contains("user")),
            );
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
    let name = name.to_ascii_lowercase();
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
            let model = model_of(program, scope, source);
            (model.or_else(|| program.resolve(scope, source)), 1)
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
                    (restriction.models.first().cloned(), 0)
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
    (is_alone && is_identifier && is_request_value(program, scope, &lookup.value)).then_some(model)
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
                if is_param && !matches!(id, "self" | "request") {
                    return true;
                }
                let values = program.local_values(scope, id);
                pending.extend(values.into_iter().flat_map(|(values, _)| values));
            }
            Expr::Subscript(item) => {
                if is_request_mapping(&item.value) && string_literal(&item.slice).is_some() {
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
        )
    )
}
