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
use ruff_python_ast::{Expr, ExprCall, ExprName, Stmt, StmtIf};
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
                let known = findings.entry((position, restriction.names()));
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
    let mut found = Vec::new();
    if is_generic_view(class) {
        found.push("get_object");
    } else if !class.starts_with("rest_framework.mixins.") {
        return found;
    }
    let name = class.rsplit('.').next().unwrap_or_default();
    if name.ends_with("ModelViewSet") {
        found.push("retrieve");
        if name == "ModelViewSet" {
            found.extend(["update", "partial_update", "destroy"]);
        }
        return found;
    }
    // `RetrieveModelMixin` has `retrieve`, and `RetrieveAPIView` has `get` as well.
    for (part, methods, actions) in [
        ("Retrieve", &["get"][..], &["retrieve"][..]),
        ("List", &["get"], &[]),
        ("Create", &["post"], &[]),
        ("Update", &["put", "patch"], &["update", "partial_update"]),
        ("Destroy", &["delete"], &["destroy"]),
    ] {
        if name.contains(part) {
            found.extend(actions);
            if name.ends_with("View") {
                found.extend(methods);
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
    /// Whether that queryset has a condition.
    is_attribute_restricted: bool,
}

impl<'a> View<'a> {
    fn new(program: &'a Program<'a>, ancestors: Vec<String>) -> Self {
        let mut view = Self {
            program,
            ancestors,
            attribute: None,
            is_attribute_restricted: false,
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
        if let Some(extent) = attribute {
            view.is_attribute_restricted = extent.is_restricted;
            // `Model.objects.none()` gives no object to look up.
            let has_objects = extent.is_open || extent.is_restricted;
            view.attribute = extent.models.into_iter().next().filter(|_| has_objects);
        }
        view
    }
}

/// A `get_queryset` that selects objects by the request.
struct Restriction<'a> {
    function: &'a Function<'a>,
    /// Methods of base classes that `function` calls through `super()`.
    inherited: Vec<&'a Function<'a>>,
    /// Models that the queryset may contain.
    models: BTreeSet<String>,
    /// The field and the part of the URL that it is compared with, if the methods have no
    /// other condition.
    only_condition: Option<(&'a str, &'a str)>,
    /// Whether the class attribute `queryset` adds a condition.
    has_class_condition: bool,
}

impl<'a> Restriction<'a> {
    fn of(view: &View<'a>) -> Option<Self> {
        let function = nearest(view.program, &view.ancestors)?;
        let returned = view.program.returned(function).into_iter().flatten();
        let extents = returned.map(|value| view.extent(function.scope(), value));
        let extents = Vec::from_iter(extents);
        let mut functions = vec![function];
        for base in extents.iter().flat_map(|extent| &extent.inherited) {
            if !functions.iter().any(|known| known.qname == base.qname) {
                functions.push(base);
            }
        }
        if !selects_by_client(view.program, &functions, &extents) {
            return None;
        }
        let has_class_condition = extents.iter().any(|extent| extent.has_class_condition);
        let models = extents.into_iter().flat_map(|extent| extent.models);
        let models = BTreeSet::from_iter(models);
        (!models.is_empty()).then_some(Self {
            function,
            models,
            only_condition: only_condition(view.program, &functions),
            has_class_condition,
            inherited: functions.split_off(1),
        })
    }

    /// Names of the methods that take part.
    fn names(&self) -> Vec<&'a str> {
        let methods = std::iter::once(&self.function).chain(&self.inherited);
        methods.map(|method| method.qname.as_str()).collect()
    }
}

/// The field of the only condition of a queryset and the part of the URL that it must have.
fn only_condition<'a>(
    program: &'a Program<'a>,
    functions: &[&'a Function<'a>],
) -> Option<(&'a str, &'a str)> {
    let scopes = functions.iter().map(|function| function.scope());
    let all = scopes.flat_map(|scope| calls(scope).into_iter().map(move |call| (scope, call)));
    let mut conditions = all.filter(|(_, call)| {
        matches!(&*call.func, Expr::Attribute(method)
            if matches!(method.attr.as_str(), "get" | "filter" | "exclude")
                && !is_request_mapping(&method.value))
    });
    let (Some((scope, call)), None) = (conditions.next(), conditions.next()) else {
        return None;
    };
    let ([], [condition]) = (&*call.arguments.args, &*call.arguments.keywords) else {
        return None;
    };
    let is_excluded = matches!(&*call.func, Expr::Attribute(method)
        if method.attr.as_str() == "exclude");
    let field = condition.arg.as_ref().filter(|_| !is_excluded)?;
    let value = match &condition.value {
        Expr::Name(name) => match program.reaching(scope, name)[..] {
            [value] => value,
            _ => return None,
        },
        value => value,
    };
    Some((field.as_str(), url_part(value)?))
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

/// Whether the URL or the request decides which objects the functions return, other than
/// by the options that the client gives to search or page through the results. If some
/// kinds of request get all objects, the handler may serve one of them, so the functions
/// do not count.
fn selects_by_client<'a>(
    program: &'a Program<'a>,
    functions: &[&'a Function<'a>],
    extents: &[Extent],
) -> bool {
    let mut is_selected = false;
    let mut depends_on_kind = false;
    for function in functions {
        let scope = function.scope();
        // The returned values and the conditions, with the names that they use.
        let mut pending = Vec::from_iter(program.returned(function).into_iter().flatten());
        for_each_stmt(scope.body(), &mut |stmt| {
            if let Stmt::If(branch) = stmt
                && decides_values(branch)
            {
                pending.extend(tests(branch));
            }
        });
        let mut seen = BTreeSet::new();
        while let Some(expr) = pending.pop() {
            if !seen.insert(std::ptr::from_ref(expr)) {
                continue;
            }
            let parts = subexpressions(expr);
            // `self.request` in `self.request.user`
            let objects = parts.iter().filter_map(|part| match part {
                Expr::Attribute(attr) => Some(std::ptr::from_ref(&*attr.value)),
                _ => None,
            });
            let objects = BTreeSet::from_iter(objects);
            for part in parts {
                if objects.contains(&std::ptr::from_ref(part)) {
                    continue;
                }
                let path = path(program, scope, part);
                let is_known = path.as_ref().is_some_and(|path| path.starts_with("self."));
                if let Some(path) = path {
                    let request = path.strip_prefix("self.request");
                    let read = request.map(|rest| rest.split('.').nth(1).unwrap_or_default());
                    depends_on_kind |= path == "self.action" || read == Some("method");
                    is_selected |= path.starts_with("self.kwargs")
                        || read.is_some_and(|it| !matches!(it, "query_params" | "GET" | "method"));
                }
                if let Some(name) = root(part).filter(|_| !is_known) {
                    pending.extend(program.reaching(scope, name));
                }
            }
        }
    }
    let is_restricted = extents.iter().any(|extent| extent.is_restricted);
    let is_open = extents.iter().any(|extent| extent.is_open);
    is_selected && is_restricted && !(depends_on_kind && is_open)
}

/// Conditions of an `if` statement and its `elif` clauses.
fn tests(branch: &StmtIf) -> impl Iterator<Item = &Expr> {
    let others = branch.elif_else_clauses.iter();
    std::iter::once(&*branch.test).chain(others.filter_map(|clause| clause.test.as_ref()))
}

/// Whether a branch returns or assigns something. Others only log or raise.
fn decides_values(branch: &StmtIf) -> bool {
    let mut found = false;
    let others = branch.elif_else_clauses.iter().map(|clause| &*clause.body);
    for body in std::iter::once(&*branch.body).chain(others) {
        for_each_stmt(body, &mut |stmt| {
            found |= matches!(
                stmt,
                Stmt::Return(_) | Stmt::Assign(_) | Stmt::AnnAssign(_) | Stmt::AugAssign(_)
            );
        });
    }
    found
}

/// `request` in `request.user.id`
fn root(mut expr: &Expr) -> Option<&ExprName> {
    loop {
        match expr {
            Expr::Attribute(attr) => expr = &attr.value,
            Expr::Name(name) => return Some(name),
            _ => return None,
        }
    }
}

/// The dotted form of `expr`: `self.request.user` for `request.user` after
/// `request = self.request`.
fn path<'a>(program: &'a Program<'a>, scope: Scope<'a>, expr: &'a Expr) -> Option<String> {
    let mut path = dotted(expr)?;
    let mut first = root(expr)?;
    let mut seen = BTreeSet::new();
    while seen.insert(std::ptr::from_ref(first)) {
        let [value] = program.reaching(scope, first)[..] else {
            break;
        };
        let (Some(start), Some(next)) = (dotted(value), root(value)) else {
            break;
        };
        path = format!("{start}{}", &path[first.id.len()..]);
        first = next;
    }
    Some(path)
}

/// The part of the objects that a queryset contains.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Reach {
    All,
    Some,
    None,
}

/// What a queryset may contain, depending on the path that led to it.
#[derive(Default)]
struct Extent<'a> {
    models: BTreeSet<String>,
    /// All objects: `Model.objects.all().select_related(...)` or `self.queryset`.
    is_open: bool,
    /// Some of them, or something unknown.
    is_restricted: bool,
    /// The class attribute `queryset` is involved and has a condition.
    has_class_condition: bool,
    /// Methods of base classes that take part.
    inherited: Vec<&'a Function<'a>>,
}

impl<'a> View<'a> {
    fn extent(&self, scope: Scope<'a>, queryset: &'a Expr) -> Extent<'a> {
        let mut found = Extent::default();
        let mut pending = vec![(queryset, scope, Reach::All)];
        let mut seen = BTreeSet::new();
        while let Some((expr, scope, reach)) = pending.pop() {
            if !seen.insert((std::ptr::from_ref(expr), reach)) {
                continue;
            }
            // Where the queryset starts.
            let mut start = |model: Option<String>| {
                found.models.extend(model);
                found.is_open |= reach == Reach::All;
                found.is_restricted |= reach == Reach::Some;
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
                            pending.extend(values.map(|value| (value, base.scope(), reach)));
                        }
                        // The framework returns `self.queryset`.
                        None => {
                            start(self.attribute.clone());
                            found.has_class_condition |= self.is_attribute_restricted;
                        }
                    }
                }
                Expr::Call(call) => pending.push((&call.func, scope, reach)),
                Expr::Attribute(attr) if is_manager(&attr.attr) => {
                    start(self.program.resolve(scope, &attr.value));
                }
                Expr::Attribute(_) if dotted(expr).as_deref() == Some("self.queryset") => {
                    start(self.attribute.clone());
                    found.has_class_condition |= self.is_attribute_restricted;
                }
                Expr::Attribute(attr) => {
                    let reach = match attr.attr.as_str() {
                        // It still tells the model.
                        "none" => Reach::None,
                        name if keeps_extent(name) => reach,
                        _ => reach.max(Reach::Some),
                    };
                    pending.push((&attr.value, scope, reach));
                }
                Expr::If(cond) => {
                    let values = [&*cond.body, &*cond.orelse];
                    pending.extend(values.map(|value| (value, scope, reach)));
                }
                Expr::Name(name) => {
                    let values = self.program.reaching(scope, name);
                    found.is_restricted |= values.is_empty() && reach != Reach::None;
                    pending.extend(values.into_iter().map(|value| (value, scope, reach)));
                }
                _ => found.is_restricted |= reach != Reach::None,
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
        let (queryset_line, _) = queryset.module.position(&queryset.def.name);
        let advice = match name {
            "get_object" => "",
            _ => "use self.get_object(), or ",
        };
        let mut entities = vec![
            function.qname.clone(),
            queryset.qname.clone(),
            model.to_string(),
        ];
        entities.extend(restriction.inherited.iter().map(|base| base.qname.clone()));
        let mut finding = Finding::new(
            CHECK,
            "drf_queryset_bypass",
            severity,
            &scope.module.file,
            line,
            column,
            &function.qname,
            entities,
            format!(
                "{name}() looks up {model} by an identifier from the request, outside the objects that get_queryset() ({}:{queryset_line}) allows for this request; {advice}look it up in self.get_queryset() and check the object permissions",
                queryset.module.file,
            ),
            None,
        );
        // The view, its `get_queryset`, and the methods that it reaches through `super()`.
        let mut caller = function.class.clone().unwrap_or_default();
        for method in std::iter::once(&queryset).chain(&restriction.inherited) {
            let (line, column) = method.module.position(&method.def.name);
            finding.evidence.push(EvidenceStep {
                caller,
                callee: method.qname.clone(),
                file: method.module.file.clone(),
                line,
                column,
                confidence: EdgeConfidence::Plausible,
            });
            caller = method.qname.clone();
        }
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
    let narrowed = calls.iter().filter_map(|call| {
        Some(match &*call.func {
            Expr::Attribute(method)
                if matches!(method.attr.as_str(), "get" | "filter" | "exclude")
                    && !(call.arguments.args.is_empty() && call.arguments.keywords.is_empty()) =>
            {
                &*method.value
            }
            // `get_object_or_404(Model.objects.filter(pk=pk), owner=user)`
            func if !call.arguments.keywords.is_empty() && is_shortcut(program, scope, func) => {
                call.arguments.args.first()?
            }
            _ => return None,
        })
    });
    let narrowed = Vec::from_iter(narrowed);
    let mut found = BTreeSet::new();
    for source in &narrowed {
        // Only querysets take part: `get(pk=pk).data.get("name")` narrows nothing.
        let mut pending = vec![*source];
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
                    let uses = Vec::from_iter(uses);
                    let is_narrowed =
                        |expr: &&Expr| narrowed.iter().any(|own| std::ptr::eq(*own, *expr));
                    if uses.len() == 1 || uses.iter().all(is_narrowed) {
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
fn names_user<'a>(program: &'a Program<'a>, scope: Scope<'a>, test: &'a Expr) -> bool {
    subexpressions(test).into_iter().any(|expr| match expr {
        Expr::Attribute(attr) => attr.attr.as_str().contains("user"),
        Expr::Name(name) => {
            name.id.as_str().contains("user")
                || path(program, scope, expr).is_some_and(|path| path.contains(".user"))
        }
        _ => false,
    })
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
fn is_restricted<'a>(program: &'a Program<'a>, function: &'a Function<'a>) -> bool {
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
            is_restricted |= tests(branch).any(|test| names_user(program, scope, test));
        }
    });
    is_restricted |= expressions(scope.body())
        .into_iter()
        .any(|expr| matches!(expr, Expr::If(cond) if names_user(program, scope, &cond.test)));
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
        Expr::Name(name) => match program.reaching(scope, name)[..] {
            [] => Some(name.id.as_str()),
            [value] => url_part(value),
            _ => None,
        },
        value => url_part(value),
    };
    let keeps_class_condition = matches!(&*call.func, Expr::Attribute(method)
        if dotted(&method.value).as_deref() == Some("self.queryset"));
    let repeats_queryset = (keeps_class_condition || !restriction.has_class_condition)
        && part.is_some_and(|part| restriction.only_condition == Some((field, part)));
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
            // `pk or request.data["pk"]`
            Expr::BoolOp(either) => pending.extend(&either.values),
            Expr::If(cond) => pending.extend([&*cond.body, &*cond.orelse]),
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
