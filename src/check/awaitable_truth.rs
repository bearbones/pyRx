//! `awaitable-truth-test`: a coroutine used as a condition is always true.
use crate::check::source::{Module, Sources};
use crate::check::syntax::{self, Function, Program, mentions};
use crate::check::{CheckSeverity, Finding};
use crate::graph::ProgramIndex;
use crate::model::{CallEdge, CallEdgeKind, EntityKind, EntityNode, ModuleShard};
use ruff_python_ast::visitor::{
    Visitor, walk_comprehension, walk_except_handler, walk_expr, walk_pattern, walk_stmt,
};
use ruff_python_ast::{
    Alias, BoolOp, Comprehension, ExceptHandler, Expr, ExprCall, Parameter, Parameters, Pattern,
    Stmt, StmtClassDef, UnaryOp,
};
use ruff_text_size::Ranged;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

/// Calls whose result is a coroutine or async generator, by file and source span.
type Calls<'a> = BTreeMap<(&'a str, u32, u32), &'a CallEdge>;

pub(super) fn check(
    index: &ProgramIndex,
    severity: CheckSeverity,
) -> (Vec<Finding>, BTreeMap<String, String>) {
    let mut awaitable: BTreeMap<&str, bool> = BTreeMap::new();
    let calls: Calls = index
        .calls
        .iter()
        .filter(|call| {
            matches!(
                call.kind,
                CallEdgeKind::Direct
                    | CallEdgeKind::BoundMethod
                    | CallEdgeKind::DynamicDispatch
                    | CallEdgeKind::SuperCall
                    // A function whose name starts with a capital letter.
                    | CallEdgeKind::Constructor
            ) && *awaitable
                .entry(&call.callee)
                .or_insert_with(|| returns_awaitable(index, &call.callee))
        })
        .map(|call| ((&*call.file, call.byte_start, call.byte_end), call))
        .collect();
    let callers: BTreeSet<&str> = calls.keys().map(|(file, ..)| *file).collect();
    let is_caller = |shard: &ModuleShard| callers.contains(&*shard.file);
    let mut sources = Sources::load_shards(index, is_caller, |_| true);
    let tests_coroutine = |module: &Module| {
        let tested = Scope::of(&module.body, None).tested_calls();
        tested
            .iter()
            .any(|call| calls.contains_key(&span(&module.file, call)))
    };
    let files: BTreeSet<String> = sources
        .modules
        .iter()
        .filter(|module| tests_coroutine(module))
        .map(|module| module.file.clone())
        .collect();
    if files.is_empty() {
        return (Vec::new(), sources.unavailable);
    }

    // Decide what the names mean, for which the whole project is needed.
    sources = Sources::load_shards(index, |_| true, |_| true);
    let program = Program::new(index, &sources);
    let classes = Classes::new(&program, &sources);
    let mut findings = Vec::new();
    for module in sources.modules.iter().filter(|m| files.contains(&m.file)) {
        let mut visible = Visible {
            program: &program,
            classes: &classes,
            assigned: assigned_attributes(&module.body, true),
            module,
            calls: &calls,
            scopes: Vec::new(),
        };
        let body = Scope::of(&module.body, None);
        body.report(&mut visible, None, &module.name, &mut findings);
    }
    let findings = findings.into_iter().map(|call| finding(call, severity));
    (findings.collect(), sources.unavailable)
}

/// Identifies a call as in the index.
fn span<'a>(file: &'a str, call: &ExprCall) -> (&'a str, u32, u32) {
    (file, call.start().to_u32(), call.end().to_u32())
}

fn finding(call: &CallEdge, severity: CheckSeverity) -> Finding {
    let name = call.callee.rsplit('.').next().unwrap_or(&call.callee);
    Finding::new(
        "awaitable-truth-test",
        "unawaited_condition",
        severity,
        &call.file,
        call.line,
        call.column,
        &call.caller,
        vec![call.caller.clone(), call.callee.clone()],
        format!(
            "'{}' tests what async '{name}' returns before it runs; that object is always true",
            call.caller
        ),
        None,
    )
    .with_evidence(std::slice::from_ref(call))
}

/// Whether every indexed definition of `callee` gives a coroutine or async generator.
fn returns_awaitable(index: &ProgramIndex, callee: &str) -> bool {
    let ids = index.entities_by_qname.get(callee);
    ids.is_some_and(|ids| ids.iter().all(|&id| is_plain_async(&index.entities[id])))
}

fn is_plain_async(entity: &EntityNode) -> bool {
    matches!(
        entity.kind,
        EntityKind::AsyncFunction | EntityKind::AsyncMethod
    )
}

/// Where the class of a variable is written down.
#[derive(Clone, Copy)]
enum Type<'a> {
    Annotation(&'a Expr),
    Result(&'a ExprCall),
    /// `self` or `cls`.
    Own,
}

/// Names bound in one scope, with the number of times, and the types of some of them.
type Names<'a> = (BTreeMap<&'a str, usize>, BTreeMap<&'a str, Type<'a>>);

/// What the scopes around an expression say about its names.
struct Visible<'a, 'm> {
    program: &'m Program<'m>,
    classes: &'m Classes<'m>,
    module: &'m Module,
    calls: &'m Calls<'a>,
    /// Attributes assigned in the module.
    assigned: BTreeSet<&'m str>,
    /// The module and the enclosing functions, outermost first.
    scopes: Vec<Names<'m>>,
}

impl<'a, 'm> Visible<'a, 'm> {
    /// The indexed call, if `call` certainly gives a coroutine. The index alone does not
    /// tell, as it does not follow assignments and shadowed names.
    fn coroutine(
        &self,
        call: &ExprCall,
        function: Option<&'m Function<'m>>,
    ) -> Option<&'a CallEdge> {
        let edge = *self.calls.get(&span(&self.module.file, call))?;
        let (owner, method) = edge.callee.rsplit_once('.')?;
        let scope = syntax::Scope {
            module: self.module,
            function,
        };
        // The module may replace the function: `policy.lookup = print`.
        if call.func.is_attribute_expr() && self.assigned.contains(method) {
            return None;
        }
        let is_named = root(&call.func).is_some_and(|name| self.is_bound_once(name))
            && self.program.resolve(scope, &call.func).as_ref() == Some(&edge.callee);
        let is_async = if self.program.classes.contains_key(owner) {
            let object = call.func.as_attribute_expr().map(|method| &*method.value);
            let class = match object {
                _ if is_named => Some(owner.to_string()),
                Some(object) => self.class_of(object, owner, scope),
                None => None,
            };
            class.is_some_and(|class| self.classes.is_async_method(&class, owner, method))
        } else {
            is_named
                && is_async_function(self.program, &edge.callee)
                && self.classes.is_defined_once(&edge.callee)
        };
        is_async.then_some(edge)
    }

    /// The class that the code gives `object`, or `indexed` if only the index tells.
    fn class_of(&self, object: &Expr, indexed: &str, scope: syntax::Scope<'m>) -> Option<String> {
        let types = |name: &str| {
            let mut nearest = self.scopes.iter().rev();
            let (_, types) = nearest.find(|(bound, _)| bound.contains_key(name))?;
            types.get(name).copied()
        };
        if let Some(name) = root(object) {
            if !self.is_bound_once(name) {
                return None;
            }
            // `Policy.allows()` on the class itself.
            let named = self.program.resolve(scope, object);
            if let Some(class) = &named
                && self.program.classes.contains_key(class)
            {
                return named;
            }
        }
        match object {
            Expr::Name(name) => match types(&name.id)? {
                Type::Annotation(annotation) => self.annotated(annotation, scope),
                Type::Result(call) => self.result(call, scope),
                Type::Own => {
                    let mut function = scope.function?;
                    while !function.binds(&name.id) {
                        function = self.program.functions.get(function.parent.as_ref()?)?;
                    }
                    let mut decorators = function.def.decorator_list.iter();
                    let is_static = decorators.any(|decorator| {
                        let name = decorator.expression.as_name_expr();
                        name.is_some_and(|name| name.id.as_str() == "staticmethod")
                    });
                    function.class.clone().filter(|_| !is_static)
                }
            },
            // `self.policy`: the index has seen the assignments in the class.
            Expr::Attribute(attribute) => {
                let is_known = types(root(&attribute.value)?).is_some();
                is_known.then(|| indexed.to_string())
            }
            Expr::Call(call) => match &*call.func {
                Expr::Name(name) if name.id.as_str() == "super" => {
                    let is_plain = call.arguments.is_empty() && self.is_builtin("super");
                    is_plain.then(|| indexed.to_string())
                }
                _ => self.result(call, scope),
            },
            _ => None,
        }
    }

    /// The class of what `call` returns.
    fn result(&self, call: &ExprCall, scope: syntax::Scope<'m>) -> Option<String> {
        if !root(&call.func).is_some_and(|name| self.is_bound_once(name)) {
            return None;
        }
        let callee = self.program.resolve(scope, &call.func)?;
        if self.program.classes.contains_key(&callee) {
            return Some(callee);
        }
        let function = self.program.functions.get(&callee)?;
        if function.def.is_async || !function.def.decorator_list.is_empty() {
            return None;
        }
        let returns = function.def.returns.as_deref()?;
        self.annotated(returns, function.enclosing(self.program))
    }

    /// The class that an annotation names.
    fn annotated(&self, annotation: &Expr, scope: syntax::Scope<'m>) -> Option<String> {
        let class = self.program.resolve(scope, annotation)?;
        self.program.classes.contains_key(&class).then_some(class)
    }

    fn is_bound_once(&self, name: &str) -> bool {
        let mut nearest = self.scopes.iter().rev();
        nearest.find_map(|(bound, _)| bound.get(name)) == Some(&1)
    }

    fn is_builtin(&self, name: &str) -> bool {
        let mut scopes = self.scopes.iter();
        !scopes.any(|(bound, _)| bound.contains_key(name))
    }
}

/// Whether calling the function `qname` runs its own async body. Any decorator that is
/// not known may run the coroutine and return its result.
fn is_async_function(program: &Program, qname: &str) -> bool {
    let Some(function) = program.functions.get(qname) else {
        return false;
    };
    let scope = function.enclosing(program);
    let mut decorators = function.def.decorator_list.iter();
    returns_awaitable(program.index, qname)
        && decorators.all(|decorator| {
            let name = program.resolve(scope, &decorator.expression);
            name.is_some_and(|name| {
                let typing = name.strip_prefix("typing.");
                let typing = typing.or_else(|| name.strip_prefix("typing_extensions."));
                matches!(typing, Some("override" | "final"))
                    || ["staticmethod", "classmethod", "abc.abstractmethod"].contains(&&*name)
            })
        })
}

/// Methods of the project's classes, summarized when first needed.
struct Classes<'a> {
    program: &'a Program<'a>,
    modules: BTreeMap<&'a str, &'a Module>,
    /// Number of times each module binds its names at module level.
    names: RefCell<BTreeMap<&'a str, BTreeMap<&'a str, usize>>>,
    /// Names bound in each class body and attributes assigned in its methods.
    members: RefCell<BTreeMap<String, Rc<Members<'a>>>>,
    /// Attributes that each module assigns on objects other than `self` and `cls`.
    assigned: RefCell<BTreeMap<&'a str, Rc<BTreeSet<&'a str>>>>,
    verdicts: RefCell<BTreeMap<(String, String), bool>>,
}

struct Members<'a> {
    bound: BTreeMap<&'a str, usize>,
    assigned: BTreeSet<&'a str>,
}

impl<'a> Classes<'a> {
    fn new(program: &'a Program<'a>, sources: &'a Sources) -> Self {
        let modules = sources.modules.iter();
        Self {
            program,
            modules: modules.map(|module| (&*module.name, module)).collect(),
            names: Default::default(),
            members: Default::default(),
            assigned: Default::default(),
            verdicts: Default::default(),
        }
    }

    /// Whether `method`, which the index found in `owner`, is async for objects of
    /// `class` and of every subclass.
    fn is_async_method(&self, class: &str, owner: &str, method: &str) -> bool {
        let index = self.program.index;
        let inherits = self.ancestors(class).iter().any(|base| base == owner);
        let key = (class.to_string(), method.to_string());
        if let Some(verdict) = self.verdicts.borrow().get(&key) {
            return *verdict && inherits;
        }
        let subclasses = index.subclasses.get(class).into_iter().flatten();
        let mut classes = std::iter::once(class).chain(subclasses.map(String::as_str));
        let verdict = classes.all(|class| self.finds_async_method(class, method));
        self.verdicts.borrow_mut().insert(key, verdict);
        verdict && inherits
    }

    /// Whether `qname` means the same function or class wherever it is used.
    fn is_defined_once(&self, qname: &str) -> bool {
        let Some((parent, name)) = qname.rsplit_once('.') else {
            return false;
        };
        let once = |names: &BTreeMap<&str, usize>| names.get(name) == Some(&1);
        let is_once = match self.modules.get(parent) {
            Some(module) => {
                let mut names = self.names.borrow_mut();
                let of_module = || Scope::of(&module.body, None).bound;
                once(names.entry(&module.name).or_insert_with(of_module))
            }
            None => self.members(parent).is_none_or(|class| once(&class.bound)),
        };
        is_once && !self.program.is_replaced(qname)
    }

    fn ancestors(&self, class: &str) -> &'a [String] {
        let index = self.program.index;
        let id = index.entity_by_qname.get(class);
        id.map_or(&[], |&id| &index.entities[id].mro)
    }

    /// Whether looking up `method` on an object of exactly `class` gives an async one.
    fn finds_async_method(&self, class: &str, method: &str) -> bool {
        let known = self.ancestors(class).iter().map(|owner| {
            let members = self.members(owner);
            (owner, members.filter(|_| self.is_defined_once(owner)))
        });
        let known: Vec<_> = known.collect();
        let mut members = known.iter().filter_map(|(_, members)| members.as_ref());
        if members.any(|members| members.assigned.contains(method)) {
            return false;
        }
        for (owner, members) in known {
            // A class whose source is unknown may define the method too.
            let Some(members) = members else {
                return false;
            };
            if let Some(times) = members.bound.get(method) {
                let qname = format!("{owner}.{method}");
                return *times == 1 && is_async_function(self.program, &qname);
            }
        }
        false
    }

    fn assigned_outside(&self, module: &str) -> Rc<BTreeSet<&'a str>> {
        let Some((name, module)) = self.modules.get_key_value(module) else {
            return Default::default();
        };
        let mut assigned = self.assigned.borrow_mut();
        let collect = || Rc::new(assigned_attributes(&module.body, false));
        Rc::clone(assigned.entry(name).or_insert_with(collect))
    }

    fn members(&self, class: &str) -> Option<Rc<Members<'a>>> {
        let def: &'a StmtClassDef = self.program.classes.get(class)?.def;
        let mut members = self.members.borrow_mut();
        let members = members.entry(class.to_string()).or_insert_with(|| {
            let mut assigned = assigned_attributes(&def.body, true);
            // The module may replace a method: `Policy.allows = print`.
            let module = class.rsplit_once('.').map_or(class, |(module, _)| module);
            assigned.extend(self.assigned_outside(module).iter());
            Rc::new(Members {
                bound: Scope::of(&def.body, None).bound,
                assigned,
            })
        });
        Some(Rc::clone(members))
    }
}

/// How the names of one scope are bound and used. Nested functions and classes are
/// kept apart; lambdas and comprehensions count as part of the scope. Names that those
/// bind count twice, as they may hide another meaning of the name.
#[derive(Default)]
struct Scope<'a> {
    /// Expressions whose truth value decides something.
    tests: Vec<&'a Expr>,
    /// Arguments of `bool()`.
    conversions: Vec<&'a Expr>,
    /// Number of times each name is bound, in any way.
    bound: BTreeMap<&'a str, usize>,
    types: BTreeMap<&'a str, Type<'a>>,
    /// Names declared `global` or `nonlocal`.
    shared: BTreeSet<&'a str>,
    /// Values whose only destination is the name.
    values: BTreeMap<&'a str, &'a Expr>,
    loads: BTreeMap<&'a str, usize>,
    /// Loads that treat the value as the function's result, other than tests.
    inspected: BTreeMap<&'a str, usize>,
    nested: Vec<&'a Stmt>,
}

impl<'a> Scope<'a> {
    fn of(body: &'a [Stmt], parameters: Option<&'a Parameters>) -> Self {
        let mut scope = Self::default();
        let parameters = parameters.into_iter().flat_map(|p| p.iter());
        for (position, parameter) in parameters.enumerate() {
            let name = parameter.name().as_str();
            scope.bind(name);
            if let Some(annotation) = parameter.annotation() {
                scope.types.insert(name, Type::Annotation(annotation));
            } else if position == 0 && matches!(name, "self" | "cls") {
                scope.types.insert(name, Type::Own);
            }
        }
        scope.visit_body(body);
        scope
    }

    /// The tested calls of this scope and those nested in it, without regard to what
    /// the names mean.
    fn tested_calls(&self) -> Vec<&'a ExprCall> {
        let tests = self.tests.iter().chain(&self.conversions);
        let mut calls: Vec<_> = tests.flat_map(|test| self.results(test)).collect();
        for stmt in &self.nested {
            let body = match stmt {
                Stmt::FunctionDef(def) => &def.body,
                Stmt::ClassDef(def) => &def.body,
                _ => continue,
            };
            calls.extend(Scope::of(body, None).tested_calls());
        }
        calls
    }

    /// Names that nested functions assign through `global` or `nonlocal`.
    fn rebound(&self) -> BTreeSet<&'a str> {
        let mut found = BTreeSet::new();
        for stmt in &self.nested {
            let body = match stmt {
                Stmt::FunctionDef(def) => &def.body,
                Stmt::ClassDef(def) => &def.body,
                _ => continue,
            };
            let nested = Scope::of(body, None);
            let shared = nested.shared.iter();
            found.extend(shared.filter(|name| nested.bound.contains_key(*name)));
            found.extend(nested.rebound());
        }
        found
    }

    /// Calls that may give the value of a tested expression.
    fn results(&self, test: &'a Expr) -> Vec<&'a ExprCall> {
        let values = match tested_name(test) {
            Some(name) => {
                let own = || test.as_named_expr().map(|named| &*named.value);
                self.values.get(name).copied().or_else(own)
            }
            None => Some(test),
        };
        let mut found = Vec::new();
        if let Some(value) = values {
            outcomes(value, &mut found);
        }
        found.into_iter().filter_map(Expr::as_call_expr).collect()
    }

    /// Collect the tested coroutine calls of this scope and those nested in it.
    fn report<'e>(
        &self,
        visible: &mut Visible<'e, 'a>,
        function: Option<&'a Function<'a>>,
        qname: &str,
        found: &mut Vec<&'e CallEdge>,
    ) {
        let is_class = visible.program.classes.contains_key(qname);
        let is_module = visible.scopes.is_empty();
        let own = self.bound.iter();
        let own = own.filter(|(name, _)| !self.shared.contains(*name));
        let mut own: BTreeMap<_, _> = own.map(|(name, times)| (*name, *times)).collect();
        for name in self.rebound() {
            own.entry(name).and_modify(|times| *times += 1);
        }
        if is_class {
            // `Program` does not know the names of a class body.
            own.values_mut().for_each(|times| *times += 1);
        }
        let mut types = self.types.clone();
        for (name, value) in &self.values {
            if let Expr::Call(call) = value {
                types.entry(name).or_insert(Type::Result(call));
            }
        }
        visible.scopes.push((own, types));
        let mut tests = self.tests.clone();
        if visible.is_builtin("bool") {
            tests.extend(&self.conversions);
        }
        let mut times_tested: BTreeMap<&str, usize> = BTreeMap::new();
        for test in &tests {
            if let Expr::Name(name) = test {
                *times_tested.entry(&name.id).or_default() += 1;
            }
        }
        let mut seen = BTreeSet::new();
        for test in tests {
            if let Some(name) = tested_name(test) {
                let tested = times_tested.get(name).copied().unwrap_or_default();
                if is_module || is_class || !self.keeps(name, tested) {
                    continue;
                }
            }
            for call in self.results(test) {
                let edge = visible.coroutine(call, function);
                found.extend(edge.filter(|edge| seen.insert(edge.byte_start)));
            }
        }
        // Names of a class body are not visible in its methods.
        let class = is_class.then(|| visible.scopes.pop());
        for stmt in &self.nested {
            match stmt {
                Stmt::FunctionDef(def) => {
                    let qname = format!("{qname}.{}", def.name);
                    let function = visible.program.functions.get(&qname);
                    let is_only = !visible.program.redefined.contains(&qname);
                    if let Some(function) = function.filter(|_| is_only) {
                        let scope = Scope::of(&def.body, Some(&def.parameters));
                        scope.report(visible, Some(function), &qname, found);
                    }
                }
                Stmt::ClassDef(def) => {
                    let qname = format!("{qname}.{}", def.name);
                    Scope::of(&def.body, None).report(visible, function, &qname, found);
                }
                _ => {}
            }
        }
        if class.is_none() {
            visible.scopes.pop();
        }
    }

    /// Whether a value bound to the local variable `name` is only ever used as if it
    /// were the function's result. A coroutine that is awaited, returned, stored or
    /// passed on may still be run, so testing it is not necessarily a mistake.
    fn keeps(&self, name: &str, tested: usize) -> bool {
        let count = |uses: &BTreeMap<&str, usize>| uses.get(name).copied().unwrap_or_default();
        count(&self.bound) == 1
            && count(&self.loads) == count(&self.inspected) + tested
            && !self.shared.contains(name)
            && !self.nested.iter().any(|stmt| mentions(*stmt, name))
    }

    fn bind(&mut self, name: &'a str) {
        *self.bound.entry(name).or_default() += 1;
    }

    fn inspect(&mut self, value: &'a Expr) {
        if let Expr::Name(name) = value {
            *self.inspected.entry(&name.id).or_default() += 1;
        }
    }

    /// Record the value of `name := value` where it does not go anywhere else.
    fn name_result(&mut self, expr: &'a Expr) {
        if let Expr::Named(e) = expr
            && let Expr::Name(name) = &*e.target
        {
            self.values.insert(&name.id, &e.value);
        }
    }

    /// Record a condition.
    fn test(&mut self, expr: &'a Expr) {
        let mut tests = Vec::new();
        outcomes(expr, &mut tests);
        tests.iter().for_each(|test| self.name_result(test));
        self.tests.extend(tests);
    }
}

impl<'a> Visitor<'a> for Scope<'a> {
    fn visit_stmt(&mut self, stmt: &'a Stmt) {
        match stmt {
            Stmt::FunctionDef(def) => {
                self.bind(&def.name);
                self.nested.push(stmt);
                // Decorators and defaults are evaluated here, not in the function.
                let decorators = def.decorator_list.iter().map(|d| &d.expression);
                let defaults = def.parameters.iter().filter_map(|p| p.default());
                decorators.chain(defaults).for_each(|e| self.visit_expr(e));
                return;
            }
            Stmt::ClassDef(def) => {
                self.bind(&def.name);
                self.nested.push(stmt);
                let decorators = def.decorator_list.iter().map(|d| &d.expression);
                decorators.for_each(|e| self.visit_expr(e));
                def.arguments.iter().for_each(|a| self.visit_arguments(a));
                return;
            }
            // The value of `name or other` as a statement goes nowhere.
            Stmt::Expr(s) => {
                if let Expr::BoolOp(e) = &*s.value
                    && e.op == BoolOp::Or
                    && let Some((_, others)) = e.values.split_last()
                {
                    let others = others.iter().filter(|e| !e.is_call_expr());
                    others.for_each(|operand| self.test(operand));
                }
            }
            Stmt::Global(s) => self.shared.extend(s.names.iter().map(|name| name.as_str())),
            Stmt::Nonlocal(s) => self.shared.extend(s.names.iter().map(|name| name.as_str())),
            Stmt::If(s) => {
                self.test(&s.test);
                for clause in &s.elif_else_clauses {
                    clause.test.iter().for_each(|test| self.test(test));
                }
            }
            Stmt::While(s) => self.test(&s.test),
            Stmt::Assert(s) => self.test(&s.test),
            Stmt::Match(s) => {
                let guards = s.cases.iter().filter_map(|case| case.guard.as_deref());
                guards.for_each(|guard| self.test(guard));
            }
            Stmt::Assign(s) => {
                if let [Expr::Name(name)] = &*s.targets {
                    self.values.insert(&name.id, &s.value);
                }
            }
            // `name: type` binds nothing.
            Stmt::AnnAssign(s) if s.value.is_none() && s.target.is_name_expr() => return,
            Stmt::AnnAssign(s) => {
                if let (Expr::Name(name), Some(value)) = (&*s.target, &s.value) {
                    self.types.insert(&name.id, Type::Annotation(&s.annotation));
                    self.values.insert(&name.id, value);
                }
            }
            _ => {}
        }
        walk_stmt(self, stmt);
    }

    fn visit_expr(&mut self, expr: &'a Expr) {
        match expr {
            Expr::Name(e) if e.ctx.is_load() => *self.loads.entry(&e.id).or_default() += 1,
            Expr::Name(e) => self.bind(&e.id),
            Expr::UnaryOp(e) if e.op == UnaryOp::Not => self.test(&e.operand),
            Expr::If(e) => self.test(&e.test),
            Expr::BoolOp(e) => {
                let others = e.values.split_last().map_or(&[][..], |(_, others)| others);
                for operand in others {
                    // `value or other` gives the value, which may then be awaited. After a
                    // call, `other` is never evaluated, which is a mistake in any case.
                    if e.op == BoolOp::And || operand.is_call_expr() {
                        self.test(operand);
                    }
                }
            }
            Expr::Call(e) if matches!(&*e.func, Expr::Name(f) if f.id.as_str() == "bool") => {
                if let Some(argument) = e.arguments.args.first() {
                    outcomes(argument, &mut self.conversions);
                }
            }
            Expr::Attribute(e) if !is_coroutine_member(&e.attr) => self.inspect(&e.value),
            Expr::Subscript(e) => self.inspect(&e.value),
            Expr::Compare(e) => {
                for operand in &e.operands {
                    self.inspect(operand);
                    self.name_result(operand);
                }
            }
            _ => {}
        }
        walk_expr(self, expr);
    }

    fn visit_comprehension(&mut self, comprehension: &'a Comprehension) {
        comprehension.ifs.iter().for_each(|test| self.test(test));
        self.visit_expr(&comprehension.target);
        walk_comprehension(self, comprehension);
    }

    /// A parameter of a lambda.
    fn visit_parameter(&mut self, parameter: &'a Parameter) {
        self.bind(&parameter.name);
        self.bind(&parameter.name);
    }

    fn visit_alias(&mut self, alias: &'a Alias) {
        self.bind(match &alias.asname {
            Some(name) => name,
            None => alias.name.split('.').next().unwrap_or_default(),
        });
    }

    fn visit_except_handler(&mut self, handler: &'a ExceptHandler) {
        let ExceptHandler::ExceptHandler(clause) = handler;
        clause.name.iter().for_each(|name| self.bind(name));
        walk_except_handler(self, handler);
    }

    fn visit_pattern(&mut self, pattern: &'a Pattern) {
        let name = match pattern {
            Pattern::MatchAs(capture) => capture.name.as_ref(),
            Pattern::MatchStar(capture) => capture.name.as_ref(),
            Pattern::MatchMapping(mapping) => mapping.rest.as_ref(),
            _ => None,
        };
        name.into_iter().for_each(|name| self.bind(name));
        walk_pattern(self, pattern);
    }
}

/// The expressions that may give the value of `expr`. Calls before the last operand of
/// `or` are left out, as `Scope::visit_expr` records those wherever they appear.
fn outcomes<'a>(expr: &'a Expr, found: &mut Vec<&'a Expr>) {
    match expr {
        Expr::BoolOp(e) => {
            if let Some((last, others)) = e.values.split_last() {
                if e.op == BoolOp::Or {
                    let others = others.iter().filter(|e| !e.is_call_expr());
                    others.for_each(|operand| outcomes(operand, found));
                }
                outcomes(last, found);
            }
        }
        Expr::If(e) => {
            outcomes(&e.body, found);
            outcomes(&e.orelse, found);
        }
        _ => found.push(expr),
    }
}

/// Every `name` in `object.name = value`, which may replace a method or function. `own`
/// includes those where the object is `self` or `cls`.
fn assigned_attributes(body: &[Stmt], own: bool) -> BTreeSet<&str> {
    struct Collect<'a> {
        found: BTreeSet<&'a str>,
        own: bool,
    }
    impl<'a> Visitor<'a> for Collect<'a> {
        fn visit_expr(&mut self, expr: &'a Expr) {
            if let Expr::Attribute(e) = expr
                && e.ctx.is_store()
                && (self.own
                    || !matches!(&*e.value, Expr::Name(object)
                    if matches!(object.id.as_str(), "self" | "cls")))
            {
                self.found.insert(&e.attr);
            }
            walk_expr(self, expr);
        }
    }
    let mut collect = Collect {
        found: BTreeSet::new(),
        own,
    };
    collect.visit_body(body);
    collect.found
}

/// The variable whose value `test` decides on.
fn tested_name(test: &Expr) -> Option<&str> {
    let name = match test {
        Expr::Named(named) => &named.target,
        name => name,
    };
    name.as_name_expr().map(|name| name.id.as_str())
}

/// The first name of `a.b.c`.
fn root(expr: &Expr) -> Option<&str> {
    match expr {
        Expr::Name(name) => Some(&name.id),
        Expr::Attribute(attribute) => root(&attribute.value),
        _ => None,
    }
}

/// Members through which a coroutine or async generator is run or closed.
fn is_coroutine_member(attribute: &str) -> bool {
    let run = ["send", "throw", "close", "asend", "athrow", "aclose"];
    run.contains(&attribute)
        || ["__await__", "__aiter__", "__anext__"].contains(&attribute)
        || attribute.starts_with("cr_")
        || attribute.starts_with("ag_")
}
