//! Exceptions handled by project decorators that wrap the decorated function.
use super::source::Sources;
use super::syntax::{
    Function, Program, Scope, ancestors, calls_with_handlers, expressions, for_each_stmt,
    is_metadata, mentions,
};
use crate::graph::ProgramIndex;
use crate::indexer::is_route_or_cli_decorator;
use crate::model::CallEdgeKind;
use crate::names::Bindings;
use ruff_python_ast::visitor::{Visitor, walk_expr, walk_stmt};
use ruff_python_ast::{ExceptHandler, Expr, Stmt};
use std::collections::{BTreeMap, BTreeSet};

/// One `except` clause around a call.
struct Handler {
    /// Classes it catches. `None` for a bare `except:`.
    caught: Option<Vec<String>>,
    /// Some of its classes could not be named, so it may catch anything.
    unclear: bool,
    raises: Vec<Raised>,
}
/// An exception raised by the body of an `except` clause.
enum Raised {
    /// The caught exception itself.
    Same,
    Other(Ancestry),
}
/// An exception, given by its class and all known base classes.
#[derive(Clone, Default, PartialEq, Eq, PartialOrd, Ord)]
struct Ancestry {
    names: Vec<String>,
    /// Some ancestor is an external class, whose own bases are not known.
    open: bool,
}

impl Ancestry {
    fn unknown() -> Self {
        Self {
            names: vec!["BaseException".to_string()],
            open: true,
        }
    }
}

/// What the wrappers of a function let through.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Leaving {
    Nothing,
    /// The exception that left the body.
    Same,
    /// Something else, or possibly something else.
    Replaced,
}

/// The handlers of the enclosing `try` statements, innermost first.
type Handlers = Vec<Vec<Handler>>;

struct Guard {
    /// The guard sits below every route/CLI registration decorator, so the
    /// registered callable is the wrapper rather than the bare function.
    inside_registration: bool,
    /// Handlers around each call of the decorated function.
    calls: Vec<Handlers>,
}

/// Wrappers around every function decorated by a resolvable project decorator.
pub struct DecoratorGuards<'a> {
    index: &'a ProgramIndex,
    /// Defining module of exception names as the index spells them.
    canonical: BTreeMap<&'a str, String>,
    by_symbol: BTreeMap<String, Vec<Guard>>,
    /// Sources that could not be read, with the reason.
    /// Their decorators are treated as handling nothing.
    pub unavailable: BTreeMap<String, String>,
}

impl<'a> DecoratorGuards<'a> {
    pub fn new(index: &'a ProgramIndex) -> Self {
        let is_project = |name: &str| {
            let package = name.split('.').next().unwrap_or(name);
            let mut modules = index.shards.iter().map(|shard| &shard.module_name);
            modules.any(|module| module.split('.').next() == Some(package))
        };
        let mut callees: Vec<_> = index
            .calls
            .iter()
            .filter(|edge| edge.kind == CallEdgeKind::Decorator)
            .map(|edge| edge.callee.as_str())
            .collect();
        callees.sort_unstable();
        callees.dedup();
        // Reading every source is needed only to follow a decorator of the project.
        let sources = if callees.into_iter().any(is_project) {
            Sources::load(index, |_| true)
        } else {
            Sources::default()
        };
        let program = Program::new(index, &sources);
        let mut by_symbol = BTreeMap::new();
        for (name, function) in &program.functions {
            let guards = guards(&program, function);
            if !guards.is_empty() && !program.redefined.contains(name) {
                by_symbol.insert(name.clone(), guards);
            }
        }
        let raises = index.entities.iter().flat_map(|entity| &entity.raises);
        let canonical = raises
            .map(|raise| raise.exception_type.as_str())
            .map(|name| (name, program.canonical(name)))
            .collect();
        Self {
            index,
            canonical,
            by_symbol,
            unavailable: sources.unavailable,
        }
    }

    /// What reaches callers (`at_boundary == false`) or the framework
    /// (`at_boundary == true`) when an exception leaves the body of `symbol`.
    pub fn leaving(&self, symbol: &str, exc_type: &str, at_boundary: bool) -> Leaving {
        let Some(guards) = self.by_symbol.get(symbol) else {
            return Leaving::Same;
        };
        let name = self.canonical.get(exc_type).map_or(exc_type, |name| name);
        let original = BTreeSet::from([ancestry(self.index, name)]);
        // Each wrapper sees what the wrappers below it let through.
        let mut escaping = original.clone();
        for guard in guards {
            if at_boundary && !guard.inside_registration {
                break;
            }
            escaping = guard
                .calls
                .iter()
                .flat_map(|scopes| past_handlers(scopes, &escaping))
                .collect();
            if escaping.is_empty() {
                return Leaving::Nothing;
            }
        }
        if escaping == original {
            Leaving::Same
        } else {
            Leaving::Replaced
        }
    }
}

/// Exceptions that leave the enclosing `try` statements, innermost first, when
/// `raised` are raised inside.
fn past_handlers(scopes: &Handlers, raised: &BTreeSet<Ancestry>) -> BTreeSet<Ancestry> {
    let mut current = raised.clone();
    for handlers in scopes {
        let mut next = BTreeSet::new();
        for exception in &current {
            past_clauses(handlers, exception, &mut next);
        }
        current = next;
    }
    current
}

/// The first matching clause of a `try` runs and may raise something else.
fn past_clauses(handlers: &[Handler], raised: &Ancestry, escaping: &mut BTreeSet<Ancestry>) {
    for handler in handlers {
        let matches = match &handler.caught {
            Some(caught) => caught.iter().any(|name| raised.names.contains(name)),
            None => true,
        };
        if matches || handler.unclear || raised.open {
            escaping.extend(handler.raises.iter().map(|replacement| match replacement {
                Raised::Same => raised.clone(),
                Raised::Other(other) => other.clone(),
            }));
        }
        if matches {
            return;
        }
    }
    escaping.insert(raised.clone());
}

/// The class `raised` with its base classes.
/// Built-in exceptions have no module in `raised`.
fn ancestry(index: &ProgramIndex, raised: &str) -> Ancestry {
    let mut found = Ancestry::default();
    for class in ancestors(index, raised) {
        let is_project = index.entity_by_qname.contains_key(&class);
        found.names.push(class.clone());
        if !is_project {
            let mut name = builtin_exception(&class);
            while let Some(base) = builtin_base(name) {
                found.names.push(name.to_string());
                name = base;
            }
            found.open |= name != "BaseException";
            found.names.push(name.to_string());
        }
    }
    // An external class of unknown ancestry is an `Exception`, as required of
    // every exception that is not meant to end the program.
    let known = ["Exception", "BaseException"];
    if !found
        .names
        .iter()
        .any(|name| known.contains(&name.as_str()))
    {
        found.names.push("Exception".to_string());
    }
    found.names.push("BaseException".to_string());
    found
}

/// Built-in name of an exception that the standard library also exports elsewhere.
fn builtin_exception(name: &str) -> &str {
    match name {
        "IOError" | "EnvironmentError" | "socket.error" | "select.error" => "OSError",
        "socket.timeout" | "asyncio.TimeoutError" | "concurrent.futures.TimeoutError" => {
            "TimeoutError"
        }
        "asyncio.exceptions.CancelledError" => "asyncio.CancelledError",
        other => other.strip_prefix("builtins.").unwrap_or(other),
    }
}

/// Direct base class of a standard library exception.
fn builtin_base(name: &str) -> Option<&'static str> {
    Some(match name {
        "Exception"
        | "KeyboardInterrupt"
        | "SystemExit"
        | "GeneratorExit"
        | "BaseExceptionGroup"
        | "asyncio.CancelledError" => "BaseException",
        "ZeroDivisionError" | "OverflowError" | "FloatingPointError" => "ArithmeticError",
        "IndexError" | "KeyError" => "LookupError",
        "ModuleNotFoundError" => "ImportError",
        "UnboundLocalError" => "NameError",
        "NotImplementedError" | "RecursionError" | "asyncio.BrokenBarrierError" => "RuntimeError",
        "IndentationError" => "SyntaxError",
        "TabError" => "IndentationError",
        "UnicodeError" | "json.JSONDecodeError" | "json.decoder.JSONDecodeError" => "ValueError",
        "UnicodeDecodeError" | "UnicodeEncodeError" | "UnicodeTranslateError" => "UnicodeError",
        "BrokenPipeError"
        | "ConnectionAbortedError"
        | "ConnectionRefusedError"
        | "ConnectionResetError" => "ConnectionError",
        "BlockingIOError"
        | "ChildProcessError"
        | "ConnectionError"
        | "FileExistsError"
        | "FileNotFoundError"
        | "InterruptedError"
        | "IsADirectoryError"
        | "NotADirectoryError"
        | "PermissionError"
        | "ProcessLookupError"
        | "TimeoutError"
        | "shutil.Error"
        | "urllib.error.URLError" => "OSError",
        "urllib.error.HTTPError" => "urllib.error.URLError",
        "subprocess.CalledProcessError" | "subprocess.TimeoutExpired" => {
            "subprocess.SubprocessError"
        }
        "ArithmeticError"
        | "AssertionError"
        | "AttributeError"
        | "BufferError"
        | "EOFError"
        | "ImportError"
        | "LookupError"
        | "MemoryError"
        | "NameError"
        | "OSError"
        | "ReferenceError"
        | "RuntimeError"
        | "StopIteration"
        | "StopAsyncIteration"
        | "SyntaxError"
        | "SystemError"
        | "TypeError"
        | "ValueError"
        | "subprocess.SubprocessError" => "Exception",
        _ => return None,
    })
}

fn guards(program: &Program, target: &Function) -> Vec<Guard> {
    let decorators = &target.def.decorator_list;
    if decorators.is_empty() || is_generator(&target.def.body) {
        return Vec::new();
    }
    let scope = target.enclosing(program);
    let class = target.class.as_ref().and_then(|c| program.classes.get(c));
    let in_class = class.map(|class| Bindings::of(&class.def.body));
    let resolved: Vec<Option<String>> = decorators
        .iter()
        .map(|decorator| {
            let callable = match &decorator.expression {
                Expr::Call(call) => &*call.func,
                other => other,
            };
            // Decorators of a method see the names of the class body first.
            let mut root = callable;
            while let Expr::Attribute(attr) = root {
                root = &attr.value;
            }
            let hidden = in_class.as_ref().is_some_and(|names| {
                matches!(root, Expr::Name(root) if names.assigned.contains(root.id.as_str())
                    || names.imported.contains(root.id.as_str()))
            });
            (!hidden).then(|| program.resolve(scope, callable))?
        })
        .collect();
    let last_registration = resolved
        .iter()
        .rposition(|name| name.as_deref().is_none_or(is_route_or_cli_decorator));
    let mut guards = Vec::new();
    // Decorators apply bottom-up; each one wraps what the previous one returned.
    let mut is_async = Some(target.def.is_async);
    for (position, (decorator, name)) in decorators.iter().zip(&resolved).enumerate().rev() {
        let wrappers = is_async.and_then(|is_async| {
            let name = name
                .as_ref()
                .filter(|name| !program.redefined.contains(*name))?;
            let factory = program.functions.get(name)?;
            if decorator.expression.is_call_expr() {
                let mut wrappers = Vec::new();
                for inner in returned_closures(program, factory, None)? {
                    wrappers.extend(self::wrappers(program, inner, is_async)?);
                }
                Some(wrappers)
            } else {
                wrappers(program, factory, is_async)
            }
        });
        let calls = wrappers
            .as_ref()
            .zip(is_async)
            .and_then(|(wrappers, is_async)| {
                let mut calls = Vec::new();
                for (wrapper, wrapped) in wrappers {
                    calls.extend(wrapper_calls(program, wrapper, wrapped, is_async)?);
                }
                Some(calls)
            });
        // A wrapper that may defer the function also defers its exceptions past
        // every decorator above.
        is_async = wrappers.filter(|_| calls.is_some()).and_then(|wrappers| {
            let first = wrappers.first()?.0.def.is_async;
            let agree = wrappers.iter().all(|(wrapper, _)| {
                wrapper.def.is_async == first
                    && !is_generator(&wrapper.def.body)
                    && only_copies_metadata(program, wrapper)
            });
            agree.then_some(first)
        });
        guards.extend(calls.map(|calls| Guard {
            inside_registration: last_registration.is_none_or(|last| position > last),
            calls,
        }));
    }
    guards
}

/// Whether `functools.wraps` is the only decorator of a closure. Others may return
/// a callable of another kind.
fn only_copies_metadata(program: &Program, closure: &Function) -> bool {
    closure.def.decorator_list.iter().all(|decorator| {
        matches!(&decorator.expression, Expr::Call(call)
            if program.resolve(closure.enclosing(program), &call.func).as_deref()
                == Some("functools.wraps"))
    })
}

fn is_generator(body: &[Stmt]) -> bool {
    expressions(body)
        .iter()
        .any(|expr| matches!(expr, Expr::Yield(_) | Expr::YieldFrom(_)))
}

/// The nested functions `outer` returns; `None` if it can return anything else.
/// `wrapped` names a callable known to be a coroutine function or not, which
/// decides an `if iscoroutinefunction(wrapped)`.
fn returned_closures<'a>(
    program: &'a Program<'a>,
    outer: &'a Function<'a>,
    wrapped: Option<(&str, bool)>,
) -> Option<Vec<&'a Function<'a>>> {
    // Its own decorators may have replaced it.
    if !outer.def.decorator_list.is_empty() {
        return None;
    }
    let mut returned = Vec::new();
    let scope = outer.scope();
    let decide = |test: &Expr| {
        let (name, is_async) = wrapped?;
        tests_coroutine_function(program, scope, test, name).then_some(is_async)
    };
    if !returned_values(&outer.def.body, &decide, &mut returned) || returned.is_empty() {
        return None;
    }
    let prefix = format!("{}.", outer.qname);
    let closure = |value: Option<&'a Expr>| {
        let name = program.resolve(scope, value.filter(|value| value.is_name_expr())?)?;
        name.starts_with(&prefix)
            .then(|| program.functions.get(&name))?
    };
    returned.into_iter().map(closure).collect()
}

/// Collect the values `body` can return, taking one branch of the conditions that
/// `decide` answers. The result tells whether it always returns or raises instead of
/// running off its end.
fn returned_values<'a>(
    body: &'a [Stmt],
    decide: &dyn Fn(&Expr) -> Option<bool>,
    found: &mut Vec<Option<&'a Expr>>,
) -> bool {
    for stmt in body {
        match stmt {
            Stmt::Return(ret) => {
                found.push(ret.value.as_deref());
                return true;
            }
            Stmt::Raise(_) => return true,
            Stmt::If(branch) => {
                let decided = decide(&branch.test);
                let mut ends = true;
                if decided != Some(false) {
                    ends &= returned_values(&branch.body, decide, found);
                }
                if decided != Some(true) {
                    for clause in &branch.elif_else_clauses {
                        ends &= returned_values(&clause.body, decide, found);
                    }
                    ends &= branch
                        .elif_else_clauses
                        .last()
                        .is_some_and(|clause| clause.test.is_none());
                }
                if ends {
                    return true;
                }
            }
            _ => for_each_stmt(std::slice::from_ref(stmt), &mut |stmt| {
                if let Stmt::Return(ret) = stmt {
                    found.push(ret.value.as_deref());
                }
            }),
        }
    }
    false
}

/// `iscoroutinefunction(name)` from `inspect` or `asyncio`, and nothing else.
fn tests_coroutine_function<'a>(
    program: &'a Program<'a>,
    scope: Scope<'a>,
    test: &Expr,
    name: &str,
) -> bool {
    let Expr::Call(call) = test else { return false };
    let is_argument = matches!(&*call.arguments.args, [Expr::Name(arg)] if arg.id.as_str() == name);
    is_argument
        && matches!(
            program.resolve(scope, &call.func).as_deref(),
            Some("inspect.iscoroutinefunction" | "asyncio.iscoroutinefunction")
        )
}

/// The closures that replace a function passed to `decorator`, with the name each
/// of them uses for that function.
fn wrappers<'a>(
    program: &'a Program<'a>,
    decorator: &'a Function<'a>,
    is_async: bool,
) -> Option<Vec<(&'a Function<'a>, &'a str)>> {
    let mut params = decorator.def.parameters.iter_non_variadic_params();
    let wrapped = params
        .by_ref()
        .map(|param| param.parameter.name.as_str())
        .find(|name| !(decorator.class.is_some() && matches!(*name, "self" | "cls")))?;
    // Rebinding the parameter would leave its name with another callable.
    let rebound = Bindings::of(&decorator.def.body).assigned.contains(wrapped);
    let closures = returned_closures(program, decorator, Some((wrapped, is_async)))?;
    // A closure returned only for the other kind of function has its own uses, which
    // matter only if a returned closure refers to it.
    let mut own_uses = returned_closures(program, decorator, None).unwrap_or_default();
    own_uses.retain(|other| {
        let name = other.def.name.as_str();
        !closures.iter().any(|closure| mentions(closure.def, name))
    });
    own_uses.extend(&closures);
    let only_inspected = only_inspected(program, decorator, wrapped, &own_uses);
    (!rebound && only_inspected).then(|| {
        closures
            .into_iter()
            .map(|closure| (closure, wrapped))
            .collect()
    })
}

/// Whether `decorator` uses the function that it receives as `wrapped` only inside the
/// `closures` or in ways that can neither run it nor give it another name.
fn only_inspected<'a>(
    program: &'a Program<'a>,
    decorator: &'a Function<'a>,
    wrapped: &str,
    closures: &[&'a Function<'a>],
) -> bool {
    struct Find<'p, 'n> {
        program: &'p Program<'p>,
        scope: Scope<'p>,
        wrapped: &'n str,
        closures: &'n [&'p Function<'p>],
        only_inspected: bool,
    }
    impl<'a> Visitor<'a> for Find<'_, '_> {
        fn visit_stmt(&mut self, stmt: &'a Stmt) {
            match stmt {
                Stmt::FunctionDef(def)
                    if self.closures.iter().any(|c| std::ptr::eq(c.def, def)) =>
                {
                    let defaults = def.parameters.iter_non_variadic_params();
                    let defaults = defaults.filter_map(|param| param.default());
                    let decorators = def.decorator_list.iter().map(|d| &d.expression);
                    decorators.chain(defaults).for_each(|e| self.visit_expr(e));
                }
                _ => walk_stmt(self, stmt),
            }
        }
        fn visit_expr(&mut self, expr: &'a Expr) {
            match expr {
                Expr::Name(name) => self.only_inspected &= name.id.as_str() != self.wrapped,
                Expr::Attribute(attr) if attr.value.is_name_expr() && is_metadata(&attr.attr) => {}
                Expr::Call(call) if self.inspects(&call.func) => {
                    let arguments = call.arguments.args.iter();
                    let keywords = call.arguments.keywords.iter().map(|k| &k.value);
                    arguments
                        .chain(keywords)
                        .filter(|argument| !argument.is_name_expr())
                        .for_each(|argument| self.visit_expr(argument));
                }
                _ => walk_expr(self, expr),
            }
        }
    }
    impl Find<'_, '_> {
        /// Whether a call of `callee` cannot run its argument or return it.
        fn inspects(&self, callee: &Expr) -> bool {
            let name = self.program.resolve(self.scope, callee);
            matches!(
                name.as_deref(),
                Some(
                    "functools.wraps"
                        | "inspect.signature"
                        | "inspect.getfullargspec"
                        | "inspect.getdoc"
                        | "inspect.getsource"
                        | "inspect.getmodule"
                        | "inspect.iscoroutinefunction"
                        | "inspect.isasyncgenfunction"
                        | "inspect.isgeneratorfunction"
                        | "inspect.isfunction"
                        | "inspect.ismethod"
                        | "inspect.isclass"
                        | "asyncio.iscoroutinefunction"
                        | "typing.get_type_hints"
                        | "callable"
                        | "hasattr"
                        | "id"
                        | "repr"
                        | "str"
                )
            )
        }
    }
    let mut find = Find {
        program,
        scope: decorator.scope(),
        wrapped,
        closures,
        only_inspected: true,
    };
    find.visit_body(&decorator.def.body);
    find.only_inspected
}

/// Handlers around every call of the decorated function made by `wrapper`. `None`
/// when some path may run the function in an unknown way.
fn wrapper_calls<'a>(
    program: &'a Program<'a>,
    wrapper: &'a Function<'a>,
    wrapped: &'a str,
    is_async: bool,
) -> Option<Vec<Handlers>> {
    // A generator wrapper defers the call; a local binding hides the function.
    if is_generator(&wrapper.def.body) || wrapper.binds(wrapped) {
        return None;
    }
    let scope = wrapper.scope();
    let uses = calls_with_handlers(&wrapper.def.body, wrapped);
    // An un-awaited coroutine raises after the `try` statement has ended.
    let deferred = is_async && uses.calls.iter().any(|call| !call.awaited);
    if uses.uses_otherwise || uses.calls.is_empty() || deferred {
        return None;
    }
    // `raise last_error` after a retry loop brings back an exception that a handler
    // had stored.
    let mut raises_stored = false;
    let mut caught_names = BTreeSet::new();
    for_each_stmt(&wrapper.def.body, &mut |stmt| {
        if let Stmt::Try(attempt) = stmt {
            for ExceptHandler::ExceptHandler(clause) in &attempt.handlers {
                caught_names.extend(clause.name.as_ref().map(|name| name.as_str()));
            }
        }
    });
    for_each_stmt(&wrapper.def.body, &mut |stmt| {
        if let Stmt::Raise(raise) = stmt {
            if let Some(exc) = raise.exc.as_deref() {
                let is_caught = matches!(exc, Expr::Name(name)
                    if caught_names.contains(name.id.as_str()));
                raises_stored |= !is_caught && raised_class(program, scope, exc).is_none();
            }
        }
    });
    if raises_stored {
        return None;
    }
    let handlers = |clauses: &[ExceptHandler]| {
        let clauses = clauses.iter();
        clauses
            .map(|clause| handler(program, scope, clause))
            .collect()
    };
    let calls = uses.calls.into_iter();
    Some(
        calls
            .map(|call| call.handlers.into_iter().map(handlers).collect())
            .collect(),
    )
}

fn handler<'a>(program: &'a Program<'a>, scope: Scope<'a>, clause: &ExceptHandler) -> Handler {
    let ExceptHandler::ExceptHandler(clause) = clause;
    let mut raises = Vec::new();
    for_each_stmt(&clause.body, &mut |stmt| {
        let Stmt::Raise(raise) = stmt else { return };
        let is_caught = raise.exc.as_deref().is_none_or(|exc| {
            matches!((exc, &clause.name), (Expr::Name(raised), Some(caught))
                if raised.id.as_str() == caught.as_str())
        });
        raises.push(if is_caught {
            Raised::Same
        } else {
            let exc = raise.exc.as_deref();
            match exc.and_then(|exc| raised_class(program, scope, exc)) {
                Some(class) => Raised::Other(ancestry(program.index, &class)),
                None => Raised::Other(Ancestry::unknown()),
            }
        });
    });
    if helper_raises(program, scope, &clause.body) {
        raises.push(Raised::Other(Ancestry::unknown()));
    }
    let mut caught = Vec::new();
    let mut unclear = false;
    if let Some(ty) = clause.type_.as_deref() {
        unclear = !caught_classes(program, scope, ty, &mut BTreeSet::new(), &mut caught);
    }
    Handler {
        caught: clause.type_.is_some().then_some(caught),
        unclear,
        raises,
    }
}

/// Whether a project function that `body` calls, directly or not, has a `raise`.
fn helper_raises<'a>(program: &'a Program<'a>, scope: Scope<'a>, body: &'a [Stmt]) -> bool {
    let mut visited = BTreeSet::new();
    let mut pending = vec![(scope, body)];
    while let Some((scope, body)) = pending.pop() {
        for call in expressions(body).into_iter().filter_map(Expr::as_call_expr) {
            let Some(helper) = program.callee(scope, call) else {
                continue;
            };
            if !visited.insert(&helper.qname) {
                continue;
            }
            let mut raises = false;
            for_each_stmt(&helper.def.body, &mut |stmt| raises |= stmt.is_raise_stmt());
            if raises {
                return true;
            }
            pending.push((helper.scope(), &helper.def.body));
        }
    }
    false
}

/// Collect the classes named by the operand of `except`, which may be a tuple or a
/// constant that holds one. The result tells whether all of them were found.
fn caught_classes<'a>(
    program: &'a Program<'a>,
    scope: Scope<'a>,
    expr: &Expr,
    followed: &mut BTreeSet<String>,
    found: &mut Vec<String>,
) -> bool {
    if let Expr::Tuple(types) = expr {
        let mut all = true;
        for ty in &types.elts {
            all &= caught_classes(program, scope, ty, followed, found);
        }
        return all;
    }
    let Some(name) = program.resolve(scope, expr) else {
        return false;
    };
    match program.constant(&name) {
        Some([(value, module)]) => {
            let scope = Scope {
                module,
                function: None,
            };
            followed.insert(name) && caught_classes(program, scope, value, followed, found)
        }
        Some(_) => false,
        None => {
            let known = is_exception_class(program, &name);
            if known {
                found.push(builtin_exception(&name).to_string());
            }
            known
        }
    }
}

/// Class of the exception in `raise Class` or `raise Class(...)`.
fn raised_class<'a>(program: &'a Program<'a>, scope: Scope<'a>, exc: &Expr) -> Option<String> {
    let class = match exc {
        Expr::Call(call) => &*call.func,
        other => other,
    };
    let name = program.resolve(scope, class)?;
    (program.constant(&name).is_none() && is_exception_class(program, &name)).then_some(name)
}

/// Whether `name` is a class of the project or, by its spelling, of a library.
fn is_exception_class(program: &Program, name: &str) -> bool {
    if program.is_project_name(name) {
        return program.classes.contains_key(name);
    }
    let last = name.rsplit('.').next().unwrap_or(name);
    last.starts_with(char::is_uppercase) || builtin_base(builtin_exception(name)).is_some()
}
