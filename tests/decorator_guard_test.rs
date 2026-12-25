//! Exception paths through project decorators that handle the wrapped call's errors.
use pyrx::{
    bake_program_index,
    check::{CheckRunReport, ResolvedCheckConfig, run_checks},
    graph::ProgramIndex,
    workspace::SourceSelectionOptions,
};
use std::fs;

/// Index a workspace of `files` whose console script is `app:handler`.
fn workspace(files: &[(&str, &str)]) -> (tempfile::TempDir, ProgramIndex) {
    let root = tempfile::tempdir().unwrap();
    let project = ("pyproject.toml", "[project.scripts]\nh = 'app:handler'\n");
    for (file, contents) in files.iter().chain([&project]) {
        let path = root.path().join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }
    let options = SourceSelectionOptions {
        project_root: Some(root.path().into()),
        no_cache: true,
        ..Default::default()
    };
    let index = bake_program_index(&options, vec![], 1).unwrap();
    (root, index)
}
fn report(check: &str, index: &ProgramIndex) -> CheckRunReport {
    let mut config = ResolvedCheckConfig::default();
    config.apply_spec_tokens([check]).unwrap();
    run_checks(index, &config, None, None)
}
/// Messages reported by `check` for a workspace of `files`.
fn findings(check: &str, files: &[(&str, &str)]) -> Vec<String> {
    let (_root, index) = workspace(files);
    let findings = report(check, &index).findings;
    findings.into_iter().map(|f| f.message).collect()
}
fn escapes(source: &str) -> usize {
    findings("uncaught-exception-escape", &[("app.py", source)]).len()
}

const GUARD: &str = "
def guard(handler):
    def wrapper():
        try:
            return handler()
        except ValueError:
            return 'invalid'
    return wrapper
";

#[test]
fn local_wrapper_handles_only_the_exceptions_it_catches() {
    assert_eq!(
        escapes(&format!(
            "{GUARD}\n@guard\ndef handler():\n    raise ValueError('bad')\n"
        )),
        0
    );
    let unmatched = format!("{GUARD}\n@guard\ndef handler():\n    raise KeyError('bad')\n");
    assert_eq!(escapes(&unmatched), 1);
    assert_eq!(
        escapes(&format!(
            "{GUARD}\ndef handler():\n    raise ValueError('bad')\n"
        )),
        1
    );
    assert!(
        findings("unused-parameter", &[("app.py", &unmatched)])
            .iter()
            .all(|message| !message.contains("'handler'"))
    );
}

#[test]
fn wrapper_covers_exceptions_from_helpers_and_callers_of_the_decorated_function() {
    assert_eq!(
        escapes(&format!(
            "{GUARD}\ndef deep():\n    raise ValueError('bad')\n@guard\ndef handler():\n    deep()\n"
        )),
        0
    );
    assert_eq!(
        escapes(&format!(
            "{GUARD}\n@guard\ndef inner():\n    raise ValueError('bad')\ndef handler():\n    inner()\n"
        )),
        0
    );
}

#[test]
fn imported_async_decorator_and_websocket_command_are_understood() {
    let guards = "
import functools
def guarded(func):
    @functools.wraps(func)
    async def wrapper(hass, connection, msg):
        try:
            await func(hass, connection, msg)
        except (ValueError, KeyError) as err:
            connection.send_error(msg['id'], 'invalid', str(err))
    return wrapper
";
    let app = "
from homeassistant.components import websocket_api
from guards import guarded
@websocket_api.websocket_command({'type': 'x'})
@websocket_api.async_response
@guarded
async def ws_check(hass, connection, msg):
    raise KeyError('missing')
@websocket_api.websocket_command({'type': 'y'})
@websocket_api.async_response
@guarded
async def ws_other(hass, connection, msg):
    raise RuntimeError('unhandled')
";
    let found = findings(
        "uncaught-exception-escape",
        &[("guards.py", guards), ("app.py", app)],
    );
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("app.ws_other"));
}

#[test]
fn decorator_factories_are_resolved_through_the_returned_decorator() {
    let factory = "
def guard(reply):
    def decorate(fn):
        def wrapper(*args):
            try:
                return fn(*args)
            except ValueError:
                return reply
        return wrapper
    return decorate
";
    assert_eq!(
        escapes(&format!(
            "{factory}\n@guard('no')\ndef handler():\n    raise ValueError('bad')\n"
        )),
        0
    );
}

#[test]
fn wrappers_that_do_not_contain_the_exception_are_not_credited() {
    // The handler re-raises.
    assert_eq!(
        escapes(
            "
def guard(handler):
    def wrapper():
        try:
            return handler()
        except ValueError:
            log()
            raise
    return wrapper
@guard
def handler():
    raise ValueError('bad')
"
        ),
        1
    );
    // A second call sits outside the try block.
    assert_eq!(
        escapes(
            "
def guard(handler):
    def wrapper():
        try:
            return handler()
        except ValueError:
            pass
        return handler()
    return wrapper
@guard
def handler():
    raise ValueError('bad')
"
        ),
        1
    );
    // The coroutine is returned un-awaited, so its body runs outside the try block.
    assert_eq!(
        escapes(&format!(
            "{GUARD}\n@guard\nasync def handler():\n    raise ValueError('bad')\n"
        )),
        1
    );
    // Calling a generator function runs none of its body.
    assert_eq!(
        escapes(&format!(
            "{GUARD}\n@guard\ndef handler():\n    yield 1\n    raise ValueError('bad')\n"
        )),
        1
    );
}

#[test]
fn a_route_registered_below_the_guard_bypasses_it() {
    let route = |decorators: &str| {
        escapes(&format!(
            "{GUARD}\nfrom web import api\n{decorators}\ndef view():\n    raise ValueError('bad')\n"
        ))
    };
    assert_eq!(route("@api.route('/x')\n@guard"), 0);
    assert_eq!(route("@guard\n@api.route('/x')"), 1);
}

#[test]
fn only_the_first_matching_handler_runs() {
    let ordered = |first: &str| {
        escapes(&format!(
            "
def guard(handler):
    def wrapper():
        try:
            return handler()
        except {first}:
            raise
        except Exception:
            return None
    return wrapper
@guard
def handler():
    raise ValueError('bad')
"
        ))
    };
    assert_eq!(ordered("ValueError"), 1);
    assert_eq!(ordered("KeyError"), 0);
}

#[test]
fn every_callable_the_decorator_returns_must_be_guarded() {
    let source = "
def guard(enabled):
    def decorate(fn):
        def wrapper():
            try:
                return fn()
            except ValueError:
                return None
        if not enabled:
            return fn
        return wrapper
    return decorate
@guard(False)
def handler():
    raise ValueError('bad')
";
    assert_eq!(escapes(source), 1);
    assert_eq!(
        escapes(&source.replace("        if not enabled:\n            return fn\n", "")),
        0
    );
}

#[test]
fn a_try_around_the_wrapper_definition_does_not_guard_its_calls() {
    let source = "
def guard(handler):
    try:
        def wrapper():
            return handler()
    except ValueError:
        pass
    return wrapper
@guard
def handler():
    raise ValueError('bad')
";
    assert_eq!(escapes(source), 1);
}

#[test]
fn a_coroutine_awaited_outside_the_try_block_is_not_guarded() {
    let source = "
def guard(fn):
    async def wrapper(fast):
        if fast:
            coro = fn()
            return await coro
        try:
            return await fn()
        except ValueError:
            return None
    return wrapper
@guard
async def handler():
    raise ValueError('bad')
";
    assert_eq!(escapes(source), 1);
}

#[test]
fn separate_sync_and_async_wrappers_are_told_apart() {
    let source = |guarded: &str, bare: &str| {
        format!(
            "
from inspect import iscoroutinefunction
def guard(fn):
    if iscoroutinefunction(fn):
        async def {guarded}():
            try:
                return await fn()
            except ValueError:
                return None
        return {guarded}
    def {bare}():
        return fn()
    return {bare}
@guard
async def handler():
    raise ValueError('bad')
"
        )
    };
    let source = source("async_wrapper", "sync_wrapper");
    assert_eq!(escapes(&source), 0);
    assert_eq!(
        escapes(&source.replace("async def handler", "def handler")),
        1
    );
}

#[test]
fn cancellation_is_not_an_exception_subclass() {
    let source = |caught: &str| {
        format!(
            "
import asyncio
def guard(fn):
    async def wrapper():
        try:
            return await fn()
        except {caught}:
            return None
    return wrapper
@guard
async def handler():
    raise asyncio.CancelledError()
"
        )
    };
    assert_eq!(escapes(&source("Exception")), 1);
    assert_eq!(escapes(&source("BaseException")), 0);
    let subclass = |caught| {
        source(caught)
            .replace("raise asyncio.CancelledError", "raise Stop")
            .replace("def guard", "class Stop(BaseException): pass\ndef guard")
    };
    assert_eq!(escapes(&subclass("Exception")), 1);
    assert_eq!(escapes(&subclass("Stop")), 0);
}

#[test]
fn project_exceptions_match_handlers_for_their_transitive_bases() {
    let source = |root: &str| {
        format!(
            "
class Base({root}): pass
class Middle(Base): pass
class Leaf(Middle): pass
{GUARD}
@guard
def handler():
    raise Leaf()
"
        )
    };
    assert_eq!(escapes(&source("ValueError")), 0);
    assert_eq!(escapes(&source("KeyError")), 1);
}

#[test]
fn a_generator_that_yields_only_inside_match_is_not_guarded() {
    let source = format!(
        "{GUARD}
@guard
def handler():
    match mode():
        case 1:
            yield 1
    raise ValueError('bad')
"
    );
    assert_eq!(escapes(&source), 1);
}

#[test]
fn closures_use_the_nearest_binding_of_a_name() {
    let unused = |statements: &[&str]| {
        let inner = statements.join("\n        ");
        let source =
            format!("def outer(data):\n    def inner():\n        {inner}\n    return inner\n");
        let (_root, index) = workspace(&[("app.py", &source)]);
        let report = report("unused-parameter", &index);
        assert_eq!(report.summary.failed, 0, "{source}");
        report.findings.len()
    };
    assert_eq!(unused(&["return data"]), 0);
    assert_eq!(unused(&["nonlocal data", "data = 1", "return data"]), 0);
    assert_eq!(unused(&["return [x for x in data]"]), 0);
    assert_eq!(unused(&["return [x for x in range(3) if x in data]"]), 0);

    assert_eq!(unused(&["data = 1", "return data"]), 1);
    assert_eq!(unused(&["global data", "return data"]), 1);
    assert_eq!(unused(&["import data", "return data"]), 1);
    assert_eq!(unused(&["try: run()", "except E as data: return data"]), 1);
    assert_eq!(unused(&["return [data for data in range(3)]"]), 1);
}

#[test]
fn a_missing_source_is_reported_and_its_decorators_handle_nothing() {
    let source = format!("{GUARD}\n@guard\ndef handler():\n    raise ValueError('bad')\n");
    let (root, index) = workspace(&[("app.py", &source)]);
    let complete = report("uncaught-exception-escape", &index);
    assert!(complete.findings.is_empty());
    assert!(
        complete
            .modules
            .iter()
            .all(|module| module.detail.is_none())
    );

    fs::remove_file(root.path().join("app.py")).unwrap();
    let partial = report("uncaught-exception-escape", &index);
    assert_eq!(partial.findings.len(), 1);
    let detail = partial.modules[0].detail.as_deref().unwrap();
    assert!(detail.contains("decorators not followed"), "{detail}");
}

#[test]
fn unrelated_exceptions_with_the_same_name_are_told_apart() {
    let error = "class Error(Exception): pass\n";
    let app = |raised: &str| {
        format!(
            "
import first, second
def guard(fn):
    def wrapper():
        try:
            return fn()
        except second.Error:
            return None
    return wrapper
@guard
def handler():
    raise {raised}.Error()
"
        )
    };
    let escapes = |raised: &str| {
        let files = [
            ("first.py", error),
            ("second.py", error),
            ("app.py", &app(raised)),
        ];
        findings("uncaught-exception-escape", &files).len()
    };
    assert_eq!(escapes("first"), 1);
    assert_eq!(escapes("second"), 0);
}

#[test]
fn builtin_exceptions_match_handlers_for_their_base_classes() {
    let source = |raised: &str| {
        format!(
            "
def guard(fn):
    def wrapper():
        try:
            return fn()
        except LookupError:
            raise
        except (OSError, ArithmeticError):
            return None
    return wrapper
@guard
def handler():
    raise {raised}('bad')
"
        )
    };
    assert_eq!(escapes(&source("KeyError")), 1);
    assert_eq!(escapes(&source("ConnectionResetError")), 0);
    assert_eq!(escapes(&source("ZeroDivisionError")), 0);
    assert_eq!(escapes(&source("ValueError")), 1);
}

#[test]
fn an_empty_exception_tuple_catches_nothing() {
    let source = format!("{GUARD}\n@guard\ndef handler():\n    raise ValueError('bad')\n");
    assert_eq!(
        escapes(&source.replace("except ValueError", "except ()")),
        1
    );
    assert_eq!(escapes(&source.replace("except ValueError", "except")), 0);
}

#[test]
fn a_generator_expression_defers_the_call() {
    let source = format!("{GUARD}\n@guard\ndef handler():\n    raise ValueError('bad')\n");
    let deferred = source.replace("return handler()", "return (handler() for _ in range(1))");
    assert_eq!(escapes(&deferred), 1);
    let immediate = source.replace("return handler()", "return (x for x in handler())");
    assert_eq!(escapes(&immediate), 0);
}

#[test]
fn stacked_decorators_are_applied_from_the_bottom_up() {
    let source = |inner: &str| {
        format!(
            "
def make_async(fn):
    async def wrapper():
        return fn()
    return wrapper
def plain(fn):
    def wrapper():
        return fn()
    return wrapper
{GUARD}
@guard
@{inner}
def handler():
    raise ValueError('bad')
"
        )
    };
    assert_eq!(escapes(&source("plain")), 0);
    assert_eq!(escapes(&source("make_async")), 1);
    assert_eq!(escapes(&source("library.unknown")), 1);
}

#[test]
fn only_a_plain_coroutine_test_selects_a_wrapper() {
    let source = "
import inspect
def guard(fn):
    if enabled and inspect.iscoroutinefunction(fn):
        async def guarded():
            try:
                return await fn()
            except ValueError:
                return None
        return guarded
    def bare():
        return fn()
    return bare
@guard
async def handler():
    raise ValueError('bad')
";
    assert_eq!(escapes(source), 1);
    assert_eq!(escapes(&source.replace("enabled and ", "")), 0);
}

#[test]
fn a_function_with_two_definitions_is_not_guarded() {
    let source = format!(
        "{GUARD}
if fast:
    def handler():
        raise ValueError('bad')
else:
    @guard
    def handler():
        raise ValueError('bad')
"
    );
    assert_eq!(escapes(&source), 1);
}

#[test]
fn a_decorator_defined_in_an_enclosing_function_is_followed() {
    let source = "
def handler():
    def guard(fn):
        def wrapper():
            try:
                return fn()
            except ValueError:
                return None
        return wrapper
    @guard
    def helper():
        raise ValueError('bad')
    return helper()
";
    assert_eq!(escapes(source), 0);
    assert_eq!(escapes(&source.replace("    @guard\n", "")), 1);
}

#[test]
fn deferred_calls_are_not_guarded_by_decorators_further_out() {
    // `forward` returns the coroutine, which raises when the caller awaits it.
    let source = format!(
        "{GUARD}
def forward(fn):
    def wrapper():
        return fn()
    return wrapper
@guard
@forward
async def handler():
    raise ValueError('bad')
"
    );
    assert_eq!(escapes(&source), 1);
}

#[test]
fn an_exception_stored_by_a_retry_loop_and_raised_later_escapes() {
    let source = "
def retry(fn):
    def wrapper():
        last = None
        for _ in range(3):
            try:
                return fn()
            except ValueError as error:
                last = error
        raise last
    return wrapper
@retry
def handler():
    raise ValueError('bad')
";
    assert_eq!(escapes(source), 1);
    let replaced = source.replace("raise last\n", "raise SystemExit('gave up')\n");
    assert_eq!(escapes(&replaced), 0);
}

#[test]
fn decorator_imports_follow_their_own_scope() {
    let identity = "def guard(fn):\n    return fn\n";
    let app = "
from plain import guard
def elsewhere():
    from catching import guard
    return guard
@guard
def handler():
    raise ValueError('bad')
";
    let files = [
        ("plain.py", identity),
        ("catching.py", GUARD),
        ("app.py", app),
    ];
    assert_eq!(findings("uncaught-exception-escape", &files).len(), 1);
    let swapped = [
        ("plain.py", GUARD),
        ("catching.py", identity),
        ("app.py", app),
    ];
    assert_eq!(findings("uncaught-exception-escape", &swapped).len(), 0);
}

#[test]
fn decorators_of_a_method_see_the_class_body_first() {
    let source = format!(
        "{GUARD}
class Service:
    def guard(fn):
        return fn
    @guard
    def run():
        raise ValueError('bad')
def handler():
    Service.run()
"
    );
    assert_eq!(escapes(&source), 1);
}

#[test]
fn exception_constants_are_followed() {
    let source = "
FATAL = (ValueError, KeyError)
def guard(fn):
    def wrapper():
        try:
            return fn()
        except FATAL:
            raise
        except Exception:
            return None
    return wrapper
@guard
def handler():
    raise ValueError('bad')
";
    assert_eq!(escapes(source), 1);
    assert_eq!(
        escapes(&source.replace("raise ValueError", "raise TypeError")),
        0
    );
    // A constant with more than one value may name any class.
    let unclear = source.replace("def guard", "FATAL = load()\ndef guard");
    assert_eq!(
        escapes(&unclear.replace("raise ValueError", "raise TypeError")),
        1
    );
}

#[test]
fn a_translated_exception_meets_the_outer_handlers_as_its_new_type() {
    let source = "
def guard(fn):
    def wrapper():
        try:
            try:
                return fn()
            except ValueError as error:
                raise RuntimeError('translated') from error
        except ValueError:
            return None
    return wrapper
@guard
def handler():
    raise ValueError('bad')
";
    assert_eq!(escapes(source), 1);
    let matching = source.replace(
        "        except ValueError:\n",
        "        except RuntimeError:\n",
    );
    assert_ne!(matching, source);
    assert_eq!(escapes(&matching), 0);
}

#[test]
fn a_call_below_a_metadata_attribute_is_still_a_call() {
    let source = "
def guard(fn):
    def wrapper():
        kind = fn().__class__
        try:
            return fn()
        except ValueError:
            return kind
    return wrapper
@guard
def handler():
    raise ValueError('bad')
";
    assert_eq!(escapes(source), 1);
    assert_eq!(escapes(&source.replace("fn().__class__", "fn.__name__")), 0);
}

#[test]
fn dotted_imports_and_long_reexport_chains_reach_the_decorator() {
    let handler = "def handler():\n    raise ValueError('bad')\n";
    let app = format!("import pkg.guards\n@pkg.guards.guard\n{handler}");
    let files = [
        ("pkg/__init__.py", ""),
        ("pkg/guards.py", GUARD),
        ("app.py", &app),
    ];
    assert_eq!(findings("uncaught-exception-escape", &files).len(), 0);

    let mut chain: Vec<(String, String)> = (1..14)
        .map(|n| {
            (
                format!("m{n}.py"),
                format!("from m{} import guard\n", n - 1),
            )
        })
        .collect();
    chain.push(("m0.py".into(), GUARD.into()));
    chain.push((
        "app.py".into(),
        format!("from m13 import guard\n@guard\n{handler}"),
    ));
    let files: Vec<_> = chain
        .iter()
        .map(|(file, text)| (file.as_str(), text.as_str()))
        .collect();
    assert_eq!(findings("uncaught-exception-escape", &files).len(), 0);
}

#[test]
fn only_the_standard_coroutine_test_selects_a_branch() {
    let source = "
from inspect import iscoroutinefunction
def guard(fn):
    if iscoroutinefunction(fn):
        def bare():
            return fn()
        return bare
    def wrapper():
        try:
            return fn()
        except ValueError:
            return None
    return wrapper
@guard
def handler():
    raise ValueError('bad')
";
    assert_eq!(escapes(source), 0);
    let own = source.replace(
        "from inspect import iscoroutinefunction",
        "def iscoroutinefunction(fn):\n    return True",
    );
    assert_eq!(escapes(&own), 1);
}

#[test]
fn lambda_bindings_hide_enclosing_parameters() {
    let unused = |source: &str| {
        let found = findings("unused-parameter", &[("app.py", source)]);
        found.iter().filter(|m| m.contains("'data'")).count()
    };
    assert_eq!(
        unused("def outer(data):\n    return lambda *data: data\n"),
        1
    );
    assert_eq!(
        unused("def outer(data):\n    return lambda: (data := 1) + data\n"),
        1
    );
    assert_eq!(
        unused("def outer(data):\n    return lambda *rest: data\n"),
        0
    );
}

/// A decorator called `name` whose wrapper runs `body` instead of the plain call.
fn decorator(name: &str, clause: &str, reaction: &str) -> String {
    format!(
        "
def {name}(fn):
    def wrapper():
        try:
            return fn()
        except {clause}:
            {reaction}
    return wrapper
"
    )
}
const RAISING_HANDLER: &str = "def handler():\n    raise ValueError('bad')\n";

#[test]
fn an_outer_decorator_sees_the_exception_that_an_inner_one_raises_instead() {
    let inner = decorator("translate", "ValueError", "raise RuntimeError('bad')");
    let stacked = |outer: &str| {
        let outer = decorator("outer", outer, "return None");
        escapes(&format!(
            "{inner}{outer}\n@outer\n@translate\n{RAISING_HANDLER}"
        ))
    };
    assert_eq!(stacked("ValueError"), 1);
    assert_eq!(stacked("RuntimeError"), 0);
}

#[test]
fn a_decorator_name_with_competing_bindings_is_not_followed() {
    let source = format!("{GUARD}\nguard = noop\n@guard\n{RAISING_HANDLER}");
    assert_eq!(escapes(&source), 1);
    let imported = format!("{GUARD}\nfrom library import guard\n@guard\n{RAISING_HANDLER}");
    assert_eq!(escapes(&imported), 1);
    // A placeholder for a missing import is replaced, not called.
    let app = format!(
        "try:\n    from guards import guard\nexcept ImportError:\n    guard = None\n@guard\n{RAISING_HANDLER}"
    );
    let files = [("guards.py", GUARD), ("app.py", app.as_str())];
    assert_eq!(findings("uncaught-exception-escape", &files).len(), 0);
    // A re-exporting module that replaces the name exports the replacement.
    let app = format!("from exports import guard\n@guard\n{RAISING_HANDLER}");
    let through = |exports: &str| {
        let files = [
            ("guards.py", GUARD),
            ("exports.py", exports),
            ("app.py", app.as_str()),
        ];
        findings("uncaught-exception-escape", &files).len()
    };
    assert_eq!(through("from guards import guard\nguard = noop\n"), 1);
    let conditional =
        "if TYPE_CHECKING:\n    from guards import guard\nelse:\n    from library import guard\n";
    assert_eq!(through(conditional), 1);
    assert_eq!(through("from guards import guard\n"), 0);
}

#[test]
fn a_decorated_decorator_is_not_followed() {
    let source =
        format!("def disable(decorator): return noop\n@disable{GUARD}\n@guard\n{RAISING_HANDLER}");
    assert_eq!(escapes(&source), 1);
    let factory = "
def make():
    def guard(fn):
        def wrapper():
            try:
                return fn()
            except ValueError:
                return None
        return wrapper
    return guard
";
    let source = |bypass: &str| format!("{bypass}{factory}\n@make()\n{RAISING_HANDLER}");
    assert_eq!(escapes(&source("")), 0);
    let bypass = "def bypass(factory): return library.factory\n@bypass";
    assert_eq!(escapes(&source(bypass)), 1);
}

#[test]
fn a_translated_exception_is_not_credited_to_guards_of_the_original() {
    let translate = decorator("translate", "ValueError", "raise RuntimeError()");
    let outer = decorator("outer", "ValueError", "return None");
    let source = format!(
        "{translate}{outer}
@translate
def inner():
    raise ValueError('bad')
@outer
def handler():
    inner()
"
    );
    assert_eq!(escapes(&source), 1);
    assert_eq!(escapes(&source.replace("\n@translate", "")), 0);
    let contract = format!(
        "{translate}{outer}
@translate
def parse():
    raise ValueError('bad')
class Base:
    def run(self):
        raise KeyError('missing')
class Child(Base):
    @outer
    def run(self):
        parse()
"
    );
    let diverging = |source: &str| {
        let files = [("app.py", source)];
        findings("exception-contract-divergence", &files).len()
    };
    assert_eq!(diverging(&contract), 1);
    assert_eq!(diverging(&contract.replace("\n@translate", "")), 0);
}

#[test]
fn a_wrapper_that_reaches_the_function_by_another_name_is_not_credited() {
    let source = |setup: &str, parameters: &str, other: &str| {
        format!(
            "
import functools, inspect
def guard(fn):
    {setup}
    @functools.wraps(fn)
    def wrapper({parameters}):
        if fast:
            return {other}
        try:
            return fn()
        except ValueError:
            return None
    return wrapper
@guard
{RAISING_HANDLER}"
        )
    };
    assert_eq!(escapes(&source("original = fn", "", "original()")), 1);
    assert_eq!(
        escapes(&source("def direct(): return fn()", "", "direct()")),
        1
    );
    let renamed_twice = source("first = fn; second = first", "", "second()");
    assert_eq!(escapes(&renamed_twice), 1);
    assert_eq!(escapes(&source("run = fn.__call__", "", "run()")), 1);
    let unpacked = source("run, name = fn, fn.__name__", "", "run()");
    assert_eq!(escapes(&unpacked), 1);
    let unwrapped = source("run = inspect.unwrap(fn)", "", "run()");
    assert_eq!(escapes(&unwrapped), 1);
    assert_eq!(escapes(&source("pass", "call=fn", "call()")), 1);
    let signature = source("name, sig = fn.__name__, inspect.signature(fn)", "", "sig");
    assert_eq!(escapes(&signature), 0);
    assert_eq!(
        escapes(&source("sig = inspect.signature(fn)", "", "sig.bind()")),
        0
    );
}

#[test]
fn external_exceptions_may_subclass_a_builtin_that_is_raised_again() {
    let source = "
import gzip
def guard(fn):
    def wrapper():
        try:
            return fn()
        except OSError:
            raise
        except Exception:
            return None
    return wrapper
@guard
def handler():
    raise gzip.BadGzipFile('bad')
";
    assert_eq!(escapes(source), 1);
    assert_eq!(
        escapes(&source.replace("gzip.BadGzipFile", "ValueError")),
        0
    );
}

#[test]
fn a_handler_that_raises_through_a_helper_does_not_stop_the_exception() {
    let guard = decorator("guard", "ValueError as error", "report(error)");
    let source = |helper: &str| escapes(&format!("{helper}\n{guard}\n@guard\n{RAISING_HANDLER}"));
    assert_eq!(source("def report(exc):\n    raise exc"), 1);
    assert_eq!(
        source("def again(e):\n    raise e\ndef report(exc):\n    again(exc)"),
        1
    );
    assert_eq!(source("def report(exc):\n    print(exc)"), 0);
    assert_eq!(source("def report(exc):\n    raise"), 1);
    assert_eq!(
        source("def report(exc):\n    raise RuntimeError() from exc"),
        1
    );
    let chain: String = (0..2000)
        .map(|n| format!("def step{n}(exc):\n    step{}(exc)\n", n + 1))
        .collect();
    let deep = |last: &str| {
        format!("{chain}def step2000(exc):\n    {last}\ndef report(exc):\n    step0(exc)")
    };
    assert_eq!(source(&deep("raise exc")), 1);
    assert_eq!(source(&deep("print(exc)")), 0);
}

#[test]
fn an_exception_raised_while_decorating_does_not_pass_the_wrapper() {
    let source = format!(
        "{GUARD}
def check_config(fn):
    raise ValueError('bad config')
@check_config
@guard
def handler():
    pass
"
    );
    assert_eq!(escapes(&source), 1);
}

#[test]
fn a_wrapper_changed_by_another_decorator_has_an_unknown_kind() {
    let outer = GUARD.replace("guard", "outer");
    let inner = "
def inner(fn):
    @to_thread
    def wrapper():
        try:
            return fn()
        except KeyError:
            return None
    return wrapper
";
    let source = format!("{outer}{inner}\n@outer\n@inner\n{RAISING_HANDLER}");
    assert_eq!(escapes(&source), 1);
    assert_eq!(escapes(&source.replace("    @to_thread\n", "")), 0);
}

#[test]
fn nested_rethrowing_handlers_are_analyzed_in_linear_time() {
    let depth = 40;
    let mut body = String::new();
    for level in 0..depth {
        body += &format!("{}try:\n", "    ".repeat(level + 2));
    }
    body += &format!("{}return fn()\n", "    ".repeat(depth + 2));
    for level in (0..depth).rev() {
        let indent = "    ".repeat(level + 2);
        body += &format!("{indent}except LIBRARY_ERROR:\n{indent}    raise\n");
    }
    let source = format!(
        "def guard(fn):\n    def wrapper():\n{body}    return wrapper\n@guard\n{RAISING_HANDLER}"
    );
    assert_eq!(escapes(&source), 1);
}

#[test]
fn a_default_reads_the_enclosing_parameter() {
    let unused = |source: &str| {
        let found = findings("unused-parameter", &[("app.py", source)]);
        found.iter().filter(|m| m.contains("'data'")).count()
    };
    assert_eq!(
        unused("def outer(data):\n    return lambda data=data: data\n"),
        0
    );
    assert_eq!(
        unused(
            "def outer(data):\n    def inner(data=data):\n        return data\n    return inner\n"
        ),
        0
    );
    let hidden = "def outer(data):\n    return lambda run=lambda data: data: run\n";
    assert_eq!(unused(hidden), 1);
}
