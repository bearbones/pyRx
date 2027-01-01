# `uncaught-exception-escape`

- **Category**: `exceptions` (Category C — Interprocedural Exception & Error Boundaries)
- **Default**: Enabled (`on`)
- **Default Severity**: `warning`

## What It Detects

Traces interprocedural `raise` statements across the whole-program call graph and detects concrete exception types (excluding `SystemExit`, `KeyboardInterrupt`, and `AssertionError`) that can propagate all the way out of a non-test CLI, skill, or service entry point without an enclosing `try`/`except` handler along the call chain.

A decorator defined in the project is followed when every value it returns is a closure that calls the decorated function, and it uses the function in no other way that could run it. If each such call sits in a `try` whose first matching handler handles it, the exception does not escape the decorated function. A handler that raises, directly or in a project function it calls, stops nothing. If the exception it raises instead leaves the decorated function, the original finding remains and names the class of the original `raise`, whatever handles the new exception further up. A wrapper that stores an exception and raises it later, as retry loops do, is not credited.

Three cases still count as escapes: a guard placed above a route or CLI registration decorator, because the framework registers the bare function below it; a coroutine returned without `await`; and a generator function, whose body runs after the wrapper returns. Decorators from outside the project, class-based decorators, decorators that are themselves decorated, `contextlib.suppress`, and wrappers that pass the function to another helper are not modeled, so exceptions through them are reported.

## Example

```python
# pkg/alpha.py
def risky_parse(text: str) -> dict:
    if not text:
        raise ValueError("empty input")
    return {"status": "ok"}

# pkg/main.py
import sys

import click
from pkg.alpha import risky_parse

@click.command()  # Uncaught ValueError escapes this entry point
@click.argument("text")
def main(text: str) -> None:
    risky_parse(text)
```

## How to Fix

Handle expected domain or validation errors at your CLI/RPC entry boundary and convert them into structured error responses or exit codes, or catch them around the specific call site:

```python
@click.command()
@click.argument("text")
def main(text: str) -> None:
    try:
        risky_parse(text)
    except ValueError as exc:
        sys.exit(f"error: {exc}")
```

## Per-Check Options

| Option | Default | Description |
| :--- | :---: | :--- |
| `uncaught-exception-escape.check_main` | `false` | Also inspect module top-level `<module>` and `if __name__ == "__main__":` script blocks (by default, only declared CLI/service/skill entry points are checked). |

## Configuration & Suppression

```toml
# .pyrx.toml
[rules.uncaught-exception-escape]
severity = "warning"
fail = true
check_main = false
```

CLI override: `pyrx check -O uncaught-exception-escape.check_main=true`

Inline suppression: `# pyrx: ignore[uncaught-exception-escape]`
