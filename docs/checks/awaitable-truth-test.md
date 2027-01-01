# `awaitable-truth-test`

- **Category**: `async` (Category D — Async, Concurrency & Resource Lifetimes)
- **Default**: Disabled (`off`)
- **Default Severity**: `error`

## What It Detects

Detects conditions that test the result of calling an `async def` function without awaiting it. The call returns a coroutine object, which is always true, so the condition never sees the function's answer. A permission check written this way allows everything.

Conditions are the tests of `if`, `while`, `assert`, conditional expressions, comprehension filters and `case` guards, the operands of `not`, `and` and `or`, and the argument of `bool()`. The last operand of `and` / `or` counts only when the whole expression is tested. Async generator functions are treated the same way.

The function may be defined in another module or inherited. A method call is reported only if every override in the project is also `async`.

A call that is first assigned to a local variable is followed when the variable is assigned once and the coroutine never leaves it: a variable that is awaited, returned, stored or passed to another function is not reported.

## Example

```python
# policy.py
class Policy:
    async def allows(self, package: str) -> bool:
        return package in await self.load_names()

# installer.py
from policy import Policy

class Installer(Policy):
    async def install(self, package: str) -> None:
        if not self.allows(package):  # never true
            raise PermissionError(package)
        ...
```

### Fixed

```python
if not await self.allows(package):
    raise PermissionError(package)
```

## Limits

- Functions with decorators other than `staticmethod`, `classmethod`, `abstractmethod`, `override` and `final` are skipped, because a decorator may run the coroutine and return its result.
- A synchronous function that returns a coroutine is not recognized, even if its return annotation says so.
- A function, method or variable whose name is bound more than once is skipped, because the call may reach another object. So is a method if the calling module assigns an attribute of the same name.
- The bodies of functions defined more than once, such as an implementation after `@overload` stubs, are not searched.
- Calls whose target pyRx cannot resolve are not reported. Examples are user-supplied callbacks, objects without a visible constructor call or annotation, and objects created at module level.

## Configuration & Suppression

```toml
# .pyrx.toml
[rules.awaitable-truth-test]
enabled = true
severity = "error"
fail = true
```

Inline suppression: `# pyrx: ignore[awaitable-truth-test]`
