# `unescaped-query-join`

- **Category**: `sprawl` (Category A — Anti-Sprawl & LLM Consolidation)
- **Default**: Disabled (`off`)
- **Default Severity**: `warning`

## What It Detects

Detects `key=value` strings joined with `"&"` when a value is inserted without escaping. A value that contains `&` or `=` then adds pairs or changes existing ones. In a URL, the server receives other parameters than the caller meant. In a cache or scope key, two different sets of values can produce the same key.

Pairs may be f-strings, concatenations or `%s` formats. They may be collected with `append()` or produced by a comprehension. Text that comes from a parameter, an attribute, a lookup or a loop over unknown data counts as unescaped.

## Example

```python
def session_key(filters: dict[str, str]) -> str:
    parts = []
    for name in ("agent_id", "run_id", "user_id"):
        if value := filters.get(name):
            parts.append(f"{name}={value}")
    return "&".join(parts)

# Both return "run_id=1&user_id=ann".
session_key({"run_id": "1", "user_id": "ann"})
session_key({"run_id": "1&user_id=ann"})
```

### Fixed

```python
from urllib.parse import urlencode

def session_key(filters: dict[str, str]) -> str:
    names = ("agent_id", "run_id", "user_id")
    return urlencode({name: filters[name] for name in names if filters.get(name)})
```

## Limits

- The result of any function call counts as escaped, except `str()`, `.get()`, `.strip()`, `.lower()` and `.upper()`. The check cannot tell whether another function escapes its result.
- Values with a numeric annotation are skipped. So are names that usually hold numbers or hexadecimal text, such as `page`, `limit` or `digest`.
- Values with a format specification other than `s`, such as `{n:03d}` or `{name:>10}`, are skipped.
- A name has the values assigned above the place where it is used, including those of `if` branches. Values assigned further down in the same loop are not seen, and `match` and `try` branches are not combined. A list or dict entry added in any branch counts, and tuple unpacking is followed only in loops.
- Parameters and variables of an enclosing function are not followed.
- A value that was validated earlier is still reported.
- Only the separator `&` is recognized.
- Test modules are skipped.

## Configuration & Suppression

```toml
# .pyrx.toml
[rules.unescaped-query-join]
enabled = true
severity = "warning"
fail = true
```

Inline suppression: `# pyrx: ignore[unescaped-query-join]`
