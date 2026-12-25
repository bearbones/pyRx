# `dict-contract-mismatch`

- **Category**: `sprawl` (Category A — Anti-Sprawl & LLM Consolidation)
- **Default**: Enabled (`on`)
- **Default Severity**: `error`

## What It Detects

Detects cross-module `KeyError` hazards where a producer function returns a `dict` literal with static string keys `[k1, k2, ...]` and a caller (or consumer) accesses a required key `result["missing_key"]` that is not present in the producer's returned dictionary shape.

## Example

```python
# pkg/producer.py
def fetch_payload() -> dict:
    return {"status": 200, "user_id": 42}

# pkg/consumer.py
from pkg.producer import fetch_payload

def process() -> str:
    data = fetch_payload()
    return data["username"]  # KeyError: producer returns ['status', 'user_id']
```

## How to Fix

1. Align the key names between the producer and consumer, or use `.get("username")` if the key is optional.
2. Prefer replacing ad-hoc cross-module `dict` payloads with a `@dataclass`, `TypedDict`, or Pydantic `BaseModel` so attribute access is statically checked.

## Precision & Guard Recognition

`dict-contract-mismatch` only inspects **unguarded `Load` subscripts** (`d["k"]` in read context). It automatically excludes:
- Dictionary writes and mutations (`d["k"] = val`, `d["k"] += 1`, `del d["k"]`),
- Subsequent reads of keys written earlier in the same function (`d["k"] = val; return d["k"]`), and
- Accesses reached only when the key is known to exist, as described below, and
- Accesses in a `try` block with a non-raising `except KeyError`/`LookupError` handler, or under `contextlib.suppress(KeyError)`.

A key is known to exist when the conditions on the path to the access imply it. The analysis understands `"k" in d`, `d.get("k")` tests, key-set comparisons such as `{"a", "k"} <= d.keys()`, and `all(k in d for k in ("a", "k"))`, combined with `and`, `or`, `not`, `==` and `!=`:

```python
if "k" in d and d["k"]: ...                 # guarded by the left operand
if "k" not in d or flag: return             # d["k"] is safe after this line
if ("a" in d) != ("k" in d): raise ...      # then `if "a" in d:` also guards d["k"]
if "k" in d or flag: d["k"]                 # reported: flag alone allows a missing key
```

Conditions come from `if`/`elif`/`else`, `while`, `assert`, comprehension filters, conditional expressions and `match` guards. After an `if`, a branch that ends in `return`, `raise`, `continue`, `break`, `sys.exit()`, or a call to a function in the same module that always raises is ruled out. When a name is bound to another value, facts about the old value end, and later accesses are no longer attributed to the parameter; `d = dict(d)`, `d = d or {}` and similar copies keep them. `d.get("k") == x` counts as a guard, on the presumption that `x` is not `None`.

## Configuration & Suppression

```toml
# .pyrx.toml
[rules.dict-contract-mismatch]
severity = "error"
fail = true
```

Inline suppression: `# pyrx: ignore[dict-contract-mismatch]`
