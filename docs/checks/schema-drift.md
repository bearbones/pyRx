# `schema-drift`

- **Category**: `sprawl` (Category A — Anti-Sprawl & LLM Consolidation)
- **Default**: Enabled (`on`)
- **Default Severity**: `warning`

## What It Detects

Detects `@dataclass`, `TypedDict`, `NamedTuple`, or Pydantic `BaseModel` schemas across modules that differ in field names or type annotations. The schemas must share at least two field names, and the shared names must account for at least 60% of all distinct field names in the two schemas combined.

If the class names or their normalized stems match (e.g. `User` and `UserDTO`), one shared field name is enough and exact duplicates are also reported.

## Example

```python
# pkg/alpha.py
from dataclasses import dataclass

@dataclass
class UserProfile:
    user_id: int
    email: str
    active: bool

# pkg/beta.py
from dataclasses import dataclass

@dataclass  # reported: this schema differs from pkg.alpha.UserProfile
class UserProfile:
    user_id: str      # Type conflict: int vs str
    email: str
    is_admin: bool    # Missing 'active', added 'is_admin'
```

## How to Fix

Extract the canonical domain model into a shared schema module (e.g. `pkg/models.py` or `pkg/schemas.py`) and import it across modules. If two distinct concepts share a name by coincidence, rename the classes to reflect their specific boundary role (e.g. `UserProfileRow` vs `UserProfilePayload`).

## Configuration & Suppression

```toml
# .pyrx.toml
[rules.schema-drift]
severity = "warning"
fail = true
```

Inline suppression: `# pyrx: ignore[schema-drift]`
