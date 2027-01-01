# `json-column-contains`

- **Category**: `sprawl` (Category A — Anti-Sprawl & LLM Consolidation)
- **Default**: Disabled (`off`)
- **Default Severity**: `error`

## What It Detects

Detects SQLAlchemy queries that call `.contains()` with a dict or list on a column declared as `JSON`. Only `JSONB` tests whether a document contains another one. On a `JSON` column, `.contains()` is the general text operator and compiles to `LIKE '%' || :value || '%'` with the serialized argument. PostgreSQL rejects the comparison, because it has no `LIKE` for `json`. SQLite compares text, so the query misses rows whose document has other keys, elements or spacing, and `%` or `_` in the value act as wildcards.

The column may be declared in another module or a base class, with `Column`, `mapped_column`, Flask-SQLAlchemy's `db.Column` or SQLModel's `Field(sa_column=...)`. The `JSON` type of `sqlalchemy.dialects.postgresql` has the same limitation and is reported too.

## Example

```python
# models.py
from sqlalchemy import Column, JSON, String

class User(Base):
    __tablename__ = "user"
    id = Column(String, primary_key=True)
    oauth = Column(JSON)

# users.py
from models import User

def find_user(session, provider: str, sub: str) -> User | None:
    query = session.query(User)
    return query.filter(User.oauth.contains({provider: {"sub": sub}})).first()
```

### Fixed

Compare the one value that matters:

```python
def find_user(session, provider: str, sub: str) -> User | None:
    query = session.query(User)
    return query.filter(User.oauth[provider]["sub"].as_string() == sub).first()
```

On PostgreSQL, declaring the column as `JSONB` makes `.contains()` test containment.

## Limits

- Only dict and list literals and comprehensions count. A string argument may be a deliberate text search, and the type of a variable is not known.
- Columns declared with `JSON().with_variant(...)`, a custom type or only a `Mapped[...]` annotation are skipped.
- `db.Column` counts only if the assignment `db = SQLAlchemy()` is in the analyzed code.
- Of several methods with one name, as with `@hybrid_method` and its `.expression`, only the first is checked.
- Aliased classes and columns of `Table` objects are not followed.
- Test modules are skipped.

## Configuration & Suppression

```toml
# .pyrx.toml
[rules.json-column-contains]
enabled = true
severity = "error"
fail = true
```

Inline suppression: `# pyrx: ignore[json-column-contains]`
