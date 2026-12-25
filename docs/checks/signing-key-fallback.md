# `signing-key-fallback`

- **Category**: `security` (Category F — Trust Boundaries)
- **Default**: Disabled (`off`); enable with `--checks signing-key-fallback` or `all`
- **Default Severity**: `error`

## What It Detects

Reports an environment variable with a string default when that default becomes the key of a signing API. A deployment that does not set the variable still starts, and anyone who can read the source can forge its tokens, sessions or webhook signatures.

The key is followed through module constants, imports, local variables, functions that return it, methods of `self`, `self` attributes and Pydantic `BaseSettings` fields. A finding is placed on the default. Its evidence lists the places that sign with it and the expressions that hand the key on.

Signing APIs:

- `jwt` and `jose` `encode` / `decode`, `jose.jws`, `authlib.jose.jwt`
- `hmac.new`, `hmac.digest`, `cryptography.fernet.Fernet`
- `itsdangerous` serializers and signers, Starlette `SessionMiddleware`
- `fastapi_users` `JWTStrategy` and the token secrets of a `BaseUserManager`
- Flask `secret_key`, `config["SECRET_KEY"]` and `config.from_object(...)`, and `SECRET_KEY` in a Django settings module

## Example

```python
import os
import jwt

SECRET = os.getenv("JWT_SECRET", "super_secret")   # reported

def issue(user: str) -> str:
    return jwt.encode({"sub": user}, SECRET, algorithm="HS256")
```

### Fixed

```python
SECRET = os.environ["JWT_SECRET"]
```

## What It Leaves Out

- Empty defaults, and defaults computed at run time such as `secrets.token_hex()`.
- A default that the program compares with the key before it raises, exits or replaces the key, also if it does so only in some modes, such as production. An early return counts for the function that contains it.
- Assignments that a later one in the same scope always overwrites.
- Verification calls that name only asymmetric algorithms or turn verification off.
- Files under a test, example, sample, demo, sandbox, docs, benchmark, CI, `dev` or `local` path.
- Keys written directly in the source without an environment read, and keys that reach the API through a function parameter.

A project that refuses to start without the variable by some other means, such as a deployment script, is still reported.

The check reads the sources again and verifies them against the index, as
[`stalled-read-loop`](stalled-read-loop.md) does: files that changed are reported as
failed, and the sources must be present under the project root of the index.

## Configuration & Suppression

```toml
# .pyrx.toml
[rules.signing-key-fallback]
enabled = true
severity = "error"
fail = true
```

Inline suppression: `# pyrx: ignore[signing-key-fallback]`
