# `pyRx` — Whole-Program Call-Graph Indexing, Cross-Module Static Analysis, and Anti-Sprawl Refactoring for Python

`pyRx` (`pyrx`) is a fast, deterministic whole-program static analysis and refactoring engine for Python, built in Rust on top of `ruff_python_parser`. It is the Python counterpart to `vycor-cpp`, sharing its binary snapshot design, exit-code contract, `status` + `indexScope` provenance envelope, and SARIF 2.1.0 `pyrxFingerprint/v1` baseline workflow.

While single-file linters (`ruff`) and type checkers (`pyright`, `mypy`) operate one file or type signature at a time, `pyRx` builds a whole-repository **Call Graph**, **Import Graph**, **Class Hierarchy (MRO + structural `Protocol`s)**, and **Interprocedural Control-Flow Context Index** (`.pyrx`) to answer cross-module queries, detect LLM-induced codebase sprawl, and perform multi-file CST codemods.

---

## Install

### Homebrew (macOS arm64 & Linux x86_64)

```bash
brew tap bearbones/pyrx
brew install pyrx
```

### From Source

```bash
cargo install --path .
```

---

## Three Pillars

### 1. `pyrx megascope` — Whole-Program Graph & Control-Flow Query Engine

Indexes Python workspaces (`pyproject.toml`, `src/` layouts, `__init__.py` packages, `SKILL.md` scripts) into deterministic, memory-mapped `.pyrx` binary snapshots with per-section `xxh3` checksums and map-reduce shard merging.

```bash
# Index a workspace into a .pyrx snapshot
pyrx megascope index --project . --output .pyrx/index.pyrx

# Merge per-target .pyrx shards (with diamond-dependency deduplication)
pyrx megascope merge --input shard_a.pyrx --input shard_b.pyrx --output merged.pyrx

# Inspect snapshot metadata or diff two snapshots with blast-radius impact analysis
pyrx megascope info --index .pyrx/index.pyrx --pretty
pyrx megascope diff --before old.pyrx --after new.pyrx --impact --pretty
```

#### 20 Query Tools (`--format json|ndjson|tsv`)
| Tool | Description |
| :--- | :--- |
| `get-callers` | Direct and MRO/Protocol polymorphic callers of a symbol |
| `get-callees` | Direct and dynamic-dispatch callees of a function, method, or `<module>` |
| `get-call-paths` | Shortest interprocedural call paths between functions or from entry points |
| `get-call-hierarchy` | Class MRO/Protocol hierarchy, overrides, or multi-hop call tree |
| `get-import-graph` | Cross-module import edges (runtime vs `if TYPE_CHECKING:` vs lazy) |
| `get-import-chains` | Transitive import chains explaining why module A imports package B |
| `query-throw-propagation` | Interprocedural exception propagation & uncaught escape paths |
| `query-nearest-catches` | Nearest enclosing `try`/`except` handlers along reverse caller chains |
| `query-async-hazards` | Paths from `async def` coroutines to synchronous blocking calls or `threading.Lock` |
| `query-context-managers` | Active `with`/`async with` scopes and interprocedural lock acquisition order |
| `query-guards` | Conditional guards enclosing call sites |
| `list-channels` | Indexed producer/consumer channels, queues, and buses |
| `query-channel` | Producers and consumers of a named channel |
| `query-channels-for-function` | Channels a function sends to or receives from |
| `analyze-dead-code` | Whole-program reachability analysis (including mutually-recursive dead subgraphs) |
| `analyze-change-impact` | Reverse-BFS blast radius from modified symbols, files, or unified diffs |
| `search-functions` | Search indexed Python entities by case-insensitive substring |
| `lookup-function` | Detailed entity metadata, signature, decorators, MRO, and raise sites |
| `list-entry-points` | Discovered `[project.scripts]`, pytest, FastAPI/Click/Typer, `__all__`, `__init__.py`, and `SKILL.md` entry points |
| `graph-summary` | Whole-program module, entity, call-edge, and import-edge statistics |

---

### 2. `pyrx check` — Cross-Module Static Analysis & Anti-Sprawl Checks

```bash
# Run all default checks
pyrx check --project .

# Run every check and emit SARIF 2.1.0
pyrx check --project . --checks all --format sarif --output results.sarif

# Control CI exit codes globally or per-check via .pyrx.toml
pyrx check --project . --fail-on warning

# Pass per-check behavioral options on the CLI (or list all options via --check-options)
pyrx check --project . -O uncaught-exception-escape.check_main=true -O unused-parameter.check_constant_args=false
pyrx check --check-options

# Ratchet legacy findings with a baseline or diff-gate on a PR patch
pyrx check --project . --write-baseline .pyrx-baseline.json
pyrx check --project . --baseline .pyrx-baseline.json --patch-file pr.diff
```

#### All Checks by Category ([Full Documentation Index](docs/checks/README.md))
- **Category A — Anti-Sprawl & LLM Consolidation**:
  - [`semantic-clone`](docs/checks/semantic-clone.md): Informational similarity candidates across modules; matching skeletons do not establish equivalent behavior (`semantic-clone.min_statements = 5`).
  - [`schema-drift`](docs/checks/schema-drift.md): Parallel `@dataclass`, `TypedDict`, `NamedTuple`, or Pydantic `BaseModel` schemas with overlapping or conflicting field types.
  - [`dict-contract-mismatch`](docs/checks/dict-contract-mismatch.md): Cross-module producer dict literal keys vs unguarded consumer `Load` subscript accesses (`KeyError` hazards).
  - [`uncentralized-env-access`](docs/checks/uncentralized-env-access.md) *(legacy alias: `env-sprawl`)*: Scattered `os.environ` / `os.getenv` reads outside configuration modules or conflicting defaults/casts. A module counts as configuration if any segment of its name contains `config`, `settings` or `env`, or equals `constants`, `cli`, `main`, `__main__` or `conftest`. Use `config_modules` in `.pyrx.toml` for additional modules.
  - [`unescaped-query-join`](docs/checks/unescaped-query-join.md): `key=value` pairs joined with `&` around values that are not escaped, so one value can add or change pairs.
  - [`json-column-contains`](docs/checks/json-column-contains.md): SQLAlchemy `.contains()` with a dict or list on a `JSON` column, which compares text; only `JSONB` tests containment.
- **Category B — Reachability & Dead Subgraphs**:
  - [`dead-code`](docs/checks/dead-code.md): Unreachable functions, classes, methods, and mutually-referencing dead helper subgraphs (recognizing `__all__`, `__init__.py` re-exports, Python dunder protocols, nested closures, and `[entry_points]` in `.pyrx.toml`).
  - [`unused-parameter`](docs/checks/unused-parameter.md) *(legacy alias: `unused-parameter-cross-tu`)*: Unread parameters or parameters passed the same constant at every known call site (at least two). Exempts overrides, dunders, `Protocol`/`ABC`, stubs and signal handlers by default. Configurable via `unused-parameter.check_dunders` and `unused-parameter.check_constant_args`.
  - [`zmq-pickle-receive`](docs/checks/zmq-pickle-receive.md): `recv_pyobj()` calls on ZeroMQ sockets with a network address; unpickling the message runs code chosen by its sender.
  - [`test-only-production-code`](docs/checks/test-only-production-code.md): Non-test symbols whose only callers across the entire repository live under `tests/`.
- **Category C — Interprocedural Exception & Error Boundaries**:
  - [`uncaught-exception-escape`](docs/checks/uncaught-exception-escape.md): Transitive exceptions escaping a declared CLI/RPC/skill entry point without a matching `try`/`except` (`uncaught-exception-escape.check_main = false` by default).
  - [`broad-catch-swallow`](docs/checks/broad-catch-swallow.md): Broad `except Exception:` / bare `except:` blocks that swallow errors or `asyncio.CancelledError`.
  - [`exception-contract-divergence`](docs/checks/exception-contract-divergence.md): Protocol/ABC method overrides with conflicting raise vs `None`-return contracts (including `file:line` of the base contract).
- **Category D — Async, Concurrency & Resource Lifetimes**:
  - [`blocking-in-async`](docs/checks/blocking-in-async.md): `async def` coroutines transitively calling blocking I/O, `subprocess`, or `time.sleep`, with concrete non-blocking replacement examples.
  - [`awaitable-truth-test`](docs/checks/awaitable-truth-test.md): Conditions on the result of an `async def` call that was never awaited, which is always true.
  - [`stalled-read-loop`](docs/checks/stalled-read-loop.md): `while` loops over a file or socket that never end once the input has no more data.
  - [`unbounded-receive-buffer`](docs/checks/unbounded-receive-buffer.md): `data_received` / `dataReceived` callbacks that add data to an attribute without a length limit.
  - [`lock-order-inversion`](docs/checks/lock-order-inversion.md): Interprocedural lock acquisition cycles (`L1 -> L2` vs `L2 -> L1`) or `await` while holding `threading.Lock`.
  - [`unowned-resource-return`](docs/checks/unowned-resource-return.md): Returning `open(...)`, `NamedTemporaryFile`, `Popen`, or `httpx.Client` without caller `with` / `ExitStack` ownership.
- **Category E — Import Graph & Module Hygiene**:
  - [`import-side-effects`](docs/checks/import-side-effects.md): Module-top-level (`<module>`) subprocess, network, or file-write side effects executed at `import` time.
  - [`import-cycle`](docs/checks/import-cycle.md): Strongly connected components (SCCs) in the runtime import graph outside `if TYPE_CHECKING:`.
  - [`heavy-import-leak`](docs/checks/heavy-import-leak.md): Lightweight modules importing heavyweight packages (`torch`, `tensorflow`, `pandas`, etc.) at top level without Python 3.15 `lazy import`.
- **Category F — Trust Boundaries**:
  - [`drf-queryset-bypass`](docs/checks/drf-queryset-bypass.md): Django REST framework handlers that look an object up outside the queryset that the view restricts by request.
  - [`request-path-traversal`](docs/checks/request-path-traversal.md): File paths joined from request values, such as the filename of an upload, without a check that they stay inside the directory.
  - [`signing-key-fallback`](docs/checks/signing-key-fallback.md): Token, cookie and webhook signing keys that fall back to a string literal when an environment variable is unset.
  - [`ssrf-dns-rebinding`](docs/checks/ssrf-dns-rebinding.md): URLs whose host is resolved and checked for private addresses, and then resolved again by the HTTP client.

#### Configuration (`.pyrx.toml` or `[tool.pyrx]` in `pyproject.toml`)

```toml
# Global exit-code threshold: "error" | "warning" | "note" | "none"
fail_on = "warning"
checks = ["all"]
config_modules = ["config", "settings", "env", "my_pkg.bootstrap"]
entry_points = ["my_pkg.plugins:*", "my_pkg.public_api"]

# Per-check severity, CI exit-code, and behavioral option overrides
[rules.heavy-import-leak]
severity = "note"
fail = false  # Report in output/SARIF without causing a nonzero CI exit code

[check_options]
"uncaught-exception-escape.check_main" = false
"unused-parameter.check_dunders" = false
"unused-parameter.check_constant_args" = true
"semantic-clone.min_statements" = 5
```

Notes, including `semantic-clone`, do not fail checks by default (`fail_on = "warning"`). Use `--fail-on note` to opt in. Similarity findings never generate a fix; automatic consolidation has been removed.

Checks follow the indexed graph without a call-depth cutoff. Long diagnostic paths show the first three and last three frames. Use `-v` for call-site evidence and coverage, or `-vv` for full paths. JSON `evidence` and SARIF `codeFlows` retain the complete witness.

`--patch-file` and `--git-base` include affected callers and importers by default. Use `--diff-scope lines` for location-only filtering. Impact uses the current graph; a full scan with a baseline is preferable when deleting calls or changing runtime registration.

Repeated scans reuse unchanged raw module facts in `.pyrx/cache`, then rebuild cross-module links. `--no-cache` bypasses the cache; `-v` reports reuse. See [analysis behavior](docs/analysis.md) for workspace, framework, evidence, and coverage details.

Inline suppressions use `# pyrx: ignore[check-name]` (or `# pyrex: ignore[check-name]`).

---

### 3. `pyrx morph` — Explicit Multi-File CST Codemods

```bash
# Apply declarative codemods conditioned on megascope facts (e.g. callerExecutionContext == "async")
pyrx morph rewrite --project . --rules-json rules.json --dry-run
```

Explicit codemods reject stale or incomplete source indexes and syntactically invalid output before writing. Rules are user-specified transformations; they do not prove semantic equivalence.

---

## Exit Codes

| Code | Meaning |
| :---: | :--- |
| `0` | Clean check run, successful `--write-baseline` (even with findings), or non-empty `megascope` query result |
| `1` | Check findings reported at/above `--fail-on` (and not configured with `fail = false`), or empty query result / `not_found` |
| `2` | CLI usage or configuration error |
| `3` | Index error, corrupted `.pyrx` checksum, or parse failure |
| `4` | Ambiguous symbol identity (`status: "ambiguous"` with candidate USRs) |
