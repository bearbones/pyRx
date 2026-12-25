# Changelog

All notable changes to `pyRx` (`pyrx`) will be documented in this file.

## Unreleased

- Ignore a `.git` directory without a `HEAD` when looking for the project root.
- Read a relative `--source` file from the working directory when the project root is elsewhere, and name a file in a package after the package when no project marker exists.
- Add the opt-in check `unbounded-receive-buffer`: asyncio and Twisted protocols that keep received data without a limit.
- Make the output of `megascope merge` independent of the order of its inputs.
- Add the opt-in check `drf-queryset-bypass`: Django REST framework handlers that look an object up outside the queryset that the view restricts by request.
- Add the opt-in check `request-path-traversal`: file paths joined from an upload's filename or another request value without a check that they stay inside the directory.
- Add the opt-in check `signing-key-fallback`: token, cookie and webhook signing keys that fall back to a string literal when an environment variable is unset.
- Add the opt-in check `zmq-pickle-receive`: `recv_pyobj()` calls on ZeroMQ sockets with a network address; unpickling the message runs code chosen by its sender.
- Add the opt-in check `json-column-contains`: SQLAlchemy `.contains()` with a dict or list on a `JSON` column, which compares text; only `JSONB` tests containment.
- Add the opt-in check `unescaped-query-join`: `key=value` pairs joined with `&` around values that are not escaped.
- Add the opt-in check `awaitable-truth-test`: conditions that test an unawaited coroutine, which is always true.
- Add the opt-in check `ssrf-dns-rebinding`: URLs whose host is resolved and checked for private addresses, and then resolved again by the HTTP client.
- Add the opt-in check `stalled-read-loop`: `while` loops that never end once their stream has no more data.
- Accept `match` as an identifier after a semicolon (`x = 1; match = 2`) instead of failing the module.
- Remove automatic function consolidation; report semantic similarity as informational notes. The default failure threshold is now `warning`.
- Index f-string and t-string expressions and nested format specs; resolve uv workspace member globs, exclusions, member scripts, and specific package roots.
- Traverse check call/import graphs without hidden depth limits, with compact three-leading/three-trailing paths and full JSON/SARIF evidence or `-vv` text.
- Include affected callers/importers in patch gating; retain explicit `--diff-scope lines` mode.
- Cache raw module facts by content, frontend identity, and entry-point configuration, then relink the graph; support `--no-cache`.
- Recognize pytest fixture and Home Assistant framework entry points with an opt-out.
- Reject stale/incomplete indexes and invalid Python output for explicit codemods.
- `dict-contract-mismatch` no longer treats a key as required when short-circuit operands, early exits, comprehension filters, paired-key validation, or `KeyError` handlers establish that it is optional, and no longer accepts a guard that only partly establishes the key.
- `import-side-effects` reports modules that set `PIL.Image.MAX_IMAGE_PIXELS = None` when other code imports them, which turns off Pillow's protection against decompression bombs.
- `import-side-effects` reports `dotenv.load_dotenv()` calls that search for a `.env` file while a module is being imported by other code.
- Follow project decorators in exception analysis: `uncaught-exception-escape` and `exception-contract-divergence` no longer report exceptions that a decorator's wrapper handles. A parameter read only inside a nested function or lambda counts as used.
- Add an executable acceptance corpus and a reproducible static depth profiler.

## [0.1.0] - 2026-10-19

### Added
- **`pyrx megascope` — Whole-Program Graph & Control-Flow Indexer**:
  - Parallel Python workspace indexer built on `ruff_python_parser`, supporting `pyproject.toml`, `src/` layouts, PEP 420 namespace packages, and `SKILL.md` scripts.
  - Deterministic `.pyrx` and `.mgsc` binary snapshot serialization, shard merging (`megascope merge`), metadata inspection (`megascope info`), and structural snapshot diffing (`megascope diff --impact`).
  - All 16 `megascope` query tools with JSON, NDJSON, and TSV output modes and deterministic exit codes (`0`..`4`).
- **`pyrx check` — 16 Cross-Module Static Analysis & Anti-Sprawl Checks**:
  - **Category A (`sprawl`)**: `semantic-clone`, `schema-drift`, `dict-contract-mismatch` (Load-only & guard-aware), `uncentralized-env-access`.
  - **Category B (`reachability`)**: `dead-code` (recognizing `__all__`, `__init__.py` re-exports, Python dunder protocols, nested closures, and `[entry_points]`), `unused-parameter` (exempting dunders, `Protocol`/`ABC`, stubs, and signal handlers), `test-only-production-code`.
  - **Category C (`exceptions`)**: `uncaught-exception-escape`, `broad-catch-swallow`, `exception-contract-divergence`.
  - **Category D (`async`)**: `blocking-in-async`, `lock-order-inversion`, `unowned-resource-return`.
  - **Category E (`imports`)**: `import-side-effects`, `import-cycle`, `heavy-import-leak` (with Python 3.15 PEP 810 `lazy import` support).
  - Per-check configuration options via `.pyrx.toml` (`[check_options]` / `[rules.<check>]`) and CLI (`-O` / `--check-option <check>.<key>=<value>`, `--check-options`).
  - SARIF 2.1.0 output with line-shift-resilient `pyrxFingerprint/v1` hashes, baseline ratcheting (`--baseline`, `--write-baseline`), and diff-scoped gating (`--patch-file`, `--git-base`).
- **`pyrx morph` — Multi-File CST Refactoring & Consolidation**:
  - Cross-module duplicate function consolidation (`pyrx morph consolidate --canonical <symbol>`) and declarative CST codemods conditioned on `megascope` control-flow facts (`pyrx morph rewrite --rules-json`).
