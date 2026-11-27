---
repo: pyRx
domain: static-analysis
languages: [rust, python]
primary_oracle: "timeout 300s cargo test --all-targets && timeout 180s cargo clippy --all-targets -- -D warnings"
---

# Standing Autonomous Protocols — `pyRx`

Durable reference for unsupervised, monotonic-value workflows in `pyRx`
(Python whole-program call-graph indexer, 16 cross-module checks, and lossless
CST `morph` rewriter built in Rust on `megascope` + `ruff_python_parser`).

## Protocol: Indexer, Check & Lossless CST Rewriter Fuzzing
- **id**: `pyRx/fuzz-own`
- **category**: `fuzzing`
- **scope**: `own-code`
- **metric**: `crashes-fixed | corpus-edges`
- **default_stop**: `time=20m/target | crashes>=1 | indefinite`
- **tier**: `pr-ready`
- **oracle**: `timeout 300s cargo test --all-targets`
- **summary**: Fuzz src/indexer.rs, all 16 checks in src/check/, and lossless byte-span CST rewrites in src/morph/mod.rs for panics, invalid Python output, and determinism breaks.

### Priority Targets & Invariants
- **`src/indexer.rs`**: adversarial Python 3.10–3.15 syntax (PEP 810 `lazy import`,
  deeply nested `try`/`except*`/`finally`/`async with`, dynamic star imports,
  alpha-renaming AST/CFG clone canonicalizer, non-UTF8 / weird encodings).
- **`src/morph/mod.rs`**: metamorphic invariant — every explicit declarative
  `--rules-json` rewrite applied to valid Python MUST re-parse cleanly with
  `ruff_python_parser` and never corrupt UTF-8 byte spans or overlapping edits.
- **`src/cache.rs` & `src/frameworks.rs`**: corrupt/stale cache invalidation
  (must always relink after reuse and match uncached runs bit-for-bit) and
  disableable entry-point adapter isolation.
- **`src/check/`**: inline `# pyrx: ignore[...]` / `# pyrex: ignore[...]`
  parser, `.pyrx.toml` config parser, baseline/SARIF 2.1.0 serializer, and
  cycle-safe full-path traversal in `evidence.rs` / `impact.rs` (`docs/analysis.md`).
- **Determinism oracle**: `--threads 1` vs `--threads N` MUST produce
  byte-for-byte identical `.pyrx` snapshots and check findings.

## Protocol: Upstream `ruff_python_parser` & OSS Corpus Fuzzing
- **id**: `pyRx/fuzz-upstream`
- **category**: `fuzzing`
- **scope**: `upstream-deps`
- **metric**: `minimized-upstream-bugs | real-world-crashes-fixed`
- **default_stop**: `time=30m | bugs>=1 | indefinite`
- **tier**: `issue-only`
- **oracle**: `isolated scratch harness + ~/git/megascope-demos Python repos`
- **summary**: Fuzz rustpython-ruff_python_parser (0.16.10) and run pyrx check/index across large real-world Python OSS repos to surface parser or indexer failures.

### Targets
1. `rustpython-ruff_python_parser` / `rustpython-ruff_python_ast` (`0.16.10` in
   `Cargo.toml`): syntax edge cases, extreme nesting, f-strings, match/case,
   PEP 810 lazy imports.
2. Real-world Python corpus: `~/git/megascope-demos/repos` (`httpx`,
   `instructor`, `click`, `rich`, `pybind11`, `chymera`, `vycor-cpp`) plus
   rotating top PyPI packages. Any crash, hang, or false-positive explosion
   becomes a minimized test in `tests/`.

## Protocol: Mutation Testing (`cargo-mutants` + Adversarial Blind)
- **id**: `pyRx/mutation`
- **category**: `mutation`
- **scope**: `own-code`
- **metric**: `killed-mutants`
- **default_stop**: `cycles=5 | killed-mutants>=3 | indefinite`
- **tier**: `pr-ready`
- **oracle**: `timeout 300s cargo test --all-targets`
- **summary**: Run cargo-mutants (&& <-> ||) and adversarial blind mutation testing across the 16 static analysis checks, workspace discovery, and CST rewriter.

### Focus Modules
- `src/check/` (`sprawl.rs`, `reachability.rs`, `exceptions.rs`, `async_conc.rs`,
  `imports.rs`, `evidence.rs`, `impact.rs`, suppression/baseline/exit-code
  filtering — rich in boolean condition chains).
- `src/workspace.rs`, `src/cache.rs`, and `src/frameworks.rs` (relative import
  resolution, cache validation/relink, entry-point adapters, `SKILL.md`
  script discovery, `requires-python` gating).
- `src/indexer.rs` & `src/morph/mod.rs`.

Follow `references/adversarial-mutation.md`.

## Protocol: Miri & Multi-Threaded Sanitizer Sweeps
- **id**: `pyRx/sanitizers`
- **category**: `sanitizers`
- **scope**: `own-code`
- **metric**: `ub-or-race-findings-fixed`
- **default_stop**: `findings>=1 | sweep=complete`
- **tier**: `pr-ready`
- **oracle**: `timeout 600s cargo test --all-targets`
- **summary**: Sweep pyRx parallel indexing and check execution under nightly TSan/ASan and cargo miri on non-mmap unit tests.

### Commands
```bash
timeout 600s env RUSTFLAGS="-Z sanitizer=thread" cargo +nightly test --all-targets
timeout 600s env RUSTFLAGS="-Z sanitizer=address" cargo +nightly test --all-targets
timeout 600s cargo +nightly miri test --lib
```

## Protocol: Indexing & Check Throughput Ratchet
- **id**: `pyRx/perf`
- **category**: `perf`
- **scope**: `own-code`
- **metric**: `index-wall-ms | check-wall-ms | peak-rss-mb`
- **default_stop**: `speedup>=5% | cycles=5 | indefinite`
- **tier**: `draft-pr`
- **oracle**: `timeout 300s cargo test --all-targets && timeout 180s cargo build --release`
- **summary**: Profile and optimize per-module Python AST indexing, clone canonicalization, and cross-module checks against ~/git/megascope-demos.

### Benchmarks & Invariants
- Benchmark against `~/git/megascope-demos` (`instructor` 600 modules, `rich`
  213 modules, `click` 91 modules, `httpx` 60 modules).
- Verify `./target/release/pyrx check --list-checks` and exact bit-for-bit
  determinism (`--threads 1` vs `--threads N`) after every change.

## Protocol: Static-Analysis Algorithm Bake-Offs
- **id**: `pyRx/bakeoff`
- **category**: `bakeoff`
- **scope**: `own-code`
- **metric**: `check-wall-ms | precision-f1 | peak-rss-mb`
- **default_stop**: `candidates=3 | indefinite`
- **tier**: `scratch-ledger`
- **oracle**: `timeout 300s cargo test --all-targets`
- **summary**: Compare semantic-clone canonicalization hashes, interprocedural exception/lock propagation, and parallel shard reduction strategies in isolated worktrees.

### Candidate Topics
- `semantic-clone` AST/CFG skeleton hashing vs MinHash/LSH / tree-edit pruning.
- Worklist ordering & bitset propagation for `uncaught-exception-escape`,
  `blocking-in-async`, and `lock-order-inversion`.
- `dict-contract-mismatch` & `schema-drift` field-set representation.

## Protocol: Stricter Clippy & Rust Lint Ratchet
- **id**: `pyRx/warnings`
- **category**: `warnings`
- **scope**: `own-code`
- **metric**: `clippy-lints-enabled`
- **default_stop**: `lints>=2 | warnings=0 | indefinite`
- **tier**: `pr-ready`
- **oracle**: `timeout 180s cargo fmt --all -- --check && timeout 180s cargo clippy --all-targets -- -D warnings && timeout 300s cargo test --all-targets`
- **summary**: Ratchet Cargo.toml [lints.clippy] toward clippy::perf, clippy::pedantic, and strict cast/panic-safety lints across src/check and src/indexer.

### Escalation Targets
- Enable high-signal lints one group at a time in `Cargo.toml` (`[lints.clippy]`):
  `clippy::perf`, `clippy::cast_possible_truncation`,
  `clippy::cast_sign_loss`, `clippy::needless_pass_by_value`, and
  `clippy::unwrap_used` in library code (`src/` excluding tests).
- Never silence real issues with blanket `#[allow(...)]`; verify CI
  (`cargo clippy --all-targets -- -D warnings`) passes cleanly.

## Protocol: Python Whole-Program Analysis Research Pulls
- **id**: `pyRx/research`
- **category**: `research`
- **scope**: `theory`
- **metric**: `verified-writeups`
- **default_stop**: `notes=1 | indefinite`
- **tier**: `research-doc`
- **oracle**: `web-verified citations + local docs/checks/ grounding`
- **summary**: Research dynamic-language call-graph precision, Python structural Protocol inference, semantic clone detection, and async concurrency bug patterns.

### Research Queue
- Scalable call-graph resolution for dynamic Python features (descriptors,
  decorators, `Protocol`, `TypedDict`, PEP 810 lazy imports).
- Precision/recall tradeoffs in type-3/type-4 semantic clone detection
  (`docs/checks/semantic-clone.md`).
- Static detection of event-loop blocking and lock-order inversions in Python
  `asyncio` + threading codebases (`docs/checks/blocking-in-async.md`,
  `docs/checks/lock-order-inversion.md`).
