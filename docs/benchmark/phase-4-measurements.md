# Phase 4 measurements

Measured 2026-12-10 on the build VM (Linux x86_64, 1.5 shared vCPU,
6 GiB RAM), rustc 1.100.1 stable, release profile (`strip = true`,
`lto = "thin"`, `codegen-units = 1`). VM measurements, not guarantees;
comparable only with the same method/environment as
`phase-3-measurements.md`.

| Metric | Method | Phase 3 | Phase 4 |
|---|---|---|---|
| Release binary size (stripped) | `stat target/release/rustysec` | 12,332,152 bytes (~11.8 MiB) | **12,903,800 bytes (~12.3 MiB)** |
| Cold start, offline commands | Median of 15 runs, warm page cache, temp HOME | `--help` 2.25 ms, `config path` 2.78 ms, `skills list` 2.78 ms, `config validate` 2.69 ms | `--help` **2.26 ms**, `config path` **2.48 ms**, `usage` **2.39 ms**, `config validate` **2.41 ms**, `skills list` **2.58 ms** |
| Mock benchmark (B1–B6, 1 run) | Median of 15 `benchmark --mock --runs 1` process runs | n/a | **30.6 ms** total process time |
| Workspace tests | `cargo test --workspace -j 2` | 94 passing | **150 passing**, 0 failed |

Notes:

- Size growth (~0.55 MiB) is the `rustysec-context` crate, the
  expanded `rustysec-token` engine (estimator/budgets/routing/cache
  keys), tool filtering/cache/evidence-slice code, and the benchmark
  harness. **No new external dependencies** were added in Phase 4
  (plan §4.2); `Cargo.lock` changes are workspace-internal edges only.
- Mock benchmark results (context size + scripted call count,
  chars/4 estimator) are in `phase-4-report.md`, labeled
  MOCK-MEASURED. They are not live token measurements.
- Estimator calibration reference counts are synthetic; see
  `estimator-calibration.md` for the disclosure and re-measurement
  requirement.
- Build with `-j 2` on this VM; higher parallelism OOM-killed rustc in
  Phase 1.
- `cargo audit` was not available on the build VM; run an audit check
  before any public release.
- Live Groq smoke (combined Phase 2+3+4) and the live benchmark are
  pending a fresh key via env — see `docs/live-smoke-phase-4.md`. All
  automated verification uses mock providers. The Phase 1 key was
  exposed in chat and must never be reused.

## Live run 2026-12-10 (Groq openai/gpt-oss-20b) — LIVE numbers

- 10 calls, in=43,835 out=5,541 cached=4,096, est. cost $0.0046.
- Estimator median input delta +0.1% vs provider-reported (n=8);
  prompt cache reported once (cached=4,096).
- Audit outcomes: repo-cwd audit exhausted the 20,000 analysis budget
  (exit 4, no final answer); fixture audit exited 0 with an empty
  final completion; repeat fixture audit exited 4 after 3 tool calls,
  cache hits=0. Initial context ~4,405 est. tokens.
- Fixes: docs/decisions/0005-live-test-fixes.md (mock/offline
  verified; initial context now ~2,948 est. tokens, asserted <3,200).
- **Hypothesis status: NOT proven live.** Live re-test pending a
  fresh key via environment; do not reuse the exposed key.
