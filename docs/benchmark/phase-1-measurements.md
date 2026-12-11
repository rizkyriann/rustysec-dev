# Phase 1 measurements

Measured 2026-12-10 on the build VM (Linux x86_64, kernel 7.0.0-56-generic,
1.5 shared vCPU, 6 GiB RAM), rustc 1.100.1 stable, release profile
(`strip = true`, `lto = "thin"`, `codegen-units = 1`), rusqlite bundled.
Targets are hypotheses from the Phase 1 plan §12, not promises; numbers are
comparable only with the same method/environment.

| Metric | Method | Hypothesis | Measured |
|---|---|---|---|
| Release binary size (stripped) | `stat target/release/rustysec` | < 20 MB | **10,023,800 bytes (~9.6 MiB)** |
| Cold start, offline commands | Median of 15 runs, warm page cache, stdout/stderr discarded | Median < 100 ms | `--help` **2.2 ms**, `config path` **2.4 ms**, `usage` **3.3 ms** |
| Idle RSS | `VmRSS` from `/proc/<pid>/status`, REPL waiting at prompt | < 50 MB | **5,248 kB (~5.1 MiB)** |
| Mock chat end-to-end | Median of 5 one-shot chats vs local mock provider (process start + HTTP + SQLite write); Python urllib POST to same mock as crude baseline (no process start) | No perceptible added latency | RustySec **7.8 ms** median total; urllib baseline 0.7 ms median excluding interpreter start |
| DB footprint | SQLite file after migration + 6 usage records | Report only | 45,056 bytes |

Notes:

- Build time on this VM was the main cost: ~3 min dev, ~4.5 min release
  with `CARGO_BUILD_JOBS=2` (bundled SQLite + rustls/aws-lc + LTO on
  1.5 vCPU). Parallelism above 2 jobs OOM-killed rustc in 6 GiB during
  development; use `-j 2` on similarly small machines.
- `cargo tree -d` review: the only duplicate major version is `syn`
  (2.x via tracing-attributes, 3.x via clap_derive/idna proc-macros) —
  build-time only, accepted.
- `cargo audit` was not available on the build VM and was not installed
  for this phase; dependency versions were verified current on crates.io
  at build time and pinned in `Cargo.lock`. Run an audit check before any
  public release (plan §3.3).
- Live-provider smoke test (Rizky's endpoint/key, plan step 1.4 manual
  acceptance) remains to be done by Rizky; all automated tests use a
  local mock provider.
