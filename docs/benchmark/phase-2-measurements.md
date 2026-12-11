# Phase 2 measurements

Measured 2026-12-10 on the build VM (Linux x86_64, 1.5 shared vCPU,
6 GiB RAM), rustc 1.100.1 stable, release profile (`strip = true`,
`lto = "thin"`, `codegen-units = 1`). VM measurements, not guarantees;
comparable only with the same method/environment as
`phase-1-measurements.md`.

| Metric | Method | Phase 1 | Phase 2 |
|---|---|---|---|
| Release binary size (stripped) | `stat target/release/rustysec` | 10,023,800 bytes (~9.6 MiB) | **11,854,456 bytes (~11.3 MiB)** |
| Cold start, offline commands | Median of 15 runs, warm page cache | `--help` 2.2 ms, `config path` 2.4 ms, `usage` 3.3 ms | `--help` **2.4 ms**, `config path` **2.7 ms**, `usage` **2.5 ms**, `config validate` **2.5 ms** |
| Idle RSS | `VmRSS` from `/proc/<pid>/status`, REPL waiting at prompt | 5,248 kB (~5.1 MiB) | **5,820 kB (~5.7 MiB)** |

Notes:

- Size growth (~1.8 MiB) is the tools/agent crates plus `sha2`/`regex`.
  Cold start and idle RSS are essentially unchanged.
- Build with `-j 2` on this VM; higher parallelism OOM-killed rustc in
  Phase 1.
- `cargo audit` was not available on the build VM; dependency versions
  were verified current on crates.io at build time and pinned in
  `Cargo.lock`. Run an audit check before any public release.
- Live Groq smoke (step 2.10) pending a fresh key via env — see
  `docs/live-smoke-phase-2.md`. All automated verification uses mock
  providers.
