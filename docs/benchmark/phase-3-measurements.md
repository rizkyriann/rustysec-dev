# Phase 3 measurements

Measured 2026-12-10 on the build VM (Linux x86_64, 1.5 shared vCPU,
6 GiB RAM), rustc 1.100.1 stable, release profile (`strip = true`,
`lto = "thin"`, `codegen-units = 1`). VM measurements, not guarantees;
comparable only with the same method/environment as
`phase-2-measurements.md`.

| Metric | Method | Phase 2 | Phase 3 |
|---|---|---|---|
| Release binary size (stripped) | `stat target/release/rustysec` | 11,854,456 bytes (~11.3 MiB) | **12,332,152 bytes (~11.8 MiB)** |
| Cold start, offline commands | Median of 15 runs, warm page cache | `--help` 2.4 ms, `config path` 2.7 ms, `usage` 2.5 ms | `--help` **2.25 ms**, `config path` **2.78 ms**, `skills list` **2.78 ms**, `config validate` **2.69 ms** |
| Skill index scan, 100 skills | Median of 15 `skills list --skills-dir <synthetic 100-skill tree>` runs (process start included) | n/a | **6.72 ms** total; 100 valid |

Notes:

- Size growth (~0.45 MiB) is the `rustysec-skills` crate. **No new
  external dependencies** were added in Phase 3: frontmatter parsing is
  a restricted hand-rolled parser (see
  `docs/decisions/0003-phase-3-decisions.md`), reusing existing
  `serde`/`serde_json`/`sha2`.
- Index scan reads frontmatter prefixes only; bodies are never read at
  index time, so scan cost scales with metadata, not body size.
- Instruction segments add a stable prefix to every task (six files,
  selection matrix D3-10; per-file cap 1,500 est. tokens). Segment
  estimates/hashes are reported per task in the `context_assembled`
  event and `instruction_manifest` audit record — token impact is
  measured per run, not asserted here.
- Build with `-j 2` on this VM; higher parallelism OOM-killed rustc in
  Phase 1.
- `cargo audit` was not available on the build VM; run an audit check
  before any public release.
- Live Groq smoke (step 3.10, combined Phase 2+3) pending a fresh key
  via env — see `docs/live-smoke-phase-3.md`. All automated
  verification uses mock providers.
