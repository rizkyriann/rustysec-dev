# Decision record — Phase 1 implementation choices

Date: 2026-12-10. Plan: `docs/phase-1-plan.md` §2 (D-1–D-14), approved by
Rizky ("oke gas build"), including rusqlite (D-4).

## Dependency versions verified at build time (2026-12-10, crates.io)

| Crate | Pinned requirement | Purpose / justification |
|---|---|---|
| tokio 1.54 | minimal features (rt-multi-thread, macros, signal, time) | async streaming HTTP + Ctrl-C |
| reqwest 0.13 | default-features off; rustls, json, http2, gzip | HTTPS client; rustls per D-10 (verified feature names on docs.rs) |
| serde / serde_json 1.0 | derive | config/provider/JSON contracts |
| toml 1.2 | — | TOML config parsing |
| clap 4.6 | derive | CLI parsing/help |
| rusqlite 0.43 | bundled | embedded SQLite (D-4); bundled chosen for reproducible builds across Kali/Debian/Ubuntu at the cost of binary size (measured in `docs/benchmark/phase-1-measurements.md`) |
| tracing 0.1 / tracing-subscriber 0.3 | env-filter, fmt, json | structured logging to stderr (D-9) |
| thiserror 2.0 | — | typed errors in library crates |
| time 0.3 | formatting, parsing, macros, local-offset | RFC 3339 storage timestamps, local-date usage grouping, `--since` parsing; std has no calendar formatting |
| tempfile 3.27 | dev only | config/DB/CLI tests |

No ULID/UUID crate: IDs are hand-rolled ULID-style (48-bit ms + 80-bit OS
randomness, Crockford base32) in `rustysec-core` (D-11, one less dependency).
No futures-util: streaming uses reqwest `chunk()` plus a callback trait
shape. No mock-HTTP framework: contract tests use a local tokio TCP listener.
Jitter derives from system-time sub-second nanos; no `rand`.

Edition 2024, `rust-version = 1.85` (reqwest 0.13 floor; stable only, D-6).
Release profile: `strip = true`, `lto = "thin"`, `codegen-units = 1`.
Journal mode: `DELETE` (single-user CLI; avoids WAL sidecar files).

## Deviations / additions relative to the plan text

1. `instructions/*.md` are copied into the repo (project owner's instruction
   at build approval) but are **not read at runtime** in Phase 1; loading
   remains Phase 3. The plan §3.1 said not to create the directory; the
   later explicit instruction wins, behavior is unchanged.
2. `provider.include_usage_in_stream` (default `true`) added to the config
   model and `examples/config.toml`, implementing plan §6.3's
   capability/config gate for `stream_options.include_usage`.
3. Chat refuses to run while endpoint/model are still the shipped
   placeholders (exit 2, actionable message), preventing accidental egress
   to `api.example.com`.
4. Redirects are disabled entirely (plan §10 allowed this choice); a 3xx
   from the provider is a typed `InvalidRequest` explaining egress pinning.
5. `config init` target may be overridden with `--config <path>`.
6. A prompt argument takes precedence over piped stdin and stdin is not
   consumed in that case (plan §5.2 proposed an error; blocking on an
   inherited pipe is worse). Piped stdin is used only without a prompt.
7. Usage `--since`/by-day grouping uses local dates via the `time` crate's
   local offset, falling back to UTC dates if the offset is unavailable.

## Boundaries kept

No agent loop, tool execution, skills engine, or skill content; no
`skills/` directory; no deferred crates; no process execution in
application code; no transcript persistence; budgets display-only.
