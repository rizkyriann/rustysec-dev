# RustySec — Phase 1 Implementation Plan

**Phase:** 1 — Core CLI and LLM Provider (PRD §22)
**Status:** Plan only. **Build has not been approved.** Nothing in this document
authorizes creating a Cargo project or writing application code. Implementation
starts only after Rizky approves this plan (see §2 decisions and the approval
block at the end).
**Audience:** Rizky (review/approval), then an AI coding agent executing Phase 1
step by step.
**Sources:** `RustySec-PRD.md` (primary; cited as PRD §n), supporting docs
`AGENTS.md`, `config/config.example.toml`, `schemas/usage-record.schema.json`,
and the supporting-docs `README.md` index (assumptions). If this plan conflicts
with the PRD, the PRD wins and the conflict is recorded in `docs/decisions/`
(AGENTS.md phase discipline).

**Skills are out of scope entirely.** Rizky already has his own skills. No agent
may author, generate, or "helpfully" scaffold skill content in Phase 1 or as
preparatory work for later phases. Phase 1 contains no skills engine, no skill
discovery/routing, and no `SKILL.md` files; the future skills engine (Phase 3)
will consume Rizky's existing skills.

---

## 1. Phase 1 goal, scope, and PRD mapping

### 1.1 Goal

A buildable Rust workspace producing a single `rustysec` binary that can:

1. Load and validate TOML configuration with defined precedence and
   environment-only secrets (PRD §20).
2. Hold a streaming chat conversation with **one** OpenAI-compatible LLM
   provider behind a provider abstraction with capability flags (PRD §15).
3. Capture token usage and estimated cost for every API call and persist it in
   embedded SQLite (PRD §17).
4. Report that usage offline via `rustysec usage`, and inspect configuration
   offline via `rustysec config` (PRD §19).
5. Never log or persist secrets, and never contact any network target other
   than the configured provider endpoint.

Phase 1 proves the skeleton — CLI, config, provider, accounting, storage — that
every later phase builds on. It deliberately proves nothing about agent
behavior, tools, or security workflows.

### 1.2 Scope in

| Area | Included |
|---|---|
| Workspace | Cargo workspace subset (§3), `Cargo.lock`, local check commands (fmt/clippy/test) |
| CLI | `rustysec` (= `chat`), `chat`, `config show\|path\|validate\|init`, `usage`; planned-command stubs (§5) |
| Config | TOML load/merge/validate, env overrides, secret masking, example config (§7) |
| Provider | Provider trait + internal types, one OpenAI-compatible adapter, streaming + non-streaming completion, capability flags, retries/timeouts, typed errors (§6) |
| Chat | Interactive REPL and one-shot/pipe modes, Ctrl-C cancellation, per-response usage line (§5) |
| Accounting | Per-call usage records, pricing from config, estimation fallback, `usage` reporting (§9) |
| Storage | SQLite bootstrap, versioned migrations, Phase 1 tables only (§8) |
| Security basics | Secret redaction in logs/errors/display, TLS to provider, restrictive file permissions (§10) |
| Measurements | Binary size, cold start, idle RSS recorded at phase end (§12) |

### 1.3 Scope out (explicit non-goals)

| Excluded | Lands in |
|---|---|
| Agent loop, planning, task classification (beyond fixed `analysis` phase attribution, §9) | Phase 2 |
| Tool calling execution, tool registry, policy gate, filesystem/shell tools — tool-call *types* exist for forward compatibility only (§6.3) | Phase 2 |
| Skills engine, skill discovery/routing/loading, any skill authoring (Rizky's own skills; see header) | Phase 3 (engine only) |
| Instruction-file loading (`instructions/*.md` are not read at runtime in Phase 1) | Phase 3 |
| Token Optimization Engine: context budgeting/compression, caching, model routing, budget **enforcement** (budget fields are parsed/displayed only, §9.5) | Phase 4 |
| `scan` / `audit` functionality, scope enforcement, approvals, findings, evidence store | Phases 2/5/8 |
| Session resume/export/delete, long-term memory, transcript persistence (§8.4) | Phase 6 |
| Additional providers (Anthropic, OpenRouter, Ollama) — config `kind` values reserved, rejected with a clear error if selected | Post-MVP / Phase 9 |
| TUI | Phase 9 |
| Multi-agent anything (`agent_id` defaults to `"main"` in records only) | Later |

Anything in the right-hand column appearing in a Phase 1 diff is scope creep
and grounds to reject the step (AGENTS.md: MVP/Later discipline).

### 1.4 Mapping to PRD §22 Phase 1 and requirement IDs

PRD §22 Phase 1 acceptance, verbatim intent: *"Streaming chat works; usage
reconciles with mock provider fields; secrets never logged; offline commands
work."* Deliverables: buildable workspace, config example, provider contract
tests with mock/recorded fixtures, idle/startup resource measurements.

| Requirement | Phase 1 coverage |
|---|---|
| FR-AGENT-2 (streaming + Ctrl-C) | Full for chat; "session state survives" = usage/session metadata persisted, partial response kept in the live REPL (§5.3) |
| FR-LLM-1 (provider abstraction, capability flags) | One OpenAI-compatible provider; flags per §6.1 |
| FR-LLM-2 (model tiers, override) | Tier config + `--model`/`--tier` override; no routing logic (Phase 4) |
| FR-LLM-3 (retry/backoff/`Retry-After`) | Full per §6.5 |
| FR-LLM-4 (timeouts, error taxonomy) | Full per §6.4–6.5 |
| FR-LLM-5 (usage capture, estimated flag) | Full per §9 |
| FR-LLM-6 (cost estimation, labeled) | Full per §9 |
| FR-TOK-5 (`rustysec usage`) | Full for Phase 1 data (§9.4) |
| FR-CLI-1 (commands, help, exit codes, `--json`) | Phase 1 subset (§5); `scan`/`audit`/`skills`/`session` are stubs |
| FR-CLI-2 (TOML config, precedence, env secrets) | Full per §7 |
| FR-CLI-3 (usage/budget visibility) | Usage line after each response; budget shown, not enforced |
| FR-SEC-3 / SEC-6 (redaction) | Logs, errors, `config show`, usage output (§10) |
| SEC-12 (supply chain) | Dependency policy §3.3; lockfile; no auto-download of anything |
| SEC-13 (provider data disclosure) | `config init`/README note that chat content goes to the configured provider |
| NFR-PERF-1/3 (footprint, instant offline commands) | Measured §12; offline commands need no network/key |
| NFR-REL-1 (typed failures, no retry storms) | §6.4–6.5 |
| NFR-SEC-1 (no raw shell path) | Trivially true: Phase 1 contains no process execution at all; keep it that way |
| NFR-SEC-2 (secrets never unredacted) | Redaction tests §11 |
| NFR-MAINT-1/2 (boundaries, stable Rust) | Crate layout §3; MSRV policy §2 |
| NFR-PORT-1 (Linux-first, no Kali assumptions) | XDG paths §7; no distro-specific code |
| NFR-OBS-1 (structured logging, redacted) | `tracing` per §2/§10; audit log deferred (no auditable actions exist yet) |
| NFR-COST-1 (usage reconciliation) | Contract tests §11 |
| AC-1, AC-8, AC-13, AC-15 (MVP acceptance) | Partial: the Phase 1 slice of each; full AC sign-off is MVP-level (§14) |

---

## 2. Pre-build decisions for Rizky

Recommended defaults are chosen so Phase 1 can start on approval of this plan;
only **Blocking** items need an explicit answer before step 1.1. Everything else
proceeds on the recommendation and can be revisited by decision record in
`docs/decisions/`.

| # | Decision | Recommended default | Blocks start? |
|---|---|---|---|
| D-1 | Default provider endpoint/model | **No vendor default.** Ship `base_url = "https://api.example.com/v1"` placeholder + placeholder tier model names (as in `config.example.toml`); Rizky sets his real endpoint/models in user config. Rationale: PRD is provider-neutral; a baked-in vendor contradicts §15.2 and ages badly. | No — but a real endpoint/model/key is needed for the manual smoke test in step 1.4 |
| D-2 | Model tier naming | `cheap` / `standard` / `strong`, `default_tier = "standard"` (config example, PRD §11.6). | No |
| D-3 | Config/data paths | XDG: config `~/.config/rustysec/config.toml`, data `~/.local/share/rustysec/` (DB `rustysec.db`), honoring `XDG_CONFIG_HOME`/`XDG_DATA_HOME`; project config `.rustysec/config.toml` in cwd only, opt-in (§7). | No |
| D-4 | SQLite access: rusqlite vs SQLx (PRD §15.4 open decision) | **rusqlite.** Phase 1 DB work is tiny, synchronous, single-user, low-concurrency; rusqlite avoids SQLx's async runtime coupling and compile-time query machinery. Wrap it behind the `rustysec-storage` API so a later swap touches one crate. Revisit only if Phase 6 proves async DB access necessary. | **Yes** — determines step 1.1 dependencies |
| D-5 | License | **MIT OR Apache-2.0** (Rust ecosystem norm; maximizes reuse for an open-source security tool). | No for local build; **yes before any public release** |
| D-6 | Rust edition / MSRV policy | Stable Rust only (NFR-MAINT-2). Set `rust-version` in workspace `Cargo.toml` to the oldest stable verified at build time; use the newest edition that MSRV fully supports (verify at step 1.1; do not assume). CI-less local checks run on Rizky's toolchain. | No |
| D-7 | Repo layout | Cargo workspace per §3 (subset of PRD §28). PRD + supporting docs copied to `docs/prd/` and repo paths per supporting-docs README at step 1.1. | No |
| D-8 | Binary name | `rustysec` (PRD §19). Crate names `rustysec-*`. | No |
| D-9 | Logging format | `tracing` text format to **stderr**, level `info` default (`--verbose`/`--quiet`, `RUSTYSEC_LOG`); `format = "json"` available in config. Stdout reserved for chat output and machine-readable output. | No |
| D-10 | TLS backend for Reqwest | Prefer **rustls** (no system OpenSSL dependency; predictable on Kali/Debian/Ubuntu/headless). Verify current Reqwest feature names/defaults at step 1.3 before committing. | No |
| D-11 | ID generation | ULID-style prefixed IDs (`sess_…`, `task_…`, `usage_…`) per usage schema patterns. One small crate or a local implementation — justify at step 1.5; do not pull a UUID+ULID pair. | No |
| D-12 | Stub behavior for `scan`/`audit`/`skills`/`session` | Present in `--help`, marked "planned (Phase N)"; invoking one prints that message to stderr and exits `2` (§5.4). No silent no-ops, no fake functionality. | No |
| D-13 | `max_retries` semantics | Config example says `max_retries = 3`: interpret as **3 retries after the first attempt** (4 attempts max) for transient pre-token failures (§6.5). | No |
| D-14 | Transcript persistence | **None in Phase 1.** Only session/task metadata + usage rows (§8.4). Prompts/responses are never written to disk. | No |

If Rizky disagrees with any default, the change is recorded before the step
that depends on it; D-4 is the only one needed before step 1.1.

---

## 3. Workspace, crates, and dependencies

### 3.1 Crates created in Phase 1

Subset of PRD §28, dependency direction acyclic, policy/provider separation
preserved from day one:

```text
crates/
  rustysec-core/       # shared types: config model, IDs, errors, usage/pricing
                       # types, redaction. No I/O beyond pure functions.
  rustysec-token/      # Phase 1 slice only: pricing math, usage-record
                       # construction, estimation fallback. NOT the Token
                       # Optimization Engine (Phase 4 grows this crate).
  rustysec-providers/  # LlmProvider trait, internal request/response types,
                       # OpenAI-compatible adapter, error taxonomy, retries.
  rustysec-storage/    # SQLite bootstrap, migrations, session/task/usage
                       # repositories. Only crate that knows SQL.
  rustysec-cli/        # binary `rustysec`: Clap parsing, REPL, rendering,
                       # exit codes. anyhow allowed here only.
```

Direction: `cli → (providers, storage, token) → core`; `providers` and
`storage` never depend on each other or on `cli`. Config *model* lives in
`core`; config *loading* (files/env/merge) lives in `cli` initially and moves
only if a second consumer appears.

Deferred crates — **do not create, not even empty**: `rustysec-agent`,
`rustysec-context`, `rustysec-skills`, `rustysec-tools`, `rustysec-report`
(Phases 2/3/8), `rustysec-tui` (Phase 9). Empty crates are scope creep with a
compile cost.

Repo-level files created in step 1.1: workspace `Cargo.toml`, `Cargo.lock`,
`README.md` (build/run/configure, provider-data disclosure), `LICENSE`
(per D-5), `AGENTS.md` and `docs/prd/RustySec-PRD.md` copied from the
supporting set, `examples/config.toml` from `config.example.toml`,
`schemas/usage-record.schema.json` copied for contract tests, `.gitignore`
(`target/`, `.rustysec/`, `*.db*`, local config). `instructions/` and
`skills/` directories are **not** created in Phase 1 (nothing reads them;
Rizky's skills arrive with Phase 3 integration).

### 3.2 Dependencies (purpose; versions pinned/verified at build time)

No version numbers are asserted here. At step 1.1/1.3 the implementer checks
crates.io/docs.rs for current stable versions, records what was pinned and
verified in the step deliverable, and commits `Cargo.lock` (PRD §15.4,
AGENTS.md dependency discipline).

| Dependency | Crate(s) | Purpose | Notes / alternatives |
|---|---|---|---|
| `tokio` | cli, providers | Async runtime for streaming HTTP + Ctrl-C | Minimal features (`rt-multi-thread` or current-thread — decide by measurement, `macros`, `signal`, `time`); no `full` |
| `reqwest` | providers | HTTPS client, streaming response body | rustls per D-10; default features off, enable only needed (json, stream, rustls). Alternative `ureq` rejected: blocking conflicts with streaming/cancellation (PRD §15.4) |
| `serde`, `serde_json` | core, providers, cli | Config/provider/JSON contracts | Derive only where used |
| `toml` | cli (config load) | TOML parsing into core config model | Verify current crate/API shape at build time |
| `clap` | cli | CLI parsing/help | Derive API; `cargo` feature off unless needed |
| `rusqlite` | storage | Embedded SQLite (D-4) | Decide `bundled` vs system SQLite at step 1.5: bundled = reproducible, bigger binary; system = distro variance. Record choice + binary-size impact (§12) |
| `tracing`, `tracing-subscriber` | cli (+ core spans) | Structured logging to stderr | Env-filter feature; JSON format feature only if D-9 json kept |
| `thiserror` | core, providers, storage | Typed error taxonomy | AGENTS.md convention |
| `anyhow` | cli only | Binary-boundary error context | Never in library crates |
| ULID *or* UUID crate | core | Prefixed opaque IDs (D-11) | Exactly one; or hand-rolled ULID if justification fails |
| Time handling | core/storage | UTC timestamps (storage), local display | Prefer `std::time` + minimal formatting; add `time`/`chrono` only with justification (display formatting, `--since` parsing) |
| Stream utilities | providers | Polling response byte stream | Prefer reqwest/tokio primitives; add `futures-util`/`tokio-stream` only if the trait shape (§6.2) requires it, minimal features |
| Jitter source | providers | Retry backoff jitter | Derive from system time/sub-second nanos; add `rand` only if that proves inadequate |

Dev-dependencies (evaluate at the step that needs them; each still needs the
one-line justification): `tempfile` (config/DB tests), a snapshot approach for
CLI help/output (golden files with plain assertions preferred over adding
`insta`), and **no mock-HTTP framework by default** — provider tests use a
local `tokio` TCP listener serving recorded fixture bytes (§11), which keeps
the supply-chain surface smaller and tests real HTTP parsing.

Explicitly **not** in Phase 1: `pulldown-cmark` (Phase 3), `ratatui`
(Phase 9), `tree-sitter`, `git2`, SQLx (D-4), any tokenizer crate (estimation
is a documented heuristic, §9.3), any shell/process crate.

### 3.3 Dependency-bloat guardrails

1. Every new dependency: one-line justification in the step deliverable
   (purpose, why not std/existing deps, phase) per AGENTS.md.
2. Default features off unless justified; record enabled features.
3. `cargo tree` reviewed per step; duplicate major versions of the same crate
   explained or eliminated.
4. `Cargo.lock` committed; a `cargo audit`-style vulnerability check run
   locally at phase end (tool choice at build time, PRD §15.4).
5. Binary size recorded per step from 1.4 onward (§12); unexplained growth
   blocks the step.
6. No dependency whose only consumer is a later phase.

---

## 4. Work breakdown

Eight sequenced steps, each sized for one coding-agent session and ending in a
commit boundary. A step is done only when its acceptance check passes — not
when it compiles (AGENTS.md). Every step runs the local checks:
`cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`,
`cargo test --workspace` (offline, no API key). No CI is assumed in Phase 1;
if Rizky later wants CI, these exact commands are the pipeline.

### Step 1.1 — Workspace skeleton and local checks (S)

- **Objective:** Empty-but-real workspace that builds, lints, and tests clean.
- **Tasks:** Create workspace + five crates (§3.1) with `lib.rs`/`main.rs`
  stubs that do nothing but compile; workspace metadata (edition, `rust-version`
  per D-6, license, shared dependency versions in `[workspace.dependencies]`);
  repo files listed in §3.1; `rustysec --version` and `--help` skeleton via
  Clap; README with build/check commands; record verified toolchain + initial
  dependency versions in `docs/decisions/`.
- **Deliverables:** Buildable workspace, `Cargo.lock`, README, decision record.
- **Depends on:** Plan approval + D-4. Nothing else.
- **Tests:** `cargo test` runs (zero/few tests is fine); `--help`/`--version`
  golden output.
- **Acceptance:** Clean clone → three check commands pass; binary runs
  `--version` offline.
- **Commit:** `phase1: workspace skeleton and local checks`

### Step 1.2 — Configuration system (M)

- **Objective:** Effective config from defaults → user → project → env → flags,
  validated, inspectable, secrets masked (§7).
- **Tasks:** Core config model mirroring `config.example.toml` sections
  (provider, models+pricing, agent, budgets, context, paths, tools, cache,
  storage, security, logging, reporting — later-phase fields parsed/validated
  but inert and labeled as such); TOML loading + merge; env overrides; unknown-key
  warnings; validation with actionable errors; `config show|path|validate|init`
  (§5, §7); XDG path resolution (D-3) implemented with `std::env` (no
  `directories` crate unless justified).
- **Deliverables:** Config module + commands; `examples/config.toml` proven to
  load via test.
- **Depends on:** 1.1.
- **Tests:** Precedence matrix, unknown keys, invalid values, secret masking,
  `init` no-overwrite, example config round-trip (§11).
- **Acceptance:** `config validate` on the example passes offline with no API
  key; `config show` never prints a secret value (fixture key in env).
- **Commit:** `phase1: configuration loading, validation, config commands`

### Step 1.3 — Provider abstraction and OpenAI-compatible client (L)

- **Objective:** The §6 contract implemented and contract-tested against a mock.
- **Tasks:** Internal types + `LlmProvider` trait + capability flags (§6.1–6.2);
  OpenAI-compatible adapter: request mapping, bearer auth from env-named
  variable, SSE streaming parser, non-streaming completion, usage extraction
  incl. cached-token variants, error taxonomy, timeouts, retry policy (§6.4–6.5);
  redaction of provider error bodies before they reach logs/UI.
- **Deliverables:** `rustysec-providers` crate; recorded fixtures under
  `tests/fixtures/provider/` (synthetic, fictional models).
- **Depends on:** 1.2 (provider config, timeouts, retries come from config).
- **Tests:** Contract suite §11 — streaming chunk splits, `[DONE]`, usage
  present/absent, cached tokens, 401/429+`Retry-After`/500/malformed/timeout,
  retry counts, no retry after first token.
- **Acceptance:** All contract tests pass offline; no test touches the network
  beyond loopback mock.
- **Commit:** `phase1: provider abstraction and OpenAI-compatible adapter`

### Step 1.4 — Streaming chat CLI (M)

- **Objective:** `rustysec` / `rustysec chat` end-to-end against the provider (§5).
- **Tasks:** Interactive REPL (history in memory only), one-shot prompt,
  piped-stdin mode; token-by-token rendering to stdout; Ctrl-C semantics
  (§5.3); local REPL commands (`/help`, `/exit`, `/model`, `/usage` — no LLM
  calls); status line (provider/model/tier/mode); clear errors for missing
  key/config (exit codes §5.5); usage line after each response (values from
  provider response; persistence lands in 1.5).
- **Deliverables:** Working chat; README usage section.
- **Depends on:** 1.3.
- **Tests:** CLI tests with mock provider (one-shot, pipe, JSON mode, exit
  codes); cancellation test (mock slow stream + SIGINT).
- **Acceptance:** Manual smoke test by Rizky against his real endpoint
  (D-1) streams a response; Ctrl-C cancels cleanly; mock-based tests pass.
- **Commit:** `phase1: streaming chat CLI with cancellation`

### Step 1.5 — Usage accounting and SQLite storage (M)

- **Objective:** Every API call leaves a schema-compliant usage record (§8–§9).
- **Tasks:** `rustysec-storage`: DB bootstrap, permissions, migrations (§8);
  session/task metadata rows; `rustysec-token`: pricing math, cached-token
  cost, estimation fallback, usage-record construction validated against
  `schemas/usage-record.schema.json`; wire chat to persist one record per
  call/attempt-with-usage (§9.2); ID generation (D-11).
- **Deliverables:** Storage + token crates; migration 0001; accounting tests.
- **Depends on:** 1.4 (real call path to instrument); schema from supporting docs.
- **Tests:** Pricing matrix (incl. cached multiplier, zero pricing, unknown
  model), estimation flagging, migration from empty + re-run idempotence,
  record↔schema validation, DB file permissions.
- **Acceptance:** Mock chat session produces usage rows that reconcile exactly
  with fixture usage fields (NFR-COST-1); no prompt/response text in DB
  (asserted by test).
- **Commit:** `phase1: SQLite storage and token/cost accounting`

### Step 1.6 — `usage` command and reporting (S)

- **Objective:** Offline usage reporting per §9.4.
- **Tasks:** `rustysec usage [--session <id>] [--since <date>] [--json]`;
  aggregation by session/day/model/tier/phase; human table + JSON output;
  empty-DB behavior; budget display (recorded spend vs configured budgets,
  display only §9.5).
- **Deliverables:** `usage` command; golden-output tests.
- **Depends on:** 1.5.
- **Tests:** Seeded-DB aggregation fixtures, `--json` shape, `--since` parsing,
  works with no config key/network.
- **Acceptance:** Totals match hand-computed fixture sums; AC-15 slice passes
  (offline, no key).
- **Commit:** `phase1: usage reporting command`

### Step 1.7 — Hardening: redaction, errors, timeouts/retries (M)

- **Objective:** Close the §10 security checklist with tests, not intentions.
- **Tasks:** Redaction module in `core` (API-key/bearer/password/private-key
  patterns) applied to logs, errors, `config show`, provider error bodies;
  secret-like keys in config files warned + masked; error-message audit (no
  key material, no full Authorization header, bounded provider body excerpts);
  timeout/retry edge cases (first-token vs total, `Retry-After` cap, retry
  disclosure in usage line); stub commands (§5.4); `--help` text final pass
  incl. exit-code documentation.
- **Deliverables:** Redaction corpus tests; hardened error paths.
- **Depends on:** 1.4–1.6 (all surfaces exist).
- **Tests:** Synthetic-secret corpus across every output surface; grep-style
  test that fixtures contain no real-looking keys beyond synthetic patterns.
- **Acceptance:** §10 checklist fully checked with test references (AC-13 slice).
- **Commit:** `phase1: redaction, error hardening, command stubs`

### Step 1.8 — Measurements and phase documentation (S)

- **Objective:** Phase 1 deliverable evidence per PRD §22/Appendix A.
- **Tasks:** Measure binary size, cold start, idle RSS (§12) and record method
  + environment in `docs/benchmark/phase-1-measurements.md`; dependency audit
  run; `cargo tree` review; README/config docs final pass; decision records
  for anything that diverged; §14 checklist walked and signed off.
- **Deliverables:** Measurements doc; completed §14 checklist.
- **Depends on:** 1.7.
- **Tests:** Full local check suite from clean build.
- **Acceptance:** §14 all boxes checked or explicitly waived by Rizky.
- **Commit:** `phase1: measurements, docs, acceptance sign-off`

---

## 5. CLI surface (Phase 1 exactly)

Binary `rustysec` (D-8). Global flags accepted in Phase 1: `--config <path>`,
`--model <name>`, `--tier <cheap|standard|strong>`, `--mode
<learn|lab|bug-bounty|audit>`, `--autonomy <manual|assisted|autonomous>`,
`--json`, `--verbose`, `--quiet`, `--help`, `--version`.

Reserved PRD §19 flags `--budget-tokens`, `--scope`, `--no-cache` are **not**
silently ignored: passing one exits `2` with "not available in Phase 1
(budgets: Phase 4; scope: Phase 2)"-style guidance. `--mode`/`--autonomy` are
parsed, validated, stored on the session row, and shown in the status line,
but in Phase 1 every mode is plain chat with no tools — selecting a non-Learn
mode prints a one-line stderr notice saying mode-specific behavior arrives in
later phases. No flag may imply protection that does not exist yet.

### 5.1 Commands

| Command | Phase 1 behavior | LLM? |
|---|---|---|
| `rustysec` | Interactive chat (REPL), status line: provider host, model, tier, mode, session id | Per message |
| `rustysec chat [prompt]` | With prompt: one-shot. Without: REPL. Piped stdin: one-shot from stdin (§5.2) | Yes |
| `rustysec config show` | Effective config with per-value source, secrets masked (§7) | No |
| `rustysec config path` | Prints resolved config + data paths | No |
| `rustysec config validate` | Errors + unknown-key warnings; exit `2` on error | No |
| `rustysec config init` | Scaffolds example config; refuses overwrite; `0600` | No |
| `rustysec usage [--session <id>] [--since <date>] [--json]` | §9.4 reporting | No |
| `rustysec scan\|audit\|skills\|session …` | Stub per §5.4 | No |

### 5.2 Streaming UX and non-interactive behavior

- Assistant tokens stream to **stdout** as they arrive; status, usage line,
  warnings, and errors go to **stderr**, so `rustysec chat "…" > out.txt`
  captures only the answer. In a TTY, a minimal spinner may show before the
  first token; it must disappear on first token and never appear when stdout
  is not a TTY.
- One-shot: `rustysec chat "<prompt>"` sends one message, streams the reply,
  prints the usage line to stderr, exits `0`.
- Pipe: `echo "<prompt>" | rustysec chat` (stdin not a TTY, no prompt arg)
  reads stdin fully as the prompt. Prompt arg + piped stdin together is a
  usage error (exit `2`) rather than a guess.
- `--json` (one-shot/pipe only): stdout is a single JSON object
  `{response, usage: <usage-record>, session_id}` emitted after completion
  (streaming still happens internally; partial JSON is never emitted).
  `--json` in REPL mode is a usage error.
- REPL local commands (never sent to the LLM, no usage record): `/help`,
  `/exit` (also EOF/Ctrl-D), `/model [name]` (show/switch model for subsequent
  messages), `/usage` (session totals so far). Conversation history is held
  in memory and resent per provider semantics; Phase 1 does no compression —
  long REPL sessions cost what they cost, and the usage line makes that
  visible. (Context management is Phase 4; this is the honest baseline.)
- No approval prompts exist in Phase 1 because no tool actions exist.

### 5.3 Cancellation

- First Ctrl-C during streaming: cancel the HTTP request, keep the partial
  response on screen and in REPL history (marked interrupted), persist a
  usage record for the attempt (§9.2), return to the REPL prompt (interactive)
  or exit `130` (one-shot/pipe).
- Ctrl-C at the REPL prompt: exits `130`. A second Ctrl-C during cancellation
  cleanup force-exits `130`.
- Cancellation never leaves a half-written DB row: usage persistence is a
  single transaction after the stream ends or is cancelled.

### 5.4 Stub commands

`scan`, `audit`, `skills`, `session` appear in `--help` annotated with their
planned phase (scan/audit: Phases 2/5; skills: Phase 3; session: Phase 6).
Invoking any of them prints `rustysec <cmd>: not implemented yet (planned:
Phase N). Phase 1 provides chat, config, and usage.` to stderr and exits `2`.
Stubs make no network calls, create no files, and accept no arguments silently
(extra args still produce the stub message, not a parse error stack).

### 5.5 Token/cost display and exit codes

After every response, one stderr line (suppressed by `--quiet`, included in
`--json` as the usage record):

```text
[tokens in=1834 out=412 cached=1200 · est. cost $0.0041 · model=<name> tier=standard · session total in=… out=… est. $…]
```

Estimated counts are marked `~` and `estimated` (FR-LLM-5); cost is always
labeled estimated, or `cost n/a (pricing not configured)` when pricing is
zero/unknown (§9.3). Retries that occurred are disclosed (`retries=2`).

Exit codes (PRD §19 subset): `0` success · `1` general error · `2`
usage/config error (incl. stubs, reserved flags) · `5` provider error ·
`130` user interrupt. Codes `3` (policy/scope), `4` (budget), `6` (tool) are
documented in `--help` as reserved for later phases and are never emitted in
Phase 1.

---

## 6. Provider contract

### 6.1 Capability flags

Per PRD §15.1, resolved per provider+model, defaulting conservatively and
overridable in config only where noted:

```text
ProviderCapabilities {
  streaming: bool,               // Phase 1 adapter: true; chat falls back to
                                 // non-streaming completion if false
  tool_calling: bool,            // recorded, unused in Phase 1 (§6.3)
  reports_cached_tokens: bool,   // set from observed usage fields; never assumed
  supports_prompt_caching: bool, // recorded for Phase 4; no cache directives sent
  json_mode: bool,               // recorded; unused in Phase 1
  max_context_tokens: Option<u64>,
}
```

Capabilities are data, not behavior switches scattered through the CLI: the
adapter consults them, the CLI does not. Unknown model ⇒ all optional flags
false/`None` (fail-closed), streaming attempted with non-streaming fallback on
a typed `StreamingUnsupported` outcome.

### 6.2 Internal types and trait shape

Provider-neutral types in `rustysec-providers` (pseudocode shapes, PRD §15.1):
`CompletionRequest { model, messages: Vec<Message{role, content}>, tools:
Vec<ToolSchema> (always empty in Phase 1), temperature: Option<f32>,
max_output_tokens: Option<u32> }`, `CompletionResponse { content, finish_reason,
tool_calls: Vec<ToolCallProposal>, usage: Option<ProviderUsage> }`,
`ProviderUsage { input_tokens, output_tokens, cached_tokens: Option<u64> }`,
stream events `Delta(text) | Usage(ProviderUsage) | Finished(finish_reason)`.
The trait offers `complete()` and `stream()`; the exact async-trait mechanism
(native `async fn` in trait vs boxed futures) is chosen at step 1.3 for
object-safety with minimal dependencies and recorded in a decision note.
No provider-specific field names leak above the adapter (NFR-MAINT-1).

### 6.3 OpenAI-compatible mapping; tool fields present-but-unused

- `POST {base_url}/chat/completions`, `Authorization: Bearer <key from env>`,
  JSON body: `model`, `messages[]` (`role`/`content`), `stream: true` for
  streaming, plus `stream_options: {include_usage: true}` **only** when the
  capability/config says the endpoint supports it — verify against the
  configured provider's official docs at step 1.3; many compatible endpoints
  differ here, which is exactly what capability flags are for.
- SSE parsing: `data:` lines, `[DONE]` terminator, `choices[].delta.content`
  concatenation, `finish_reason` capture, final-chunk `usage` extraction.
  Parser must tolerate chunk boundaries anywhere (including inside multi-byte
  UTF-8 and inside a `data:` line), keep-alive comments, and empty deltas.
- Tool calling forward compatibility: internal `ToolSchema`/`ToolCallProposal`
  types exist; the adapter serializes `tools` only when non-empty (never in
  Phase 1) and parses `tool_calls` in responses into proposals. If a model
  returns tool calls despite none being offered, chat surfaces a typed
  warning, executes nothing, and ends the turn — Phase 2 gives proposals a
  policy gate; Phase 1 must not improvise one.
- Usage field variants: accept `usage.prompt_tokens/completion_tokens` and
  cached counts from `usage.prompt_tokens_details.cached_tokens` (and
  documented equivalents) tolerantly; absent usage ⇒ estimation path (§9.3),
  never fabricated "reported" numbers.

### 6.4 Error taxonomy

Typed `ProviderError` (FR-LLM-4), each variant carrying a redacted, bounded
provider message excerpt:

| Variant | Trigger | Retry? | Exit |
|---|---|---|---|
| `Auth` | 401/403 | Never | 5 |
| `RateLimited { retry_after }` | 429 | Yes (§6.5) | 5 if exhausted |
| `ContextTooLarge` | 400 with context-length semantics (matched conservatively; other 400s ⇒ `InvalidRequest`) | Never | 5 |
| `InvalidRequest` | Other 400/404/422 (bad model, bad params) | Never | 5 |
| `ProviderDown` | 5xx | Yes | 5 if exhausted |
| `Network` | DNS/connect/TLS/reset before response | Yes (pre-token only) | 5 if exhausted |
| `Timeout { stage }` | connect / first-token / total (§6.5) | Connect stage only | 5 |
| `MalformedResponse` | Unparseable JSON/SSE, missing choices | Never | 5 |
| `StreamingUnsupported` | Endpoint rejects streaming | Fallback to `complete()` once, disclosed | — |
| `Cancelled` | Ctrl-C (§5.3) | Never | 130 |

Error display: variant-appropriate actionable text (e.g. Auth ⇒ check the env
var named by `api_key_env`, never its value), HTTP status, provider excerpt
redacted + truncated. Stack traces are `--verbose`-only.

### 6.5 Retries and timeouts

Defaults from `config.example.toml`: `connect_timeout_seconds = 10`,
`first_token_timeout_seconds = 60`, `request_timeout_seconds = 300`,
`max_retries = 3` (D-13: retries after first attempt).

- Retry only transient failures **before the first streamed token**:
  `RateLimited`, `ProviderDown`, `Network`, connect-stage `Timeout`.
  After partial output, never auto-retry (would duplicate content and cost);
  surface the error with the partial response preserved.
- Backoff: exponential with jitter, base ~500 ms doubling, capped ~30 s;
  `Retry-After` honored when present, capped at 120 s (beyond that, fail with
  the wait disclosed rather than sleeping silently).
- Each attempt is logged (`tracing`, redacted) and counted; retry count is
  disclosed in the usage line; attempts that return usage get their own
  usage record (§9.2).
- Timeouts are per-attempt for connect/first-token and per-request total;
  config validation rejects zero/negative and `first_token > request`.

---

## 7. Configuration system

### 7.1 Precedence and sources

Highest first (PRD §20): **CLI flags → environment → project config →
user config → built-in defaults.**

- User config: `$XDG_CONFIG_HOME/rustysec/config.toml`, default
  `~/.config/rustysec/config.toml` (D-3).
- Project config: `./.rustysec/config.toml` in the current directory only —
  no parent-directory traversal (a cloned repo must not silently reconfigure
  RustySec from a parent folder), loaded only if the file exists, and its use
  is announced on stderr at `info` level. `--config <path>` replaces both
  file sources.
- Environment overrides (non-secret only): `RUSTYSEC_BASE_URL`,
  `RUSTYSEC_MODEL` (sets standard tier + default), `RUSTYSEC_MODE`,
  `RUSTYSEC_AUTONOMY`, `RUSTYSEC_LOG`, `RUSTYSEC_DATA_DIR`. The API key itself
  comes from the variable named by `provider.api_key_env`
  (default `RUSTYSEC_API_KEY`).
- `config show` prints every effective value with its source
  (`default|user|project|env|flag`), so precedence is inspectable, not folklore.

### 7.2 Secrets

- Keys only via environment (OS secret store integration is Later). Config
  files must not contain keys: a literal `api_key` (or secret-like key:
  `*key*`, `*token*`, `*secret*`, `*password*` with a non-empty string value,
  excluding `api_key_env`) is a **validation error** in `config validate` and
  a loud warning + masking in `config show`; the value is never echoed.
- Missing key: `chat` fails before any network call with exit `2`, naming the
  env var to set. Offline commands (`config`, `usage`) never require a key
  (AC-15).
- `config init` writes the example (placeholders only) with `0600`
  permissions and refuses to overwrite.

### 7.3 Validation

- Unknown keys: warning, listed by `config validate` (PRD §20) — not silently
  ignored, not fatal (forward compatibility with later-phase fields).
- Errors (exit `2`, file + key + expected shape in the message): wrong types,
  invalid enum values (`kind`, `mode`, `autonomy`, `default_tier`, log
  level/format), non-HTTPS `base_url` (plain HTTP allowed only for
  `localhost`/`127.0.0.1` endpoints, with a warning — local compatible
  servers are a legitimate dev setup), negative/zero timeouts and budgets,
  `first_token_timeout > request_timeout`, pricing < 0,
  `cached_input_multiplier` outside `0.0..=1.0`, `soft_warning_fraction`
  outside `0.0..=1.0`, `provider.kind` other than `openai-compatible`
  ("reserved for a later phase" message).
- Later-phase sections (`[tools]`, `[cache]`, `[context]`, `[reporting]`,
  agent loop caps) are parsed and range-validated so config files don't change
  shape across phases, but Phase 1 behavior ignores them; `config show` marks
  them `(inert in Phase 1)`.
- Alignment: `examples/config.toml` in the repo is byte-identical to the
  supporting-docs `config.example.toml` at Phase 1 start; any drift during
  the phase updates both the example and this plan's assumptions.

---

## 8. Storage plan

### 8.1 Bootstrap

- DB path: `$XDG_DATA_HOME/rustysec/rustysec.db`, default
  `~/.local/share/rustysec/rustysec.db`; `storage.data_dir` / `RUSTYSEC_DATA_DIR`
  override. Directories created `0700`, DB file `0600` (Unix; PRD §17.1).
- Opened lazily: `config` commands never create the DB; `chat` and `usage`
  create/migrate on first use. `usage` on a nonexistent DB reports "no usage
  recorded yet" and exits `0` (creating an empty DB is acceptable; crashing
  is not).
- Pragmas: `foreign_keys = ON`, `busy_timeout` set (single-user CLI, but a
  second `rustysec` process must error cleanly, not corrupt), journal mode
  decided at step 1.5 (`WAL` vs `DELETE` — record the choice; WAL sidecar
  files inherit the directory's `0700`).
- rusqlite is synchronous (D-4): storage calls are short; if any call risks
  blocking the async runtime measurably, wrap in `tokio::task::spawn_blocking`
  behind the storage API rather than leaking that decision upward.
- Corrupt/unreadable DB: typed error with path and recovery guidance; never
  auto-delete or auto-recreate over existing data.

### 8.2 Migrations

Versioned, forward-only (PRD §17.2): a `schema_migrations(version, applied_at)`
table; migration `0001` creates the Phase 1 schema. Each migration runs in a
transaction; before applying a migration to an existing DB, copy the file to
`rustysec.db.bak-<version>` (same permissions). Migration tests: empty→current,
re-run no-op, and (from Phase 6 onward) old-fixture→current. Downgrades are
unsupported and detected with a clear error (DB newer than binary).

### 8.3 Phase 1 tables only

```text
sessions(id TEXT PK, created_at TEXT, updated_at TEXT, mode TEXT,
         autonomy TEXT, status TEXT)            -- status: active|closed|interrupted
tasks(id TEXT PK, session_id TEXT FK, created_at TEXT, status TEXT,
      termination_reason TEXT NULL)             -- one task per chat invocation;
                                                -- REPL messages share the task
usage_records(id TEXT PK, session_id TEXT FK, task_id TEXT FK,
              provider TEXT, model TEXT, tier TEXT, phase TEXT,
              input_tokens INTEGER, output_tokens INTEGER,
              cached_tokens INTEGER, estimated_cost_usd REAL,
              estimated INTEGER, api_calls INTEGER, latency_ms INTEGER NULL,
              routing_reason TEXT NULL, created_at TEXT)
  indexes: (session_id), (created_at), (model)
schema_migrations(version INTEGER PK, applied_at TEXT)
```

Column set mirrors `schemas/usage-record.schema.json` (`schema_version` is
implied by migration version; JSON export stamps `"usage-record/v1"`).
IDs are prefixed ULID-class strings (D-11); timestamps UTC RFC 3339 in
storage, local time in display (PRD §17.2).

### 8.4 Explicitly deferred to Phase 6 (or later)

No tables for findings, evidence, cache, approvals, audit events, scopes, or
tool executions. **No prompt/response/transcript content is stored** (D-14):
sessions are metadata shells that usage hangs off. Session list/show/resume/
delete/export commands are stubs (§5.4). Retention settings in config
(`evidence_retention_days` etc.) are inert in Phase 1. This keeps Phase 1's
privacy surface minimal and leaves Phase 6 a clean schema to extend.

---

## 9. Token and cost accounting

### 9.1 Pricing

From `[models.pricing]` (USD per 1M tokens, user-maintained, estimates only —
PRD assumption A-8): per-tier input/output prices plus
`cached_input_multiplier`. Cost for one call, assuming provider
`input_tokens` includes cached input (the common OpenAI-compatible semantic;
verified per provider at step 1.3 and recorded):

```text
uncached_input = max(input_tokens - cached_tokens, 0)
cost = (uncached_input * input_price
        + cached_tokens * input_price * cached_input_multiplier
        + output_tokens * output_price) / 1_000_000
```

If `cached_tokens > input_tokens` (provider semantic mismatch), clamp, log a
warning, and flag the record's `routing_reason`-adjacent diagnostics in logs —
never emit a negative or silently wrong cost. Pricing is keyed by **tier**,
not model name: `--model` overrides keep the selected tier's pricing and the
usage line says so.

### 9.2 What gets recorded

One usage record per API attempt that produced usage data (schema decision:
retries are separate records so retry cost stays visible):

- Completed call with provider usage: recorded as reported, `estimated=false`.
- Completed call without usage fields: recorded with local estimates (§9.3),
  `estimated=true`.
- Cancelled/partial stream: recorded with provider usage if the final chunk
  arrived, else estimated input (full prompt) + estimated output (partial
  text), `estimated=true`, task `termination_reason = interrupted`.
- Failed attempt with no usage (auth, network, 5xx before response): **no**
  usage record (the schema has no status field and zero-token records would
  pollute aggregates); the attempt is in the log and the retry count is
  disclosed in the usage line. If a provider ever returns usage on an error
  response, record it — billing truth beats tidiness.
- Deterministic/local actions (REPL commands, `config`, `usage`) create no
  records. Phase attribution is always `analysis` in Phase 1 (chat is
  analysis; classification/compression charging rules apply from Phase 2/4).
  `agent_id` is `"main"`, `routing_reason` records tier source
  (`default-tier`, `flag:--tier`, `flag:--model`, `env:RUSTYSEC_MODEL`).

### 9.3 Estimation and unknown models

Estimation fallback is a documented heuristic (e.g. ~4 chars/token over the
serialized messages, calibrated in Phase 4's benchmark — not before), always
flagged `estimated=true` and displayed with `~`. No tokenizer dependency in
Phase 1 (§3.2). Unknown/unpriced model (tier pricing all `0.0`, the shipped
default): tokens are tracked normally, `estimated_cost_usd = 0.0`, and every
display says `cost n/a (pricing not configured)` instead of a misleading
`$0.0000`. Provider billing remains authoritative; all cost output is labeled
estimated (FR-LLM-6).

### 9.4 `rustysec usage` reporting

- Default: totals + breakdowns by model/tier and by day (local dates),
  columns: calls, input, output, cached, estimated cost; estimated records
  counted and footnoted (`includes N estimated records`).
- `--session <id>`: that session only. `--since <YYYY-MM-DD>`: from that local
  date. Combinable.
- `--json`: object with `totals`, `by_model`, `by_day` aggregates plus
  `records` array whose items validate against
  `schemas/usage-record.schema.json` (contract-tested).
- Runs fully offline, no API key, against possibly-empty DB (§8.1).

### 9.5 Budgets: present, not enforced

`[budgets]` values are parsed/validated (§7.3) and `usage`/status display may
show recorded session spend against `session_tokens`. **No warning thresholds,
no hard stops, no exit code 4 in Phase 1** — enforcement is Phase 4
(FR-TOK-2) with the Token Optimization Engine. Displaying a budget as if it
protected the user before it does would be a false safety claim.

---

## 10. Security checklist (Phase 1)

Each item lands with a test or an explicit inspection note in step 1.7:

- [ ] API key read only from the env var named by `api_key_env`; never from
      config files (§7.2), never written anywhere by RustySec.
- [ ] Secrets never logged: `tracing` output, error messages, `config show`,
      usage output, and panic messages pass redaction (SEC-6/NFR-SEC-2);
      `Authorization` header is never logged at any level, including `trace`.
- [ ] Provider error bodies are redacted and truncated before display/logging
      (a provider echoing the key back must not leak it).
- [ ] Redaction patterns cover common key/token/password/private-key shapes;
      synthetic corpus tests; redaction cannot be disabled by config
      (`security.redact_secrets` is accepted for shape compatibility but
      `false` is a validation error in Phase 1 — there is no legitimate
      Phase 1 reason to turn it off).
- [ ] TLS verified by default; no `--insecure` flag exists. Non-HTTPS base
      URL rejected except loopback-with-warning (§7.3).
- [ ] No raw shell, no process execution, no filesystem tools: Phase 1 code
      contains no `Command` execution path at all (NFR-SEC-1 by construction).
- [ ] Network egress only to the configured provider `base_url`; redirects to
      a different origin are not followed silently (cap redirect count,
      re-validate scheme/host, or disable redirects — decide at step 1.3 and
      test it).
- [ ] Config/data directories `0700`, config/DB/backup files `0600` (§7–§8).
- [ ] No prompt/response content persisted (§8.4); usage records contain no
      prompt text (`routing_reason` is short and content-free per schema).
- [ ] Fixtures use fictional models/hosts and synthetic secrets only
      (AGENTS.md); no real keys/targets in repo, tests, or logs.
- [ ] Provider-data disclosure present in README + `config init` output
      (SEC-13): chat content is sent to the configured provider.
- [ ] Dependency surface per §3.3; lockfile committed; audit check run.

Out of scope here (later phases, must not be claimed): scope enforcement,
approvals, sandboxing, audit log, prompt-injection defenses beyond "no tools
exist to abuse" (SEC-1…SEC-5, SEC-8…SEC-11 land with Phases 2–3).

---

## 11. Testing plan

All tests offline, no real API keys, no installed security tools (AGENTS.md).
Run: `cargo test --workspace`; lint/format gates in §4. Coverage expectation
is pragmatic: deterministic logic (config merge/validation, pricing,
estimation, redaction, SSE parsing, error mapping, migrations, aggregation)
is unit-tested at branch level; no percentage gate in Phase 1 — uncovered
*logic* is the defect, not an uncovered line count. Coverage tooling, if
adopted, is a dev-only decision at step 1.8.

| Area | Tests |
|---|---|
| Config | Precedence matrix (default/user/project/env/flag), XDG resolution, unknown-key warnings, each §7.3 validation error, secret-like key rejection + masking, `init` scaffold/no-overwrite/permissions, example config loads |
| Provider contract | Local mock server (tokio TCP listener) serving recorded fixtures: normal stream, chunk-split at every byte boundary class, keep-alive comments, `[DONE]` missing/present, usage in final chunk, usage absent, cached-token variants, non-streaming completion, tool_calls returned uninvited, 401/403/400-context/400-other/404/429±`Retry-After`/500/malformed JSON/malformed SSE/slow first token/connect refusal; assert typed error variant, retry count, backoff honoring, no retry after first token, fallback on streaming rejection |
| Accounting | Pricing matrix (tiers, cached multiplier, clamp case, zero pricing, `--model` override), estimation flagging, cancelled-stream record, retry records, record validates against `usage-record.schema.json`, reconciliation: fixture usage == stored rows == `usage` totals (NFR-COST-1) |
| Storage | Migration empty→0001, idempotent re-run, backup-on-migrate, newer-DB rejection, permissions, corrupt-DB error, no-content-in-DB assertion |
| CLI | Golden `--help` per command, exit codes (0/1/2/5/130 paths), stub commands, reserved flags, one-shot/pipe/REPL-command behavior with mock provider, `--json` shape, usage line format (estimated vs reported vs cost-n/a), Ctrl-C cancellation against slow mock stream |
| Redaction | Synthetic corpus (key shapes, bearer tokens, passwords, PEM blocks) through logs, errors, `config show`, provider-error excerpts; fixture-secret grep guard |
| Offline | `config`/`usage`/stubs/`--help` pass with network disabled and no env key (AC-15 slice) |

Live-provider testing is manual only (Rizky's smoke test, step 1.4) — never
in the default test suite, never with keys in CI/fixtures.

---

## 12. Resource measurements at phase end

Per PRD §22 Phase 1 deliverables and Appendix A. Recorded in
`docs/benchmark/phase-1-measurements.md` with machine, OS, toolchain, build
profile, and dependency versions — numbers without environment are not
comparable later. All targets below are **hypotheses to measure against**
(PRD §24 discipline), not promises; missing one triggers investigation and a
recorded explanation, not silent acceptance.

| Metric | Method | Hypothesis (to verify) |
|---|---|---|
| Release binary size | `ls -l` on `cargo build --release` output, stripped and unstripped; note rusqlite bundled-vs-system impact (D-4/§3.2) | Stripped < 20 MB |
| Cold start, offline command | Median of ≥10 runs of `rustysec config path` and `rustysec usage` (warm page cache noted; first-run reported separately) | Median < 100 ms each |
| Idle RSS | RSS while REPL waits at prompt (`/proc/<pid>/status` `VmRSS` or `/usr/bin/time -v` equivalent), after one mock exchange | < 50 MB |
| Streaming overhead | Time-to-first-token and total time against local mock vs raw `curl`-class baseline to same mock (relative, not absolute) | No perceptible added latency; report delta |
| DB footprint | Size after migration + 100 synthetic usage records | Report only |

Release profile settings (strip, LTO, codegen-units, panic strategy) are
chosen at step 1.8 with size/startup trade-offs recorded; `panic = "abort"`
only if error-handling review shows no `catch_unwind` need. Every later phase
re-reports these numbers (Appendix A regression rule).

---

## 13. Phase 1 risks and mitigations

| Risk | Impact | Mitigation in this plan |
|---|---|---|
| "OpenAI-compatible" variance: usage fields, `stream_options`, error shapes, cached-token semantics differ per endpoint | Broken accounting or chat against Rizky's real provider | Capability flags (§6.1), tolerant parsing (§6.3), contract fixtures incl. variants (§11), manual smoke test at step 1.4 before accounting is built on top |
| Streaming edge cases: split UTF-8, keep-alives, missing `[DONE]`, mid-stream errors, slow first token | Corrupted output, hangs, duplicate retries | Byte-boundary parser tests, first-token timeout, no-retry-after-first-token (§6.5), cancellation semantics (§5.3) |
| Dependency bloat / supply-chain surface in a security tool | Binary size, RSS, audit burden (SEC-12) | §3.3 guardrails, minimal features, no later-phase crates/deps, per-step `cargo tree` + size record |
| Scope creep into Phase 2 (agent loop, tools, "just one filesystem tool") | Phase never lands; unreviewed policy surface | §1.3 non-goals, stub commands, tool types without execution (§6.3), step acceptance checks |
| Skill-work creep (scaffolding skills "while we're here") | Wasted work; conflicts with Rizky's existing skills | Header rule: skills out of scope entirely; no `skills/` directory in Phase 1 |
| Secret leakage via logs/errors/provider echo | Credential compromise | §10 checklist with corpus tests; env-only keys; redacted bounded excerpts |
| Accounting silently wrong (cached semantics, estimation, retries) | False cost confidence — core product promise | Reconciliation tests (§11), estimated labeling, clamp+warn (§9.1), schema validation |
| Config precedence surprises (project config from untrusted repo) | Endpoint/key-env redirection | cwd-only project config, announced on load, `--config` override, secret-like keys rejected (§7) |
| SQLite locking/corruption, migration mistakes | Lost usage history, crash loops | §8 pragmas, transactional migrations, pre-migration backup, typed errors, no auto-delete |
| Async trait / stream-shape churn in provider crate | Rework in Phase 2 when agent loop consumes it | Trait kept minimal (§6.2), decision recorded at 1.3, Phase 2 boundary stated (§15) |

---

## 14. Definition of done — Phase 1 acceptance checklist

Mapped to PRD §22 Phase 1 acceptance and the Phase 1 slice of §25. Rizky (or
the executing agent, with evidence) checks each box; unchecked boxes block
declaring Phase 1 done.

**Build & structure**
- [ ] Clean checkout: `cargo fmt --check`, `cargo clippy --workspace
      --all-targets -- -D warnings`, `cargo test --workspace` all pass on
      stable Rust, offline, no API key.
- [ ] Only the §3.1 crates exist; no agent/context/skills/tools/report/tui
      crate, no `skills/` content, no process-execution code path.
- [ ] `Cargo.lock` committed; dependency justifications recorded; audit check
      run with results noted.

**Chat & provider (PRD §22; AC-1 slice)**
- [ ] `rustysec chat` streams from the configured OpenAI-compatible provider
      (mock in tests; Rizky's endpoint in manual smoke test).
- [ ] One-shot, pipe, REPL, and `--json` modes behave per §5.2; usage line
      after every response; retries disclosed.
- [ ] Ctrl-C cancels mid-stream, partial response preserved, exit `130` where
      specified (§5.3).
- [ ] Error taxonomy (§6.4) demonstrated by contract tests; auth/validation
      never retried; `Retry-After` honored; timeouts enforced.

**Config (FR-CLI-2; AC-15 slice)**
- [ ] Precedence CLI > env > project > user > defaults demonstrated by tests
      and visible via `config show` sources.
- [ ] `config init|path|validate|show` work offline without a key; example
      config validates; secret-like config values rejected/masked.

**Accounting & storage (FR-LLM-5/6, FR-TOK-5; AC-8 slice)**
- [ ] Every mock call reconciles: fixture usage = stored record = `usage`
      totals, incl. cached tokens and retry records (NFR-COST-1).
- [ ] Estimated records flagged and displayed as estimated; cost always
      labeled estimated or `n/a` when unpriced.
- [ ] Usage records validate against `schemas/usage-record.schema.json`.
- [ ] DB bootstrap/migrations/permissions per §8; no prompt/response content
      stored (test-asserted).

**Security (SEC-6/12/13; AC-13 slice)**
- [ ] §10 checklist complete with test references; synthetic secrets never
      appear unredacted in logs/errors/`config show`/usage output.
- [ ] Network egress only to configured provider; TLS verified; no
      `--insecure` path.

**Offline & stubs (AC-15 slice)**
- [ ] `config`, `usage`, `--help`, stubs work with no network/key; exit codes
      match §5.5 in CLI tests.

**Measurements & docs (PRD §22 deliverables)**
- [ ] `docs/benchmark/phase-1-measurements.md` recorded per §12 with
      environment; hypothesis misses explained.
- [ ] README covers build, configure, chat, usage, provider-data disclosure;
      decision records exist for D-4 outcome and any divergence from this plan.

---

## 15. Handoff to Phase 2

Phase 1 must leave these ready, stable enough for the agent engine to consume
without rework:

| Asset | Phase 2 expectation |
|---|---|
| `LlmProvider` trait + internal types | Agent loop calls `complete`/`stream`; `ToolSchema`/`ToolCallProposal` types already exist to be wired to the registry/policy gate |
| Capability flags | Classification/planning can consult `tool_calling` etc. without adapter changes |
| Usage accounting | Every Phase 2 call (classification, planning) records through the same path; phase attribution expands beyond `analysis` |
| Config system | `[agent]` loop caps, `[tools]` permissions, budgets already parsed/validated; Phase 2/4 make them live |
| Storage + migrations | New tables (tool executions, approvals, audit) arrive as migration `0002+`; sessions/tasks already exist to hang them off |
| CLI shell | Stub commands become real one phase at a time; exit codes 3/4/6 activate with their features |
| Redaction module | Reused by tool-output filtering and audit logging |
| Contract-test harness | Mock provider extends to scripted tool-call proposals for loop tests |

**Boundary:** Phase 2 work — agent loop, classification, tool registry, policy
gate, scope validation, approvals, filesystem/shell-template tools, audit log —
does not start inside Phase 1 steps, "preparatory" branches, or TODO stubs in
code. It starts when Rizky approves a Phase 2 plan after §14 sign-off, per
AGENTS.md phase discipline. The same rule applies to skills: Phase 3 builds
the engine that loads Rizky's existing skills; it does not author skills.

---

## 16. Relative sizing and sequencing rationale

Sizes are relative planning aids (PRD §22), not calendar commitments.

| Step | Size | Why this position |
|---|---|---|
| 1.1 Workspace skeleton | S | Everything depends on it; proves toolchain/checks before code exists |
| 1.2 Configuration | M | Provider, storage, and CLI all consume config; precedence/secrets are cheapest to get right first |
| 1.3 Provider adapter | L | Highest external-variance risk (§13); contract tests here de-risk chat and accounting |
| 1.4 Streaming chat | M | First user-visible value; manual smoke test validates D-1 reality early |
| 1.5 Accounting + SQLite | M | Instruments a working call path; schema already fixed by supporting docs |
| 1.6 `usage` command | S | Read-only reporting over 1.5 data; completes the offline story |
| 1.7 Hardening | M | Needs all output surfaces to exist before redaction/error audit is meaningful |
| 1.8 Measurements + docs | S | Evidence gathering; only valid on the final Phase 1 binary |

Critical path is strictly 1.1 → 1.8; the only safe parallelism is
documentation/fixtures within a step. Total Phase 1 size: **M** overall,
consistent with PRD §22. If a step grows beyond one session, split it at a
test-passing boundary and record the split — do not merge steps to "save
time", and do not pull Phase 2 scope forward to fill a session.

---

## Approval

Phase 1 build starts only when Rizky approves:

- [ ] This plan (scope §1, steps §4, boundaries §15)
- [ ] D-4 SQLite choice (rusqlite recommended) — required before step 1.1
- [ ] Any changed defaults from §2 (recorded in `docs/decisions/` at step 1.1)

Until then: no Cargo project, no application code, no skill authoring.
