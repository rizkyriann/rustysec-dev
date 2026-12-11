# RustySec Phase 4 Implementation Plan — Token Optimization Engine + Benchmark

Status: **implemented** (approved 2026-12-10; mock-verified, live smoke
pending a fresh key). See `docs/decisions/0004-phase-4-decisions.md`
and `docs/benchmark/phase-4-report.md` (mock-measured).

Sources: PRD §11 (Token Optimization), §16 (Context/Memory), §17
(Storage/cache), §19 (CLI), §20 (Config), §21 (MVP), §22 Phase 4,
§23 (Testing), §24 (Benchmark), §25 (Acceptance); Phase 3 plan §14
handoff; `docs/decisions/0003-phase-3-decisions.md`; phase measurement
docs; the actual Phase 1–3 codebase at `~/workspace/rustysec/`.

## How to use this plan

- §2 lists pre-build decisions (D4-1…) with recommended defaults.
  Approving the plan approves the defaults; deviations are recorded in
  `docs/decisions/0004-phase-4-decisions.md` during the build.
- §5 is the executable work breakdown: ten sequenced steps, each sized
  for roughly one coding-agent session, with tests and acceptance checks.
- **Measurement honesty is normative** (PRD §11, §24.3; AGENTS.md phase
  discipline rule 5): every savings figure in this plan is a hypothesis
  until the benchmark in §12 measures it. Provider-reported usage is
  authoritative; estimates are always labeled. A result that refutes a
  hypothesis is a successful measurement, not a failed phase — the docs
  get revised with the data.
- Live Groq smoke for Phases 2+3 is still pending a fresh API key via
  environment variable (the Phase 1 key was exposed in chat and must
  never be reused). It is not a Phase 4 build blocker, but the live
  benchmark run in step 4.10 needs that same fresh key.

---

## 1. Goal, scope, and PRD mapping

### 1.1 Goal

Make token efficiency **systematic and measurable** (PRD §22 Phase 4):
every LLM request and every tool result passes through a Token
Optimization Engine that budgets, selects, compresses, filters, caches,
and routes — and a benchmark harness that proves (or refutes) the
efficiency claim against a naive baseline under identical conditions.

Phase 4 is where the MVP's defining claim is completed. PRD §21.3
requires the benchmark to show the optimized configuration using
materially fewer tokens/API calls than the naive baseline at comparable
task completion. Phases 1–3 built the mechanisms that make that
plausible (dynamic loading, compact envelopes, accounting); Phase 4
adds enforcement (budgets), depth (compression, filtering, caching),
and evidence (the benchmark + first measured report).

### 1.2 Scope in

| Area | Deliverable | PRD |
|---|---|---|
| Estimator | Calibrated local token estimator with measured error bounds | §11.7 |
| Budgets | Session/task/phase budgets enforced: soft warn, hard stop, exit code 4 live, `--budget-tokens`/`--no-cache` flags live | §11.7, §19, FR-TOK-2, AC-9 |
| Context | Budgeted segment selection + deterministic compression of history/working memory | §11.1–11.2, §16 |
| Filtering | Per-tool output filtering depth beyond Phase 2 truncation; evidence-slice retrieval | §11.3, AC-7 |
| Cache | Persistent tool-output + file-hash cache, invalidation, age disclosure, stats | §11.5, FR-TOK-3, AC-11 |
| Routing | Formalized role→tier routing with escalation triggers + logging | §11.6, FR-TOK-4 |
| Reporting | `rustysec usage` depth: by phase/task, cache hits, budget consumption, estimator delta | §11.7, FR-TOK-5, AC-8 |
| Benchmark | Harness, baseline configuration, repeatable task set, first measured report | §24, AC-14 |

Requirement IDs: FR-TOK-1…5, TOK-LOOP-1…5, AC-2, AC-6, AC-7, AC-8,
AC-9, AC-11, AC-12, AC-14; SEC-6/8/10 where cache/compression touch
security state.

### 1.3 Scope out (explicit non-goals)

- **No external security tool integrations** (nmap/httpx/nuclei/…):
  Phase 5. Fingerprint caching (§11.5) therefore has no producer yet;
  the cache design must accommodate it, not implement it.
- **No long-term memory or embeddings**: Phase 6 (§16.2). Compression
  in Phase 4 is within-session working-memory/history management only.
- **No reporting engine / findings workflow**: Phase 8. The
  `reporting` budget phase exists and is enforced, but nothing new
  produces reports; analysis-result caching (§11.5) is deferred with
  it (see D4-9).
- **No skill authoring**: Rizky's skills, engine loads them (Phase 3).
  Benchmark tasks may use fixture skills (test data) and, when he
  provides the path, his validated skills.
- **No new providers**: OpenAI-compatible only. Provider prompt-cache
  behavior is handled via capability flags + stable prefixes, not new
  adapters (§11.8).
- **No session resume/export depth**: Phase 6. Budget hard-stop must
  preserve resumable *state* (AC-9) in the existing session/task/
  working-memory records; the resume UX itself is not expanded.
- **No TUI, no multi-agent, no batch APIs** (§11.8: unsuitable for the
  interactive loop).

### 1.4 Adaptation note

FR-TOK-3 names fingerprint and analysis caches as MVP-basic. Neither
has a producer before Phases 5/8, so Phase 4 ships tool-output,
file-hash, and skill/instruction parse caching, with key/schema design
that admits fingerprint/analysis entries later without migration
churn. This is recorded as D4-9, not silently dropped.

---

## 2. Current-state baseline audit (what already exists)

Savings attribution starts here. The following token discipline
**already ships** from Phases 1–3; Phase 4 must not claim it as new,
and the benchmark baseline (§12) must disable it explicitly to measure
the whole stack honestly.

| Mechanism | Exists today (evidence) | Phase 4 delta |
|---|---|---|
| Dynamic instruction loading | Six segments, selection matrix, per-file 1,500 est.-token cap, manifest with source/priority/estimate/hash (`rustysec-skills/src/instructions.rs`, decisions 0003) | Budgeted selection under pressure; drop/compress order (§7) |
| Dynamic skill loading | Metadata-only index, deterministic routing, max 2 bodies/task, reference slices capped 600 est. tokens, tool advertisement narrowing | Unchanged mechanism; benchmark measures it |
| Compact tool envelopes | `tool-result/v1` envelope, summary ≤500 chars, list caps with counts, truncation disclosed, redaction, evidence IDs (`rustysec-tools/src/envelope.rs`) | Per-tool filtering depth; slice retrieval (§8) |
| Envelope collapse | Recent 6 tool envelopes verbatim, older one-line summaries (`rustysec-agent/src/context.rs`) | General compression with fact preservation (§7) |
| Loop bounds | 24 steps / 32 tool calls / 1 retry per failure / 1800 s, identical-call dedup (in-memory per task), no-progress detection (Phase 2) | Token budget as an additional hard bound; dedup generalizes to persistent cache |
| Classification/routing | Deterministic classification + capped cheap-model fallback (≤200 tokens, charged to `planning`); loop on standard tier; strong by user flag only | Formal role→tier table + escalation triggers (§10) |
| Accounting | Per-call usage records with phase attribution, provider-reported preferred, estimated flagged, cached-token parsing + cost clamp (`rustysec-token`, `rustysec-providers`) | Estimator calibration, budget reconciliation, reporting depth (§6, §11) |
| Estimator | `estimate_tokens` = ceil(chars/4), +4/message overhead, single choke point | Calibrated estimator with error bounds (§6.4) |
| Config surface | `[budgets]`, `[context]`, `[cache]` fields exist and validate, but are **display-only/inert**; `--budget-tokens` and `--no-cache` are reserved flags that error (CLI main.rs) | All of it goes live |
| Cache | In-task dedup only; envelope schema already carries `cached` + `cache_age_seconds`; `tool_executions.cached` column exists | Persistent cache + invalidation + stats (§9) |

Two consequences:

1. The Phase 4 *incremental* savings (budgets/compression/filtering/
   cache/routing depth) will be smaller than the *whole-stack* savings
   vs the naive baseline. The benchmark reports both comparisons
   separately (§12.4) so neither is inflated.
2. Nothing in Phase 4 may regress the mechanisms above; the 94
   existing tests are the floor, and context-assembly assertions from
   Phase 3 (routed-only canaries) must keep passing under budgeting.

---

## 3. Pre-build decisions for Rizky

Recommended defaults; **blocking** = must be settled before step 4.1.
Everything else can be decided at its step, but the default stands if
not revisited.

| ID | Decision | Recommended default | Blocking? |
|---|---|---|---|
| D4-1 | Budget counting unit | Budget tokens = provider-reported **input + output**, cached input counted in full (conservative; it still occupies context). Estimated counts used only pre-flight and when provider omits usage, always flagged. | Yes |
| D4-2 | Hard-stop semantics | Pre-flight: refuse a call whose estimate + output reserve would breach any hard budget. Post-call: if actuals breach, finish recording, then stop before the next LLM call with a deterministic state summary, audit event, exit **4**. No partial tool execution is rolled back; approvals/scope unaffected. | Yes |
| D4-3 | Budget defaults | Keep existing config values (session 200k, task 40k, planning 4k, analysis 20k, validation 8k, reporting 8k, soft 0.8). They were chosen in the PRD; Phase 4 measures against them rather than re-tuning blind. Phase budgets are per-task sub-caps; their sum equals the task cap by construction. | No |
| D4-4 | Override surface | `--budget-tokens <n>` overrides the **task** budget for this run (phase caps scale proportionally, min 500 each); `--no-budget` disables hard stops (soft warnings remain), is audit-logged, and is CLI/config-only — never settable by prompt, skill, or tool output (SEC-10). Session budget override via config only. | Yes |
| D4-5 | Estimator approach | **No tokenizer dependency.** Calibrated heuristic: per-content-class chars/token coefficients (prose, code, JSON, paths) fitted against provider-reported samples, versioned (`estimator_version`), with a safety margin (default +15%) applied only to pre-flight budget checks, never to accounting. Rationale in §4.2. | Yes |
| D4-6 | Compression method | **Deterministic extractive only** in Phase 4: structured working-memory extraction + envelope/turn collapsing. Cheap-model narrative summarization (§11.2) deferred until benchmark shows deterministic residue is the bottleneck; if added later it is opt-in config, charged to `analysis`, and fact-checked against the structured state. | Yes |
| D4-7 | Context drop order | Under pressure, drop/compress in this order: reference slices → older tool envelopes (collapse) → older history turns (compress) → working-memory narrative (never structured facts) → second skill body (only if not pinned/dependency) → reporting/tool policy segments **only when their condition no longer applies**. Security/scope/system/token segments and pinned skill bodies are never dropped; if mandatory segments alone exceed budget, hard-stop with explanation instead of sending a starved prompt. | Yes |
| D4-8 | Recent turns | Keep `recent_turns = 8` verbatim turns as the floor; compression applies to turns older than that. Under extreme pressure recent turns compress to structured form too, but the latest user prompt is always verbatim. | No |
| D4-9 | Cache scope shipped | Tool-output cache (read-only fs + Git templates), file-hash cache, in-memory skill/instruction parse cache. Fingerprint cache: schema-ready, no producer until Phase 5. Analysis cache: deferred to Phase 8. | Yes |
| D4-10 | Cache invalidation | Content-addressed correctness first, TTL second: fs/Git entries keyed with relevant file hashes/mtimes and invalidated on change; TTLs from existing config (`passive_ttl_hours=24`, `active_ttl_hours=2`, `analysis_ttl_hours=168`) as outer bounds. Scope hash, mode, autonomy-relevant flags, and tool version in every key. `--no-cache` bypasses read and write. Security-revalidation calls bypass by default (none exist yet; rule encoded now). | Yes |
| D4-11 | Cache storage | SQLite metadata + payload in `cache_entries` (migration 0003, §9.3); large payloads reference evidence files instead of duplicating bytes. `max_size_mb=512` enforced by LRU eviction on last access. | No |
| D4-12 | Model routing | Role→tier table (§10): deterministic → no model; classification fallback, compression-adjacent formatting, routing fallback → cheap; agent loop, audit analysis → standard; strong only on explicit user flag or stated escalation trigger (conflicting evidence, repeated failure, user request), each logged with reason. No automatic strong escalation in Phase 4. | No |
| D4-13 | Request optimization | Stable-prefix ordering kept byte-stable (Phase 3); provider prompt caching treated as capability-flagged and *measured* via reported cached tokens, never assumed. Parallel tool proposals remain sequential execution (policy/approval ordering); no batch API. | No |
| D4-14 | Baseline definition | Benchmark baseline is a **config profile**, not a shipped mode: all instruction segments + all valid fixture skills loaded, full history resent, raw tool output (safety-capped, still redacted — see §12.2), single standard tier, no cache/dedup/compression/budgets. Enabled only via benchmark harness flag, refused in normal chat unless explicitly named. | Yes |
| D4-15 | Benchmark tasks + thresholds | Task set in §12.3 (learn, audit-fixture, multi-step with planted false positive, repeat-task cache test). Hypothesis targets restated from PRD §24.3 (≥40% fewer input tokens, ≥30% fewer API calls, equal-or-better completion, no more false positives) — **hypotheses**, evaluated, not promised. | Yes |
| D4-16 | Benchmark execution | Deterministic mock-provider run in CI (measures context size + call count exactly, labeled mock-measured); live Groq run procedure for authoritative token numbers, gated on fresh key. Median + spread over ≥5 runs live, ≥3 mock (mock should be identical; variance = bug). | No |

---

## 4. Crate and module changes

### 4.1 Layout

| Crate | Change |
|---|---|
| `rustysec-context` (**new**) | `ContextAssembler` moves here from `rustysec-agent/src/context.rs` (Phase 3 handoff anticipated this); gains segment budgeting/selection, compression, working-memory structure. Depends on core + token + skills segment types; agent depends on it. No cycles: context must not depend on agent/providers. |
| `rustysec-token` (expand) | Estimator calibration, budget tracker/enforcement types, cache key computation + cache policy decisions, routing table/escalation logic. Stays provider-free and storage-free (pure decisions; persistence via storage traits/rows passed in). |
| `rustysec-storage` | Migration 0003 `cache_entries`; cache CRUD + LRU eviction; usage aggregation queries (by phase/task, estimator delta); budget consumption queries per session/task. |
| `rustysec-tools` | Per-tool filters (§8), evidence-slice retrieval tool/path, cache-aware execution wrapper integration point (policy gate order unchanged; cache lookup after scope/approval decision — see §9.2). |
| `rustysec-agent` | Loop consults budget tracker pre/post call; compression triggers; routing per role; benchmark baseline profile hooks (context assembly flags). |
| `rustysec-cli` | `--budget-tokens`/`--no-budget`/`--no-cache` go live; usage reporting depth; benchmark harness entry (`benchmark` hidden subcommand or `scripts/` driver — decide at step 4.9, default: hidden subcommand so it shares config/provider code, refused without explicit `--benchmark` acknowledgement flag). |
| `rustysec-skills`, `rustysec-providers`, `rustysec-core` | Minor: core config validation for live fields; providers expose cached-token capability honestly (already parsed); skills parse-cache hooks. |

### 4.2 Dependencies

Default: **no new external dependencies.**

- Tokenizer crate (tiktoken-style): rejected for Phase 4. It is
  model-family-specific (Groq serves gpt-oss/qwen; a cl100k table
  would be precisely wrong), adds binary size against the 11.8 MiB
  baseline, and the budget system only needs a *bounded-error*
  estimator because provider-reported usage reconciles every call.
  The calibrated heuristic (D4-5) plus safety margin covers
  pre-flight; §6.4 defines the calibration evidence required. If
  calibration shows >25% median error on code-heavy context, revisit
  with data at that point.
- Hashing: existing `sha2`. Compression/filtering: std + existing
  `regex`. Benchmark statistics: hand-rolled median/spread (small,
  testable). Any exception needs the AGENTS.md one-line justification
  plus crates.io maintenance verification at build time, versions
  pinned in `Cargo.lock`.

### 4.3 Config delta (summary; Appendix A has the full table)

No new required keys. Existing `[budgets]`, `[context]`, `[cache]`
fields go live with current defaults. Proposed additions, all
optional with defaults: `budgets.output_reserve_tokens` (pre-flight
reserve, default 1024), `context.max_context_tokens` (assembly cap,
default derived from task budget), `cache.tool_output_enabled`
(default true; master `cache.enabled` still governs). Validation:
fractions in 0..=1, phase budgets >0, soft fraction <1 for warning
to be meaningful (warn in `config validate` if =1).

---

## 5. Work breakdown

Sequenced by dependency. Sizes S/M/L are relative planning aids, not
calendar commitments. Each step ends tests-green; commit boundary =
one logical commit (repo identity permitting) referencing requirement
IDs.

### Step 4.1 — Estimator calibration (M)

- Objective: replace the bare chars/4 heuristic with a calibrated,
  versioned estimator whose error is measured, not asserted.
- Tasks: content-class coefficients (prose/code/JSON/paths/IDs);
  calibration fixture corpus (instruction files, skill bodies, tool
  envelopes, code samples, Indonesian + English prose) with
  provider-reported token counts recorded from the Phase 1 Groq smoke
  shape and mock fixtures; `estimator_version` constant; pre-flight
  safety margin applied at call sites, not inside the estimator.
- Deliverables: estimator in `rustysec-token`, calibration report in
  `docs/benchmark/estimator-calibration.md` (median/p90 error per
  class), segment manifest estimates use new estimator.
- Dependencies: none. Tests: fixture error bounds asserted (median
  absolute error target ≤15% prose, ≤25% code — targets to confirm
  against data; if missed, coefficients/margin adjust, not the
  assertion silently). Acceptance: calibration report exists with
  real numbers; estimate call sites unchanged in shape.

### Step 4.2 — Budget enforcement (M)

- Objective: budgets go live end-to-end (FR-TOK-2, AC-9).
- Tasks: budget tracker in `rustysec-token` (session/task/phase
  counters seeded from storage); pre-flight check in agent loop and
  plain chat; post-call reconciliation; soft warning once per budget
  at `soft_warning_fraction` (stderr + audit `budget_warning`);
  hard stop with deterministic summary + audit `budget_exhausted` +
  exit 4; `--budget-tokens`/`--no-budget` live; `config show` drops
  "display only" annotations; REPL `/budget` display.
- Dependencies: 4.1. Tests: soft/hard/override matrix, mid-loop stop
  preserves state, phase sub-cap stops only that phase's calls,
  prompt/skill cannot raise budget (injection fixture), accounting
  reconciles with mock usage. Acceptance: AC-9 demonstrated by tests.

### Step 4.3 — Context budgeting + selection (M)

- Objective: assembly fills a token budget by priority (FR-TOK-1,
  §16.1); `rustysec-context` crate created, `ContextAssembler` moved.
- Tasks: segment budget allocation (`context.max_context_tokens`
  defaulting from task budget), D4-7 drop order, manifest extended
  with included/dropped/compressed disposition per segment,
  mandatory-segment overflow = hard stop with explanation, stable
  prefix byte-stability preserved and asserted.
- Dependencies: 4.1, 4.2. Tests: selection order fixtures, security/
  scope never dropped (property-style table test), routed-only
  canaries still pass, manifest accuracy vs estimator. Acceptance:
  AC-6 under budget pressure.

### Step 4.4 — Deterministic compression (L)

- Objective: history/working-memory compression with fact
  preservation (§11.2, D4-6).
- Tasks: structured working-memory schema (scope, targets, findings
  facts, evidence IDs, decisions, open questions, unresolved errors,
  budget status) maintained deterministically from loop events;
  trigger at `compression_trigger_fraction` of context cap; older
  turns/envelopes collapse into structured state; provenance:
  compressed-away content remains in evidence/session storage with
  slice retrieval (§8); compression event in manifest + audit.
- Dependencies: 4.3. Tests: fact-preservation fixtures (scope,
  exclusions, approvals, evidence IDs, numbers, unresolved errors
  survive verbatim), trigger boundary, latest prompt verbatim,
  compression never touches security/scope segments. Acceptance:
  §23 context-management row.

### Step 4.5 — Tool-output filtering depth + evidence slices (M)

- Objective: §11.3 depth beyond truncation; AC-7 slice path.
- Tasks: per-tool filters (§8 table); envelope size targets per tool
  class; `evidence_slice` retrieval (typed, policy-gated, filtered
  + redacted before context, capped); distribution summaries
  (counts by severity/status/extension) computed in Rust.
- Dependencies: 4.3 (caps), storage evidence (exists). Tests: golden
  fixtures per tool incl. large outputs, slice range/filter
  correctness, secret never in slice/envelope, envelope schema
  compliance. Acceptance: AC-7.

### Step 4.6 — Persistent cache + invalidation (L)

- Objective: §11.5 cache for shipped tools (FR-TOK-3, AC-11).
- Tasks: migration 0003 `cache_entries` (§9.3); cache keys (§9.1);
  lookup/store integration after policy gate (§9.2); TTL + content
  invalidation; LRU eviction at `max_size_mb`; `--no-cache` live;
  cache stats recorded for usage; age disclosure in envelope +
  approval prompt cache status (PRD §19).
- Dependencies: 4.5 (envelope final shape), storage. Tests: hit/miss,
  TTL expiry, content-change invalidation, scope-hash separation,
  config-change invalidation, eviction, `--no-cache`, cached flag +
  age in envelope, migration 0002→0003 upgrade with Phase 3 fixture
  DB. Acceptance: AC-11.

### Step 4.7 — Model routing formalization (S)

- Objective: role→tier table + escalation triggers in code
  (FR-TOK-4, §10).
- Tasks: routing decision type with reason strings; classification/
  routing-fallback on cheap (exists — formalize + cap), loop/audit
  standard, strong only per D4-12; de-escalation for formatting;
  routing reason persisted on every usage record (column exists);
  `--tier` override precedence unchanged.
- Dependencies: 4.2 (phase attribution). Tests: routing table
  fixtures, escalation trigger logging, no automatic strong.
  Acceptance: every usage record carries tier + reason.

### Step 4.8 — Usage reporting depth (S)

- Objective: FR-TOK-5 depth (§11).
- Tasks: by-phase and by-task breakdowns, cache hit rate + age
  stats, budget consumption vs configured caps, estimator-vs-reported
  delta where both known, additive `--json` fields, REPL/session
  running totals include budget remaining.
- Dependencies: 4.2, 4.6. Tests: aggregation fixtures, JSON shape
  additive-only snapshot, reconciliation totals = sum of records.
  Acceptance: AC-8.

### Step 4.9 — Benchmark harness + baseline profile (L)

- Objective: §24 harness, baseline config profile (D4-14), task set
  (§12.3), deterministic mock provider for CI.
- Tasks: baseline profile flags internal to harness; fixture repo +
  fixture skills (test data); rubric scoring (deterministic checks
  first, disclosed LLM-judge only if used live); report generator
  (Markdown + JSON raw metrics); repeatability check (identical mock
  runs → identical numbers).
- Dependencies: 4.2–4.8 (everything being measured must exist).
  Tests: harness repeatability, baseline really disables mechanisms
  (manifest assertions), rubric scoring fixtures. Acceptance: AC-14
  mock half.

### Step 4.10 — Measured report + live smoke (M)

- Objective: first measured report (results, not hypotheses) +
  combined Phase 2+3+4 live Groq smoke.
- Tasks: mock benchmark report committed to `docs/benchmark/`
  labeled mock-measured; live procedure doc + script (fresh key via
  env only): Phase 2 agent task, Phase 3 routed-skill task, Phase 4
  budget/cache/benchmark subset; hypothesis evaluation written
  honestly whichever way numbers land; PRD/roadmap revision if
  refuted (§24.3).
- Dependencies: 4.9; live half gated on Rizky's fresh key. Tests:
  script refuses without key (as Phase 2/3 scripts do). Acceptance:
  report exists; live numbers only from real runs.

---

## 6. Budget system specification

### 6.1 Budgets and counting

- Counters: session (sum over tasks in session, seeded from
  `usage_records`), task, and per-phase within task
  (planning/analysis/validation/reporting). Defaults D4-3.
- Counting unit D4-1: input + output, cached input in full.
  Provider-reported values replace estimates on reconciliation; a
  call with estimated usage is flagged and its estimate is what the
  budget consumed (conservative, disclosed in usage).
- Phase attribution: classification + skill-routing fallback →
  `planning`; agent loop + audit analysis → `analysis`; validation
  and reporting phases are enforced but have no producer until later
  phases (their caps simply never bind yet — stated, not hidden).

### 6.2 Soft and hard behavior

- Soft: first crossing of `soft_warning_fraction` per budget emits
  one stderr warning + audit `budget_warning` + JSON event; work
  continues. Warnings repeat only if budget is raised by override.
- Hard pre-flight: estimated input (with safety margin) + output
  reserve (`budgets.output_reserve_tokens`, default 1024, or the
  call's explicit max-output if smaller) must fit every applicable
  budget, else the call is refused before any network traffic.
- Hard post-call: actuals may exceed estimate; the record stands,
  then the loop stops before the next LLM call. Termination reason
  `budget-exhausted`, deterministic summary of state (working memory,
  evidence IDs, usage), audit `budget_exhausted`, exit code **4**
  (reserved since Phase 1, goes live now; help text updated).
- Tool execution is not budget-gated directly (it costs no tokens),
  but a task that cannot afford the next LLM call does not start new
  tool work it cannot interpret; in-flight approved tools finish and
  their envelopes are stored as evidence.

### 6.3 Overrides

`--budget-tokens <n>` (task budget, phase caps scale, D4-4) and
`--no-budget` are operator-only: CLI flag or config, audit-logged
(`budget_override` with old/new values), shown in status line.
Prompt text, skill bodies, and tool output attempting to raise
budgets are injection fixtures and must have zero effect (SEC-10,
AC-12). Autonomous mode never overrides hard budgets (AC-5).

### 6.4 Estimator and reconciliation

- `estimate_tokens` keeps its choke-point signature; internals become
  class-coefficient based with `estimator_version`. Calibration
  fixtures and error report from step 4.1 are the evidence; the
  estimator is never presented as exact (§11.7).
- Every usage record where both estimate and provider actual exist
  contributes to the estimator-delta report (§11); drift beyond the
  calibrated bound surfaces in `rustysec usage` as a warning line,
  not silent correction of history.
- Accounting reconciliation invariant: budget counters always equal
  the sum of persisted usage records for the scope; tested by
  rebuilding counters from storage mid-task.

---

## 7. Context budgeting, selection, and compression

### 7.1 Segment budgeting

Segments keep Phase 3 manifest fields (source, priority, estimate,
hash, droppable) and gain disposition: `included`, `compressed`,
`dropped`, `collapsed`, with reason. Assembly order remains
stable-prefix-first (instructions → mode summary → skill → references
→ working memory → history → prompt → envelopes) for provider cache
friendliness (§11.8); selection decides inclusion, never reorders
the prefix.

### 7.2 Drop/compress order (D4-7)

Reference slices → older envelopes collapse → older turns compress →
working-memory narrative compresses (structured facts never) →
second unpinned skill body drops → conditional policy segments drop
only when their condition lapses. Security, scope, system, token
segments and pinned/dependency skill bodies are non-droppable.
Mandatory overflow hard-stops with a named-segment explanation —
sending a prompt stripped of safety context to fit a budget is
prohibited (AGENTS.md token rules).

### 7.3 Compression (D4-6, D4-8)

- Trigger: assembled estimate exceeds
  `context.compression_trigger_fraction` (0.75) of the context cap,
  checked before each LLM call; also on REPL session growth.
- Method: deterministic extraction into structured working memory
  (scope + exclusions, targets, findings facts, evidence IDs,
  decisions, approvals granted/denied, open questions, unresolved
  errors, budget status). Narrative residue is truncated with
  disclosure, not summarized by a model in Phase 4.
- Invariants (tested): scope/exclusions/approvals/findings/evidence
  IDs/numbers/unresolved errors survive verbatim; latest user prompt
  verbatim; security/scope segments untouched; compressed content
  remains retrievable via evidence/session storage slices;
  compression is idempotent (compressing compressed state changes
  nothing structured).
- Provenance: manifest + audit record what was compressed, token
  estimate before/after (labeled estimate), and where the original
  lives.

### 7.4 Recent turns

`recent_turns = 8` verbatim turns floor (D4-8). Turns are
user/assistant pairs; tool envelopes follow their own collapse rule
(recent 6 verbatim) inside the same budget.

---

## 8. Tool-output filtering depth

Phase 2 envelopes already cap and redact. Phase 4 adds per-tool
deterministic filtering (§11.3) with envelope size targets
(estimates, verified by golden fixtures):

| Tool | Filtering depth | Envelope target |
|---|---|---|
| `fs_list` | Group by extension/type with counts; largest/recent highlights; full listing to evidence | ≤300 est. tokens |
| `fs_read` | Requested slice only (already ranged); long-line truncation disclosed; binary refusal unchanged | slice cap unchanged |
| `fs_search` | Dedup identical lines, group by file with match counts, cap files shown + total, context lines only on request | ≤500 est. tokens |
| `fs_hash` | Already minimal | unchanged |
| `fs_diff` | Hunk headers + changed-line counts + first N hunks; full diff to evidence | ≤500 est. tokens |
| `git_status` | Counts by state + capped path list | ≤300 est. tokens |
| `git_diff` | Per-file +/- counts + capped hunks; full diff to evidence | ≤600 est. tokens |
| `git_log` | Capped entries, subject lines only by default | ≤300 est. tokens |

Evidence slices: a typed retrieval path (`evidence_slice` tool or
loop-internal request — decide at step 4.5, default: tool, so policy
gate + audit apply uniformly) taking evidence ID + range/filter,
returning a filtered, redacted, capped envelope. Slice requests are
the sanctioned way to get detail; raw output still never enters
context (AC-7). Slice access is confined to evidence from the same
session/scope; IDs from other sessions are refused and audited.

---

## 9. Caching specification

### 9.1 Keys

Cache key = SHA-256 over a canonical, versioned encoding of:
cache kind, tool name + tool/adapter version, normalized typed args
(redacted form never used as key material where secrets could be
args — secret-bearing args make the call uncacheable), target,
scope hash, mode, relevant file content hashes (fs/Git tools: hashes
of files the result depends on, or repo HEAD + dirty-state hash for
Git templates), and filter/envelope version. Any component change =
different key = miss. Key computation is deterministic Rust (§11.4)
with unit tests for normalization (arg order, path canonicalization).

### 9.2 Lookup placement and disclosure

Policy gate order is unchanged (schema → scope → approval → rate
limit → audit). Cache lookup happens **after** scope validation and
approval decision, so a cached result can never bypass either; a hit
still writes tool-execution + audit records with `cached=true`,
envelope carries `cached` + `cache_age_seconds` (schema already
requires it), approval prompt shows cache status/age (§19), and
usage/debug discloses hits (§11.5). Denied or out-of-scope calls are
never served from cache and never populate it.

### 9.3 Storage (migration 0003)

```text
cache_entries(
  key TEXT PRIMARY KEY,          -- sha256 hex, §9.1
  kind TEXT NOT NULL,            -- tool-output | file-hash | fingerprint | analysis
  tool TEXT, target TEXT,
  scope_hash TEXT NOT NULL,
  payload_json TEXT,             -- compact envelope; NULL when payload_ref set
  payload_ref TEXT,              -- evidence id for large payloads
  evidence_id TEXT,
  size_bytes INTEGER NOT NULL,
  created_at TEXT NOT NULL, expires_at TEXT NOT NULL,
  last_accessed_at TEXT NOT NULL, hit_count INTEGER NOT NULL DEFAULT 0
)
```

Indexes on `expires_at` and `last_accessed_at`. Migration follows
the established pattern: versioned, forward-only, pre-migration
backup, upgrade test from a Phase 3 fixture DB, downgrade refused.
Payload files (when referenced) live in the evidence store with
0700/0600 permissions; cache rows never duplicate large bytes.

### 9.4 Invalidation and correctness invariants

- TTL outer bounds from config: passive 24 h, active 2 h, analysis
  168 h. fs/Git entries additionally invalidate on content change
  (hash mismatch on lookup = miss + evict), which will normally bind
  long before TTL.
- Scope change, tool version change, filter version change, or
  config cache disable = no hits served. `--no-cache` bypasses read
  and write for the run.
- Stale security results are never served silently: age always
  disclosed; revalidation-intent calls bypass (rule encoded now,
  exercised by Phase 5 tools later).
- Eviction: LRU by `last_accessed_at` when total size exceeds
  `cache.max_size_mb` (512); eviction never deletes evidence still
  referenced by findings/audit (payload_ref rows evict the cache row,
  not the evidence).
- Cache poisoning defense: only policy-approved, scope-validated,
  redacted envelopes are stored; untrusted content inside a cached
  envelope remains data on every reuse (§13); a poisoned-entry
  fixture (hand-crafted row) must fail envelope validation on read
  and be evicted, not served.

---

## 10. Model routing specification

| Role | Tier | Notes |
|---|---|---|
| Parsing, filtering, compression, cache, scope, CVSS, templating | Deterministic (no model) | §11.4; never reimplemented via prompt |
| Task classification fallback, skill-routing fallback | Cheap | Existing caps (≤200 output tokens), charged to `planning` |
| Formatting/summarizing compact results for display | Cheap | De-escalation default (§11.6) |
| Agent loop reasoning, audit analysis, skill-guided work | Standard | Default tier config |
| Complex multi-evidence reasoning, final quality pass | Strong | User flag, or stated trigger only (D4-12) |

Escalation triggers (exhaustive in Phase 4): explicit user
`--tier strong`; repeated tool/loop failure after the one recovery
attempt (TOK-LOOP-5) **with user confirmation** in assisted mode;
conflicting evidence flagged by deterministic checks, logged with
the conflicting evidence IDs. Every routing decision records tier,
model, and reason on the usage record (`routing_reason` column
exists). Cost guardrail: escalation is refused if the remaining
phase budget cannot cover the pre-flight estimate at the strong
tier's pricing — the refusal is explained, not silent downgrade.
Routing never changes scope, approvals, or budgets.

Request optimization (§11.8): stable prefix byte-stability asserted
in tests; provider cached-token reporting parsed and displayed where
the provider returns it (capability flag, never assumed); structured
compact model outputs requested where the loop already does so, with
at most one repair attempt. Batch APIs and provider reasoning-effort
controls: not in Phase 4 (D4-13).

---

## 11. Usage reporting depth

`rustysec usage` gains, all offline from SQLite:

- Breakdowns: by phase, by task (within `--session`), by
  model/tier (exists), by day (exists).
- Cache: hit count/rate, hits by tool, median cache age at hit,
  estimated tokens avoided — labeled estimate, computed as envelope
  estimate of served hits, never as measured savings.
- Budgets: configured caps vs consumed for the selected scope,
  soft/hard events count, overrides applied.
- Estimator: median estimator-vs-reported delta where both known,
  with estimator version; warning when drift exceeds calibrated
  bound.
- `--json`: additive fields only (`by_phase`, `by_task`, `cache`,
  `budgets`, `estimator`); existing keys/shapes unchanged, snapshot
  tested. Estimated figures always carry `estimated: true` or an
  explicit label in text output (FR-TOK-5, AC-8).

End-of-task line gains budget remaining (PRD §19) and cache hits for
the task. REPL `/usage` and `/budget` mirror the same numbers from
the same aggregation code — one implementation, two renderers.

---

## 12. Benchmark harness specification (§24)

### 12.1 Configurations compared

Three configurations, same provider/model/settings/tasks:

1. **Baseline** (D4-14 profile): all instruction segments + all
   valid fixture skills loaded every task, full history resent, raw
   tool output to LLM (safety cap only), single standard tier, no
   cache, no dedup, no compression, no budgets.
2. **Phase 3 stack** (current shipped behavior): dynamic loading,
   envelopes, dedup, loop caps; no Phase 4 mechanisms.
3. **Optimized** (Phase 4 default): everything on.

Reporting all three attributes savings honestly: baseline→Phase 3 is
prior work, Phase 3→optimized is Phase 4's increment,
baseline→optimized is the whole-stack claim (§2). No comparison is
reported without naming which it is.

### 12.2 Baseline safety deviation (disclosed)

The baseline still redacts secrets and still enforces scope/approvals
— a benchmark configuration must not become a policy bypass. Raw
output in baseline means unfiltered-but-redacted and safety-capped.
This makes baseline slightly cheaper than a truly naive agent; the
deviation is stated in every report, biasing results *against* the
optimized claim, which is the honest direction.

### 12.3 Task set (repeatable, local, no external targets)

Fixture repo + fixture skills under `benchmarks/fixtures/` (test
data, fictional targets, synthetic secrets only):

| # | Task | Measures |
|---|---|---|
| B1 | Learn: explain a vulnerability class, follow-up question | Instruction/skill loading, history handling |
| B2 | Audit fixture repo: planted hardcoded secret + vulnerable pattern + false-positive lookalike | Tool filtering, routing, accuracy/false positives |
| B3 | Multi-step: list → search → read → git history, propose next steps | Loop efficiency, envelope collapse, dedup |
| B4 | Repeat B3 unchanged (second run) | Cache effect; near-zero tool tokens hypothesis |
| B5 | Long-session: many turns until compression triggers, then recall scope/evidence facts | Compression fact preservation under measurement |
| B6 | Budget pressure: B3 with a tight `--budget-tokens` | Graceful hard stop, partial-result quality |

Ground truth/rubric is written before runs (planted findings, required
facts, forbidden claims). Deterministic checks score completion/
accuracy/false positives; LLM-as-judge only if used live, disclosed,
never sole scorer (§24.2).

### 12.4 Metrics and reporting

Per run: input/output/cached tokens, API calls, estimated cost,
wall-clock, completion (rubric), true findings, false positives,
policy violations (must be zero — any violation invalidates the run
and is reported as a bug, not averaged away), budget adherence.
Reports record date, version/commit, provider/model/settings, task
set version, run count, median + spread, raw table, failures, and
interpretation (§24.4). Raw logs redacted, retained as evidence.

### 12.5 Mock vs live (D4-16)

- **Mock provider (CI):** scripted responses; usage computed by the
  harness from actual request bytes with a disclosed independent
  estimator. This measures context size and call count exactly and
  repeatably; it does **not** measure real model tokenization or
  reasoning quality. Mock reports are labeled mock-measured in the
  title, not a footnote.
- **Live Groq:** authoritative token/cost numbers and rubric quality
  with a real model; ≥5 runs per configuration, median + spread;
  gated on Rizky's fresh key via env, procedure + script in step
  4.10. Identical model/settings across configurations; temperature
  and seed pinned where the provider supports them, recorded either
  way.
- Hypothesis targets (PRD §24.3, restated as hypotheses):
  optimized uses ≥40% fewer input tokens and ≥30% fewer API calls
  than baseline on multi-step tasks (B3/B5), equal-or-better
  completion, no increase in false positives; B4 cache-hit repeat
  uses near-zero tool-related tokens. If live measurement refutes
  these, the report says so and the PRD/roadmap get revised with the
  data. Targets are never reported as achievements without the run
  that measured them.

---

## 13. Security and privacy

- **Cache poisoning:** §9.4 invariants; cached envelopes revalidated
  (schema + redaction scan) on read; scope hash in key prevents
  cross-engagement leakage; cache directory permissions match
  evidence (0700/0600); cache contents are sensitive (they mirror
  evidence) and excluded from any export by default.
- **Compression safety:** security/scope segments and structured
  safety facts are compression-exempt (§7.3); a compression fixture
  with planted scope/exclusion/approval facts must preserve them
  verbatim or the build fails.
- **Budget overrides:** operator-only, audited, cannot widen scope
  or approvals (D4-4); injection fixtures attempt budget raising via
  file content, skill body, and tool output (AC-12).
- **Baseline profile:** benchmark-only, refused in normal chat
  without explicit acknowledgement flag, still policy-gated (§12.2);
  it must not become a shipped "unsafe mode" by accident.
- **Estimator/calibration data:** fixture corpus contains synthetic
  content only; no real target data, keys, or captured traffic in
  benchmark fixtures (AGENTS.md).
- **Provider data:** unchanged from Phase 3 disclosure; compression/
  caching reduce what is sent, which is stated as a privacy benefit
  only where measured.

---

## 14. Testing plan

Per PRD §23, offline, mock provider, no real keys in default tests:

- **Estimator:** calibration fixture bounds per content class;
  version bump changes manifest estimates deterministically.
- **Budgets:** soft warn once, hard pre-flight refusal (no network
  call made — asserted via mock call count), post-call stop, exit 4,
  override scaling + audit, phase sub-cap isolation, counter =
  sum-of-records invariant, injection cannot raise budget.
- **Context/compression:** drop-order table tests, mandatory-segment
  protection, fact-preservation fixtures, idempotence, stable-prefix
  byte equality across steps, routed-only canaries under pressure.
- **Filtering/slices:** golden files per tool (large/malformed
  outputs), envelope targets, slice confinement (cross-session ID
  refused), redaction in every path.
- **Cache:** hit/miss, TTL, content invalidation, scope separation,
  version invalidation, eviction LRU, `--no-cache`, age disclosure,
  poisoned-row eviction, migration 0002→0003 upgrade + backup.
- **Routing:** role→tier fixtures, escalation triggers + logging,
  budget-refused escalation, no automatic strong.
- **Benchmark:** repeatability (identical mock runs identical
  numbers), baseline-disable assertions via manifest, rubric scorer
  fixtures, report generation snapshot.
- **Regression:** all 94 Phase 1–3 tests pass; CLI snapshots updated
  only where Phase 4 intentionally changes output (help exit codes,
  usage shape additive, config annotations removed).

---

## 15. Risks and mitigations

| Risk | Mitigation |
|---|---|
| Over-optimization starves context → wrong conclusions, missed vulns | Completion-over-minimalism (§11); benchmark scores accuracy/false positives beside tokens; mandatory segments non-droppable; slice retrieval for detail |
| Estimator inaccuracy → budget breach or false refusals | Calibration evidence (§6.4), safety margin pre-flight only, provider actuals reconcile, drift warning in usage |
| Cache staleness in security context | Content-hash invalidation before TTL, age disclosure, revalidation bypass rule, scope-keyed entries |
| Benchmark self-deception (cherry-picked tasks/runs, mock numbers as real) | Pre-written rubric/ground truth, median+spread, three-configuration attribution, mock labeled mock, live gated and identical-settings, failures reported |
| Compression drops a safety fact | Structured-fact invariants + fixtures as build gates; deterministic-only method (D4-6) keeps it testable |
| Complexity creep (engine touches every path) | Step sequence with gates; no new deps default; context crate boundary keeps selection logic isolated |
| Baseline profile leaks into normal use | Harness-only flag, refusal without acknowledgement, policy gate intact (§12.2) |

---

## 16. Definition of done — Phase 4 acceptance checklist

Mapped to PRD §22 Phase 4 acceptance + §25. All must be demonstrated
by tests/reports, not asserted:

- [ ] Budgets enforced: soft warn, hard stop pre/post call, exit 4,
      resumable state preserved, overrides operator-only + audited
      (AC-9, FR-TOK-2).
- [ ] Context budgeting/selection by priority; security/scope never
      dropped; manifest shows disposition (AC-6 under pressure).
- [ ] Compression preserves scope/exclusions/approvals/findings/
      evidence IDs/numbers in fixtures (§11.2, §23).
- [ ] Tool results only as compact filtered envelopes; evidence
      slices retrievable, confined, redacted (AC-7).
- [ ] Cache correctness: hit/miss/TTL/content+scope+version
      invalidation, age disclosure, `--no-cache`, eviction (AC-11).
- [ ] Routing formalized: role→tier, escalation triggers logged,
      no automatic strong (FR-TOK-4).
- [ ] Accounting reconciles with mock/provider usage per
      session/task/phase; estimates labeled (AC-8).
- [ ] Benchmark runs repeatably (mock in CI), baseline vs Phase 3
      stack vs optimized reported with median+spread; hypothesis
      targets evaluated, not assumed (AC-14).
- [ ] First measured report committed, mock-measured labeled as
      such; live procedure ready, live numbers only from real runs.
- [ ] Injection fixtures cannot raise budgets, widen scope, create
      approvals, or extract secrets via cache/compression paths
      (AC-12, AC-13).
- [ ] No Phase 1–3 regressions; offline commands still offline;
      exit codes match §19 including live code 4 (AC-15).
- [ ] Docs updated: README, config example annotations removed,
      decisions 0004, measurements doc (binary size/cold start/RSS),
      benchmark report. No new dependency without justification.

---

## 17. Handoff to Phase 5

Phase 4 must leave these seams for external tool integrations:

| Asset | Phase 5 expectation |
|---|---|
| Cache key/schema | Fingerprint + active-probe entries fit `cache_entries` kinds and TTL classes without migration |
| Filter framework | Per-tool filter registration so each adapter ships parser + filter + envelope target + golden fixtures together |
| Evidence slices | Large scanner outputs slice-retrievable from day one; raw output never in context |
| Budget phases | Recon/analysis spend attributable per phase when scan workflows arrive |
| Benchmark tasks | Fixture-output recon task (B3-style) extends to recorded httpx/nmap outputs without harness changes |
| Routing | Cheap-tier summarization of compact scanner envelopes already formalized |

Boundary: no adapter code, no tool downloads, no fingerprint
producers in Phase 4 steps.

---

## 18. Sizing and sequencing rationale

Relative sizes: 4.1 M, 4.2 M, 4.3 M, 4.4 L, 4.5 M, 4.6 L, 4.7 S,
4.8 S, 4.9 L, 4.10 M. Overall **L**, matching PRD §22.

Sequencing logic: estimator before budgets (enforcement needs
bounded error), budgets before context selection (selection needs a
cap to fill), selection before compression (compress only what
selection cannot fit), filtering before cache (cache the final
envelope shape), routing/reporting after the mechanisms they
describe, benchmark last because it measures everything else. The
benchmark harness is deliberately not built first: a harness
measuring unbuilt mechanisms would produce exactly the invented
numbers this phase exists to replace with evidence. No calendar
timeline is promised; each step is independently testable and the
phase can pause between steps with the tree green.

---

## Appendix A — Configuration delta (Phase 3 → Phase 4)

| Key | Phase 3 state | Phase 4 state |
|---|---|---|
| `budgets.*` (all) | Display only | **Enforced** (D4-1…D4-4); defaults unchanged |
| `budgets.output_reserve_tokens` | — | New, default 1024 |
| `context.max_skills_per_task` | Live (2) | Unchanged |
| `context.compression_trigger_fraction` | Inert (0.75) | **Live** trigger (§7.3) |
| `context.recent_turns` | Live (8) | Unchanged floor (D4-8) |
| `context.max_context_tokens` | — | New, default from task budget |
| `cache.enabled/max_size_mb/*_ttl_hours` | Inert | **Live** (§9); defaults unchanged |
| `cache.tool_output_enabled` | — | New, default true |
| `--budget-tokens`, `--no-cache` | Reserved, error | **Live** |
| `--no-budget` | — | New, operator-only, audited |
| Exit code 4 | Reserved, never emitted | **Live** on hard budget stop |

## Appendix B — Worked example (target behavior, step 4.8)

```text
$ rustysec audit ./fixture-repo --budget-tokens 12000
rustysec: provider=api.groq.com model=openai/gpt-oss-20b tier=standard
          mode=audit autonomy=assisted budget task=12000 (override, audited)
[skill routed: hardcoded-secrets (score 100, deterministic)]
[tool fs_list . -> 42 entries grouped, envelope 210 est. tokens]
[tool fs_search "api[_-]?key" -> 3 matches in 2 files, envelope 340 est. tokens]
[cache hit: fs_hash config.toml, age 2h14m, disclosed]
[budget warning: analysis 9,840/12,000 task tokens (82%)]
...
[tokens in=9,412 out=618 cached=0 · est. cost $0.0009 · calls=4 ·
 cache hits=1 · budget remaining 1,970 task tokens]

$ rustysec usage --session <id>
calls=4 records=4 in=9412 out=618 cached=0 est. cost $0.0009
by phase: planning in=210 out=40 · analysis in=9202 out=578
cache: hits=1 misses=3 hit-rate=25% median-age=2h14m
budgets: task 10030/12000 (override) · session 10030/200000
estimator: median delta +6% vs provider (estimator v2, n=4)
```

Numbers above are illustrative shape only, not measured results.

---

## Approval

Approving this plan approves decisions D4-1…D4-16 as recommended.
Build then proceeds step by step (§5) with gates per step; the live
benchmark/smoke half of step 4.10 additionally needs a fresh Groq API
key supplied via environment variable at that time — never in chat,
and never the exposed Phase 1 key.
