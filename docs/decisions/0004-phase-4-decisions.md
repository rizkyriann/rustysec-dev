# 0004 — Phase 4 decisions (Token Optimization Engine + Benchmark)

Date: 2026-12-10. Status: implemented (mock-verified; live smoke
pending a fresh key). Plan: `docs/phase-4-plan.md` (decisions
D4-1…D4-16 approved as recommended). This record covers implementation
choices and deviations; the plan remains authoritative for D4 wording.

## Implemented as planned

- Estimator (D4-5): class-coefficient heuristic, versioned
  `estimator/v2-class-coeff-1`, +15% pre-flight margin only. No
  tokenizer dependency, no new external dependencies at all.
- Budgets (D4-1…D4-4): session/task/phase counters seeded from
  storage, pre-flight refusal + post-call stop, soft warning once per
  budget, exit 4 live, `--budget-tokens` (phase caps scale, 500 floor)
  and `--no-budget` operator-only and audit-logged
  (`budget_override`/`budget_warning`/`budget_exhausted`). Plain chat
  is budget-enforced like the agent loop. Classification and
  skill-routing fallbacks are charged to `planning` with a 200-token
  output reserve (the call's explicit cap, plan §6.2).
- Context (D4-6…D4-8): new `rustysec-context` crate,
  `assemble_budgeted` with the D4-7 drop/compress order, disposition
  manifest, deterministic extractive compression into structured
  working memory, mandatory-overflow hard stop (exit 4). Assembly cap
  is `context.max_context_tokens` or the task budget.
- Filtering/slices (§8): per-tool envelope filtering depth and the
  typed, session-confined, redacted `evidence_slice` tool.
- Cache (D4-9…D4-11): migration 0003 `cache_entries`, content+scope
  keyed tool-output/file-hash cache, lookup after scope+approval,
  TTL outer bounds, LRU eviction at `cache.max_size_mb`, `--no-cache`
  bypass, age disclosure, poisoned-row eviction. Fingerprint cache is
  schema-ready with no producer (Phase 5); analysis cache deferred
  (Phase 8).
- Routing (D4-12): role→tier table in `rustysec-token::route`;
  classification/routing fallback cheap, loop standard, strong only
  via explicit user tier. Every usage record carries `routing_reason`
  (e.g. `role:agent_loop:standard`, `user-override:strong`) and the
  pre-flight `est_input_tokens` for estimator-delta reporting.
- Usage depth (§11): by phase, by task (`--session`), cache
  hits/entries/bytes, budget consumption vs caps, estimator delta;
  additive `--json` fields `by_phase`/`by_task`/`cache`/`budgets`/
  `estimator`. REPL `/budget`; status lines show budget remaining and
  cache hits.
- Benchmark (D4-14…D4-16): hidden `rustysec benchmark --mock`
  subcommand, refused without `--mock`/`--live` acknowledgement,
  baseline profile harness-only (no chat flag), fixture tasks B1–B6,
  repeatability asserted, report in `docs/benchmark/phase-4-report.md`
  labeled MOCK-MEASURED.

## Deviations and implementation choices

1. **Context crate depends on providers/tools types.** Plan §4.1 said
   context depends on core+token+skills and must not depend on
   providers. In practice `Message`/`ToolCallProposal` (providers) and
   `CompactToolResult` (tools) are the assembly currency; moving those
   types to core was out of scope for this chunk. The dependency is
   type-only (no provider/tool execution), documented in
   `crates/rustysec-context/Cargo.toml`. No cycle: agent → context →
   (providers, tools); the policy gate still never depends on
   provider code.
2. **Approval prompt cache status is post-approval disclosure.**
   Cache lookup happens after the approval decision (plan §9.2), so
   the approval prompt cannot know hit/age in advance without a
   pre-approval lookup that could leak cache state to a denied call.
   The envelope and tool-result line disclose `cached` + age after
   approval instead. The prompt's `cached` field exists and is always
   false at prompt time.
3. **`fs_hash` cache kind.** Hash results cache under the `file-hash`
   kind (D4-9) with the file content hash in the key, so a changed
   file is a different key (miss), never a stale hash.
4. **Estimator calibration is synthetic.** The calibration fixture
   reference counts are hand-estimated, disclosed in
   `docs/benchmark/estimator-calibration.md`; they are not
   provider-reported. Coefficients must be re-measured against live
   samples when the live smoke runs.
5. **In-task dedup reconciled with the persistent cache.** The Phase 2
   in-memory dedup stays in front of the gate cache: same-task repeats
   are served by dedup (audited via `record_cached`), cross-task
   repeats by the persistent cache. Both disclose `cached` + age.
   Baseline profile disables both.
6. **Parse cache wired for instructions only.** Instruction loading
   uses the in-memory parse cache keyed by path + per-file mtime +
   content hash (`--no-cache` bypasses). Skill discovery parsing is
   not cached: `scan_roots` re-reads frontmatter prefixes, which is
   already cheap (see Phase 3 measurements), and caching it would
   need freshness semantics beyond stat checks. Documented deviation
   from D4-9's "skill/instruction parse cache".
7. **Cache hit rate in standalone `usage`.** Misses are tracked per
   run only and not persisted (no column in the §9.3 schema), so
   `rustysec usage` reports persisted hits/entries/bytes and labels
   the hit rate unavailable instead of inventing it. REPL `/budget`
   and status lines show the run's hits/misses and hit rate.
8. **Post-call breach on a final answer.** The answer is preserved
   but the task terminates `budget-exhausted` (exit 4) so callers do
   not keep spending; plain chat mirrors this.
9. **Context cap vs analysis cap.** The assembly cap derives from the
   task budget (plan Appendix A), which can exceed the analysis phase
   cap; the pre-flight check then refuses with the phase budget named.
   Compression triggers at `compression_trigger_fraction` of the
   assembly cap.
10. **Benchmark script assumptions.** Call counts come from the
    disclosed per-task script in the report (baseline extra steps are
    script assumptions, not measurements). Cache/dedup hits still cost
    an LLM call in the script, so caching shows as fewer tool
    executions, not fewer calls. B3's fourth step is `fs_hash`, not
    git history (fixture is not a git repo; the harness spawns no
    git). Baseline remains redacted/policy-gated (§12.2).
11. **Live benchmark not automated.** `benchmark --live` refuses
    without a fresh key in the environment (exit 2) and, with one,
    directs to the live-smoke procedure so live numbers are recorded
    from real runs only. No live numbers exist yet; the mock report
    must not be quoted as a live result.
12. **Optimization profiles.** `OptimizationProfile {Baseline, Phase3,
    Optimized}` in the agent config; normal chat always uses
    `Optimized`. Phase3 profile (no budgets/cache/compression, dedup
    kept) exists for benchmark attribution (§12.1).

## Verification

Mock/offline only: workspace tests, clippy `-D warnings`, fmt check,
release build + measurements (`docs/benchmark/phase-4-measurements.md`),
mock benchmark report (`docs/benchmark/phase-4-report.md`), offline
smoke (usage/config/skills/scan stub/chat without key/benchmark
refusals). Live Phase 2+3+4 smoke pending a fresh Groq key via
environment — `docs/live-smoke-phase-4.md`,
`scripts/live-smoke-phase-4.sh`. The Phase 1 key was exposed in chat
and must never be reused.
