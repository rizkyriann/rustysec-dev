# Decision 0009 — Phase 8 reporting (defaults approved, deviations)

Date: 2026-12-10. Rizky approved the Phase 8 plan defaults
D8-1…D8-18 and build ("Setujui defaults Phase 8 dan build").
Phase 7 skill authoring remains skipped by his standing
instruction; Phase 8 depends on no authored skills.

## As built

- New crate `rustysec-report` (PRD §28), dependency direction
  `cli → report → (core, storage, token)`, provider-free.
  `report/v1` model + `schemas/report.schema.json`; renderers
  Markdown/JSON/HTML/CSV/SARIF; CVSS 3.1 calculator; remediation
  mapping; placeholder template engine; narrative compact
  projection + grounding validator + diff; workflow definitions.
- CLI: `report` / `report check`, `workflow list|run`,
  `findings cvss|cite`; `[reporting]` config defaults;
  `report_exported` hash-chained audit event; atomic 0600 writes;
  redaction gate blocks by default (D8-12).
- Zero new dependencies (D8-15). No migration: citations live in
  finding `detail_json` beside `finding/v1` references; CVSS
  columns already existed.
- Mock benchmark gains a Phase 8 reporting scenario (deterministic
  0 calls by construction; narrative projection sizes; adversarial
  narrative rejected). Mock only — PRD hypothesis still unproven
  live; narrative live measurement pending a fresh key
  (`docs/live-smoke-phase-8.md`).

## Deviations / interpretations

1. **Operator-defined workflow templates deferred** (plan §7.5
   evaluation): built-ins only until operator templates can be
   validated as strictly as built-ins. Recorded here per plan.
2. **Narrative skill pinning** resolves `--skill` by directory
   lookup under the configured skills dir (body capped, treated as
   data). Full Phase 3 routing/trust validation for narrative
   context is not wired; the pinned skill is operator-chosen and
   cannot affect grounding validation, budgets, or scope.
3. **Narrative usage attribution** uses a dedicated session/task
   so reporting-phase spend reconciles in `usage`; it does not
   consume the reported session's budget.
4. **Methodology tool versions** are not probed at report time
   (version probes can be slow, e.g. semgrep); runs/cache/blocked
   counts come from tool executions. Versions remain available via
   `tools doctor`.
5. **Evidence cache age** is disclosed when present in metadata;
   cache-age is not persisted per evidence row, so reports
   generally show capture time only.
6. **Open questions (plan Appendix C)** resolved with defaults:
   interactive output to dated file, generic bug-bounty format,
   narrative tier from config (executive standard / polish cheap),
   operator workflow templates deferred (above).
7. Redactor extended with `private_key`/`client_secret`
   assignment keys (SEC-6 hardening found by the gate corpus).
