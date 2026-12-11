# Decision 0008 — Phase 6 memory, storage, and session management

Date: 2026-12-10. Status: implemented (mock-verified; live run
pending a fresh provider key, `docs/live-smoke-phase-6.md`).
Rizky approved the Phase 6 plan and defaults D6-1…D6-18
(`docs/phase-6-plan.md` §3). Storage layer landed first as commit
`c37c6f7` (migration 0004 + storage API, Step 6.1); this record
covers Steps 6.2–6.8 (CLI/agent/context integration).

## Defaults implemented as approved

- D6-2 transcript summary-by-default (redacted, 2,000-char cap),
  full opt-in (`--store-transcript`), `off` stores no prompt/answer
  text; mode disclosed in the status line; checkpoint (task summary
  + working-memory snapshot) on every termination with an outcome,
  including budget/provider/interrupt and plain chat.
- D6-3 resume scope safety: stored scope hash re-validated before
  the API-key check and any LLM call; mismatch exits 3; scan resume
  without matching scope exits 3; chat/audit resume without scope
  is local-only (network-active blocked in the gate, disclosed).
  Approvals never carry: the gate is built fresh from this run's
  flags only. Mode/autonomy restore from the session unless
  explicitly overridden on the command line.
- D6-4 cumulative session budget (seeded from usage, plain chat
  included); exhausted resume exits 4 with a deterministic summary
  and zero provider calls until `--budget-tokens` (session cap for
  the run becomes prior usage + raise) or `--no-budget`, both
  audit-logged as `budget_override`.
- D6-5/D6-6/D6-7 findings: fingerprint dedup in storage, envelope
  IDs rewritten to durable IDs via an agent `finding_sink` seam
  (guided + model-mediated + cache-hit envelopes, before context/
  history/events), status workflow operator-only, `finding/v1`
  unchanged with provenance outside the exported object (exports
  whitelist schema keys; seen-count note lives in envelope summary
  + `data.durable_findings`, not inside the finding object).
- D6-8/D6-9/D6-10 memory: explicit writes only, trust labels +
  provenance rendered in a priority-10 droppable segment (below
  skill 6 / working memory 8 / resume 9; drops first under budget
  pressure), deterministic keyword retrieval with config caps,
  secret-pattern writes rejected, use-count/last-used tracked.
- D6-12 retention enforced via `data prune` dry-run/`--apply`;
  findings/memory never auto-pruned.
- D6-13 audit hash chain + `data audit-verify`, honest-scope
  wording in `docs/storage.md` (tamper-evidence, not proof against
  the machine owner).
- D6-14 no encryption at rest in Phase 6; documented honestly.
- D6-15 deletion semantics as tabled in plan §8.5; no secure-erase
  claim; `data vacuum` offered.
- D6-16 zero new dependencies (also zero new crate dependencies:
  the CLI reaches working-memory types through the existing
  `rustysec-agent` re-export). FTS5 not used; retrieval scoring is
  Rust over candidate rows. Backup uses `VACUUM INTO` (no rusqlite
  feature flip).
- D6-17 WAL + busy handling (storage layer, Step 6.1).
- D6-18 projects keyed by scope hash / canonical audit-root hash /
  cwd hash (manual); only hashes stored.

## Deviations and build-time decisions

1. **Agent-proposed memory approval UX deferred.** D6-8 allows an
   agent proposal approved by the operator; Phase 6 ships the
   explicit operator paths (`memory add`, REPL `/remember`) and
   proves tool/model output writes nothing (tests). A typed
   proposal tool/approval flow is deferred rather than hacked via
   final-text markers; `trust=confirmed-observation` storage support
   exists for it. Recorded here per plan §3 deviation rule.
2. **Project-mismatch on resume warns + audits instead of an
   interactive confirm.** If the computed project differs from the
   session's project, resume keeps the session project (memory
   stays with the original engagement), discloses in the status
   line, and audit-logs `project_mismatch`. Only a scope-hash
   mismatch blocks (exit 3). This fails safe for memory bleed
   without a new prompt path; revisit if operators hit it.
3. **Audit FK rebuild (Step 6.1, storage layer):** migration 0004
   rebuilds tables whose foreign keys would otherwise cascade into
   audit/session deletion paths, so deletion records and findings
   survive session deletion as §8.5 requires. See commit `c37c6f7`.
4. **Session finish semantics:** process exit moves the session to
   `idle` (resumable), never `closed`; `archived` is operator-set
   and resume reactivates. Pre-Phase-6 `closed` rows remain readable
   and resumable.
5. **Rule-ID extraction is best-effort from adapter title
   conventions** (explicit rule/template fields first; gitleaks
   `Hardcoded secret pattern: <rule>`; semgrep/nuclei
   `<rule>: <message>`), because `finding/v1` carries no rule field
   and D6-7 forbids schema drift. Fingerprint inputs stay
   conservative; cross-tool merge remains operator-only.
6. **Imported usage totals are informational**, not re-imported as
   usage rows (would double-count budgets). Imported findings in
   `validated/reported/resolved` without evidence are downgraded to
   `unverified` and counted in the import result.
7. **Resume/memory segments are injected on the first task of a
   process** (resume) / per prompt (memory); REPL follow-ups rely
   on in-process history instead of re-injecting resume context.

## Measurements (mock only)

Mock benchmark (`rustysec benchmark --mock`, deterministic,
repeatable; `docs/benchmark/phase-4-report.md` regenerated with the
Phase 6 section):

- Resume/memory scenario: cold 4,387 est. input tokens / 3 calls
  (script assumption: 2 re-derivation steps + final), naive
  full-history 3,850 / 1, resume+memory 1,602 / 1.
  Resume vs cold −63.5% input; resume vs naive −58.4% (≥40% target
  met **in mock**).
- Existing totals unchanged: baseline 99,715 / 27 calls, Phase 3
  35,997 / 22, optimized 29,362 / 18; multi-step call reduction
  still −22.2% (target not met in mock, as before).

These are mock-measured context/call numbers under disclosed script
assumptions. The PRD §24.3 hypothesis remains **not proven live**;
the gated live procedure is `docs/live-smoke-phase-6.md` (fresh key
only, localhost lab).

## Acceptance mapping

AC-10 two-process resume e2e (mock provider, separate processes);
AC-9 exhausted-resume exit 4 zero provider calls + checkpoint;
AC-12 poisoned-memory context test (priority/droppable/labels,
drops first, security segment stays); AC-13 secret fixtures absent
from envelopes/provider/findings/memory/export; AC-14 benchmark
scenario above; AC-15 offline session/findings/memory/data commands
with versioned `--json` and §9 exit codes; AC-16 findings export
JSON (`finding-export/v1` + provenance) and Markdown with
unverified explicitly marked. FR-CTX-3/FR-CTX-4/FR-SEC-4 and
SEC-6/7/8 per plan §11.6.
