# 0005 — Live-test findings and fixes (pre-Phase 5)

Date: 2026-12-10. Live evidence: Groq `openai/gpt-oss-20b`, 10 calls,
in=43,835 out=5,541 cached=4,096, est. cost $0.0046 (labeled estimate).
Estimator median input delta +0.1% vs provider-reported (n=8); prompt
cache reported once (cached=4,096). Simple chat OK. The audit runs
failed to produce a final answer (budget exhaustion; one empty
completion treated as success). **The PRD benchmark hypothesis
(≥40% fewer input tokens, ≥30% fewer calls) is not proven live.**
All fixes below are mock/offline-verified; live re-test needs a fresh
key via environment (never reuse an exposed key).

## Findings → root causes → fixes

1. **Audit scanned the cwd repo** (1,172 files). Root cause: roots were
   cwd + config roots + `--root` + audit path. Fix: `audit <path>`
   roots are the audit path + explicit `--root` only; chat unchanged.
   Script now also `cd`s into the fixture and pre-approves
   `--approve-class shell-template` for non-interactive runs.
2. **`instructions_dir = "instructions"` broke outside the repo.**
   Explicit relative values resolved against cwd and bypassed
   discovery. Fix: empty/unset auto-discovers (exe-relative ancestors,
   then `~/.config/rustysec/instructions`); an explicit relative value
   resolves against the config file that supplied it (leaf-origin
   tracking in the config loader), with discovery fallback and an
   error listing every searched path. Example config corrected.
3. **Initial context ~4,405 est. tokens; each step ~5,000 input.**
   Fixes are selection/narrowing, not deleting safety text:
   pin-only routing (pinned skill + dependencies; no auto-routed
   second skill — live run added `unrouted-canary`); scope-policy only
   with a network scope or bug-bounty mode (filesystem roots + gate
   summary remain in mode-summary; security-policy always loads);
   reporting-policy only on reporting intent (audit prompt reworded so
   "not a findings report" no longer triggers it); required tools only
   advertised (optional `fs_hash` dropped from schema context);
   reference slices only on explicit `--reference`, prefixed as
   already-loaded so the model does not invent `reference/<skill>/…`
   filesystem paths (one wasted live step); compact mode summary.
   Trade-off disclosed: local filesystem audit no longer carries the
   full scope/reporting policy text; Rust enforcement is unchanged and
   security/token/tool policies still load.
4. **No final answer within budget.** Fix: final-answer reserve — after
   evidence is gathered, a tool-proposing call runs only if one more
   final-synthesis call still fits (analysis/task/session); at the
   threshold the call becomes final-only (no tools advertised,
   explicit synthesis instruction, output capped 1,024; tool steps
   capped 1,536). If even that cannot fit, a deterministic summary is
   emitted and labeled. Analysis cap stays 20,000: at the slimmed
   ~2,948-token initial context a step is ≈3.2k input + ≤1,536 output,
   so 20k funds ~4 tool steps plus the reserved final call; inflating
   the cap would mask context cost instead of fixing it.
5. **Empty provider response was success** (exit 0, out=0). Fix: typed
   retryable `EmptyResponse` provider error (usage preserved,
   Retry-After already honored with 120s cap); agent loop also guards
   empty no-tool outcomes as provider error with nonzero exit.
6. **Cache hits = 0 on repeat** because model args differed. Fix:
   typed normalized args (defaults filled) from `prepare()`, path
   spellings canonicalized to the resolved in-scope path, canonical
   target, key-order canonicalization (existing), filter version
   bumped to `phase4-filter-v2`. Regex pattern text is deliberately
   not rewritten (whitespace/alternation can change semantics).
   Scope/approval-before-cache invariant unchanged. In-task dedup uses
   the same normalized args.
7. **Usage display compared all-time totals to per-task caps**
   (analysis 49,376/20,000). Fix: latest (or selected) session/task
   vs caps, phases scoped to the latest task, all-time totals labeled
   separately and never compared to a cap. JSON gains additive
   `budgets.latest_session`, `budgets.latest_task`, `budgets.all_time`,
   and per-phase `scope`.

## Context measurement (audit fixture, pinned skill)

Estimator-reported initial context: **4,405 → 2,948 est. tokens
(−33%)**, asserted < 3,200 in the mock e2e test. Segment chars after:
system 2,828; security-policy 3,705; token-policy 2,661; tool-policy
3,226; mode-summary 302; skill body 427; working-memory 234; user
prompt 236; tool schemas 898 (fs_read + fs_search only). Removed:
scope-policy (~3.2k chars), reporting-policy (~3.0k), second skill
body, keyword-loaded reference slice, optional tool schema.

## Remaining live re-test (fresh key)

1. Revoke the exposed key; create a fresh key; export via env only.
2. `cargo build --release -j 2 && ./scripts/live-smoke-phase-4.sh`
3. Pass: every audit prints a non-empty final answer; roots line lists
   only the fixture; only the pinned skill routes; repeat audit shows
   cache hits with age; usage latest-vs-all-time labels correct;
   estimator delta recorded in `docs/benchmark/phase-4-measurements.md`.
4. Only then evaluate the PRD token/call hypothesis live; until then
   it remains unproven and mock numbers must not be presented as live
   savings.
