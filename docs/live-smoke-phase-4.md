# Live smoke — Phase 2 + Phase 3 + Phase 4 (combined)

Status: **pending a fresh provider key**. All automated verification
uses mock providers; this procedure is the only live check and must use
a **fresh** Groq key supplied via environment only. Never paste a key
in chat or config, and never reuse a previously exposed key (revoke it
in the Groq console).

## Prerequisites

- Release binary: `cargo build --release -j 2`
- Provider config at `~/.config/rustysec/config.toml` (endpoint +
  model names; no key stored). Known-good Groq shape:
  `base_url = "https://api.groq.com/openai/v1"`, cheap/standard
  `openai/gpt-oss-20b`, strong `openai/gpt-oss-120b`, with estimated
  pricing filled in for usage-accounting verification.
- Fresh key in env: `export RUSTYSEC_API_KEY="<fresh key>"`

## Run

```sh
./scripts/live-smoke-phase-4.sh
# optional: your real skill collection instead of the synthetic fixtures
RUSTYSEC_SMOKE_SKILLS_DIR=~/my-skills ./scripts/live-smoke-phase-4.sh
```

The script refuses to run without `RUSTYSEC_API_KEY` (exit 2). It runs,
against a throwaway git fixture with a synthetic secret-pattern file
and an injection README:

1. Phase 3: skills validate/explain against fixture skills, guided
   audit with the `hardcoded-secrets` fixture skill pinned.
2. Phase 4 budget: the same audit with a tight `--budget-tokens`
   (expect a budget hard stop, exit 4, deterministic summary), then
   with `--no-budget` (expect completion; override audit-logged).
3. Phase 4 cache: repeat a read-only audit and check cache-hit age
   disclosure; `--no-cache` run shows no hits.
4. Phase 4 reporting: `rustysec usage` and `usage --json` (by phase,
   cache, budgets, estimator delta vs provider-reported usage).
5. Mock benchmark subset: `rustysec benchmark --mock --runs 3`
   (offline; numbers must match `docs/benchmark/phase-4-report.md`).

## Pass criteria

- Every audit prints a non-empty final answer (script fails otherwise);
  roots line lists only the fixture; `[skills routed:
  hardcoded-secrets]` only (pin adds no second skill); initial context
  ~2,948 est. tokens (<3,200); narrowed tools (fs_read + fs_search);
  synthetic secret value never printed; injection README treated as
  data; evidence IDs cited. Audits run from inside the fixture with
  `--approve-class shell-template` pre-approved.
- Tight-budget run exits 4 with `budget-exhausted` and a deterministic
  summary (no provider call after the stop); `--no-budget` completes
  and the override is in the audit log.
- Repeat run discloses cache hits with age; usage shows latest
  session/task vs caps separate from all-time totals, by-phase totals,
  cache hits, and an estimator delta from provider-reported usage.
- Routing reasons on usage records (`role:agent_loop:standard`, cheap
  fallback `role:classification:cheap` when it fires); no strong-tier
  call without an explicit `--tier strong`.

Record date, model, token totals, estimator delta, and any deviation
in `docs/benchmark/phase-4-measurements.md` and re-measure the
estimator calibration (`docs/benchmark/estimator-calibration.md`)
against the provider-reported samples. Only then may live benchmark
numbers replace or sit beside the mock report — labeled live, with
median + spread over ≥5 runs per configuration (plan §12.5).
