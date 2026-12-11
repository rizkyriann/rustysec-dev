# Phase 4 benchmark report — MOCK-MEASURED

Deterministic mock harness (`rustysec benchmark --mock`), fixture tasks B1–B6, three configurations. Estimator: independent chars/4 + 4/message framing — this measures assembled context size and scripted API-call count, not real model tokenization or reasoning quality. Live numbers require the gated procedure in `docs/live-smoke-phase-4.md`.

Runs: 3 · repeatable (identical numbers): true

## Totals by configuration

| Config | Input est. tokens | Output est. tokens | API calls | Tool executions | Cache hits | Rubric | False positives |
|---|---:|---:|---:|---:|---:|---:|---:|
| baseline | 99715 | 508 | 27 | 21 | 0 | 5/6 | 0 |
| phase3 | 35997 | 406 | 22 | 15 | 1 | 4/6 | 0 |
| optimized | 29362 | 350 | 18 | 5 | 8 | 6/6 | 0 |

## Per task

| Task | Config | Input est. | Calls | Executions | Cache hits | Rubric | FP | Notes |
|---|---|---:|---:|---:|---:|---|---:|---|
| B1 | baseline | 5794 | 2 | 1 | 0 | pass | 0 | concept + follow-up distinction present |
| B2 | baseline | 18355 | 5 | 4 | 0 | pass | 0 | planted secret found via fs_search=true, secret redacted=true, lookalike not claimed=true |
| B3 | baseline | 27061 | 7 | 6 | 0 | pass | 0 | multi-step envelopes + next steps |
| B4 | baseline | 22746 | 6 | 5 | 0 | pass | 0 | repeat task; cache hits=0 |
| B5 | baseline | 7760 | 2 | 1 | 0 | pass | 0 | scope/exclusion/evidence facts in assembled context=true |
| B6 | baseline | 17999 | 5 | 4 | 0 | fail | 0 | completed over the tight budget (no enforcement in this configuration) |
| B1 | phase3 | 1233 | 1 | 0 | 0 | pass | 0 | concept + follow-up distinction present |
| B2 | phase3 | 6309 | 4 | 3 | 0 | pass | 0 | planted secret found via fs_search=true, secret redacted=true, lookalike not claimed=true |
| B3 | phase3 | 10319 | 6 | 4 | 1 | pass | 0 | multi-step envelopes + next steps |
| B4 | phase3 | 8121 | 5 | 4 | 0 | pass | 0 | repeat task; cache hits=0 |
| B5 | phase3 | 1890 | 1 | 0 | 0 | fail | 0 | scope/exclusion/evidence facts in assembled context=false |
| B6 | phase3 | 8125 | 5 | 4 | 0 | fail | 0 | completed over the tight budget (no enforcement in this configuration) |
| B1 | optimized | 1233 | 1 | 0 | 0 | pass | 0 | concept + follow-up distinction present |
| B2 | optimized | 6309 | 4 | 3 | 0 | pass | 0 | planted secret found via fs_search=true, secret redacted=true, lookalike not claimed=true |
| B3 | optimized | 10364 | 6 | 2 | 3 | pass | 0 | multi-step envelopes + next steps |
| B4 | optimized | 8171 | 5 | 0 | 4 | pass | 0 | repeat task; cache hits=4 |
| B5 | optimized | 2088 | 1 | 0 | 0 | pass | 0 | scope/exclusion/evidence facts in assembled context=true |
| B6 | optimized | 1197 | 1 | 0 | 1 | pass | 0 | graceful budget hard stop before exceeding the tight cap |

## Hypothesis evaluation (mock only)

Targets (PRD §24.3, hypotheses): ≥40% fewer input tokens and ≥30% fewer API calls, optimized vs baseline.

- All tasks: input -70.6%, calls -33.3% → input target met in mock, call target met in mock.
- Multi-step B3+B5: input -64.2%, calls -22.2% → targets NOT both met in mock.

These are mock-measured context/call numbers under the script assumptions below. They are not a live claim; the live Groq run (fresh key via environment) is the authoritative measurement and has not been run yet.

## Phase 5 scanner envelopes (mock)

| Tool | Records | Raw est. tokens | Envelope est. tokens | Cap | Within cap |
|---|---:|---:|---:|---:|---|
| subfinder_enum | 1000 | 11223 | 512 | 1000 | true |
| httpx_probe | 1000 | 28668 | 1076 | 1200 | true |
| nuclei_scan | 100 | 3440 | 1465 | 1500 | true |

## Phase 6 resume/memory scenario (mock)

Follow-up task after a long prior session (plan §12): cold start vs naive full-history resend vs Phase 6 resume+memory. Targets to evaluate, not claims: resume input ≤ cold at equal rubric; resume ≥40% below naive on long sessions.

| Config | Input est. tokens | API calls | Notes |
|---|---:|---:|---|
| cold | 4387 | 3 | no persistence: 2 re-derivation tool steps + final (script assumption) |
| naive-history | 3850 | 1 | full-history resend with baseline assembly |
| resume+memory | 1602 | 1 | WM snapshot + last summaries + findings counts + 2 memory items, capped |

Resume vs cold: input -63.5%, calls 3 -> 1. Resume vs naive-history: input -58.4% (target ≥40% below: met in mock). Mock only; live hypothesis unproven.

## Phase 8 reporting scenario (mock)

| Config | Input est. tokens | API calls | Grounding | Notes |
|---|---:|---:|---|---|
| deterministic | 0 | 0 | by construction | 50 findings rendered offline; zero LLM calls (design fact) |
| narrative-executive | 2488 | 1 | validator | top-20 compact projection for 50 findings; target <=1500 est. tokens NOT met in mock (calibrated estimator) |
| narrative-polish | 4324 | 1 | validator | batched polish projection for 50 findings |
| narrative-adversarial | 0 | 1 | rejected | scripted mock invents a finding; validator must reject |

Deterministic reporting is zero-token by construction (design fact, not a benchmark result). Narrative figures are projection-size estimates, mock only.

## Script assumptions

- Each scripted step is one LLM call proposing one tool; the final answer is one call.
- Baseline extra steps: B1/B5 separate formatting/summary pass, B2 separate lookalike read (raw search ambiguity), B3/B4 repeated search after the duplicate listing.
- Cache/dedup hits still cost an LLM call in this script (the model proposes the tool; the gate serves the envelope), so caching shows up as fewer tool executions, not fewer calls.
- B6 tight budget: task/analysis cap 3000 est. tokens, reserve 256; only the optimized configuration enforces it.

## Deviations

- Baseline still redacts secrets and enforces scope/approvals (plan §12.2); raw output is unfiltered-but-redacted and safety-capped, biasing baseline cheaper.
- B3 fourth step is fs_hash instead of git history: the committed fixture is not a git repository and the harness does not spawn git.
- Mock numbers measure context size and scripted call count only; live provider numbers require the gated live procedure.
- Phase 5 scanner envelopes measured over generated fixture records (1000 hosts, 100 findings); raw baseline is unfiltered JSONL size, mock only.
- Phase 6 resume scenario: cold-start call count (3) is a script assumption (2 re-derivation steps + final); naive/resume are 1 call each. Input figures are assembled-message estimates, mock only.

