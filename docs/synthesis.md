# Chaining, prioritization, engagement synthesis (Phase 11 Wave F)

Plan: `docs/deep-hunting-plan.md` §9 + §12. Decision:
`docs/decisions/0014-phase-11-deep-hunting.md` (Wave F section).
State model: `docs/graph.md`, planner: `docs/hunt.md`, proof:
`docs/proxy.md`.

```sh
rustysec graph chains --engagement example            # correlation + proof state
rustysec graph chains --engagement example --validated
rustysec --json graph chains --engagement example
rustysec graph prioritize --engagement example        # transparent scores
rustysec engagement show example                      # synthesis summary line
rustysec report --engagement example --format md --out report.md
rustysec hunt --scope scope.toml --engagement example # chain intents + synthesis summary
rustysec tui                                          # screen 9 Engage; Enter = proof viewer
```

Everything in Wave F is deterministic Rust over the engagement
graph, coverage ledger, findings, and proof rows. It spends zero
LLM tokens, executes no tools, and asserts no coverage.

## Chaining / correlation (DH-18)

Deterministic rules over graph + findings produce chain hypotheses
(`chain/v1`, capped at 50, validated first):

| Rule | Links |
|---|---|
| `exposed-service-cve-endpoint` | service asset + CVE finding + endpoint asset, same host |
| `ssrf-internal-service` | SSRF finding + internal/loopback service or host asset |
| `idor-sensitive-endpoint` | IDOR finding + sensitive endpoint (admin/account/payment/…) |
| `secret-authenticated-surface` | secret-pattern finding + auth finding/endpoint, same host |
| `open-redirect-auth` | open-redirect finding + auth/login endpoint, same host |
| `same-host-multi-class` | ≥2 distinct vuln classes on one host (one link per class, cap 5) |

**Proof per link.** A chain is `validated` only when every finding
link is bound to recorded proof (proxy capture or validation-engine
evidence, DH-10) and at least one finding link exists. Asset links
are graph observations written after the policy gate; they are
labeled `asset-observed` and are never vulnerability proof.
Unproven links are listed under `missing_proof` with the exact
remediation (`proof bind` over a capture, or `findings validate`).
False-positive/rejected findings never form links. SSRF callback
receipt alone remains egress evidence, not exploitable-SSRF proof.

**LLM hypotheses** are accepted only through a Rust validator:
unknown finding/asset ids are dropped with disclosure, fewer than
two surviving links (or no finding link) rejects the hypothesis,
and proof state/status are recomputed from stored proof — a model
claim of "validated" is ignored. The LLM planner may propose
`chain` intents (read-only); execution is the deterministic
correlation above, so a model hypothesis can never mint proof.
The deterministic planner proposes a `chain` intent when ≥2
unverified findings exist; chain intents execute read-only with
zero tokens and no coverage assertion, skill-routed to report
skills when present.

## Transparent prioritization

Every open intent gets a disclosed score, shown in
`graph prioritize`, the TUI Engage screen, reports, and hunt plan
reasons:

```
score = asset_value (0–25) + coverage_gap (0–25)
      + signal_strength (0–35) + cost_efficiency (0–15)
```

- `asset_value`: asset kind table (sensitive endpoint 25,
  parameterized endpoint/parameter 22, endpoint/service 20,
  host/subdomain 15, domain 12, technology/package 10, file 8).
- `coverage_gap`: cell state (untested 25, finding 20, queued 15,
  validated 5, tested-clean/false-positive/not-applicable 0;
  exploration without a class 12).
- `signal_strength`: base priority scaled to 0–35, +5 when an
  unverified finding sits on the asset (capped).
- `cost_efficiency`: risk class (read-only/passive 15,
  network-active 10, intrusive 5) with a disclosed envelope-token
  cost estimate.

The planner consumes the score: deterministic and LLM proposals
have their stored priority recomputed by Rust from these
components (the model's priority is only the signal input), so
ordering is never a black box. Approving an intent remains queue
state only; intrusive tool calls stay approve-each at the gate.

## Coverage / proof summary

Synthesis reports applicable vs tested coverage cells
(asset × class × {unauthenticated, authenticated}; tested-clean
means tested with evidence, not secure), per-class tested counts,
cell-state counts, validated findings with proof-bound percentage,
findings with proof, proof rows, and latest retester verdicts.

## Reporting

`report --engagement <name|id>` filters findings to the engagement
and embeds the synthesis (coverage ledger, proof/retest, chains
with per-link proof state, prioritized intents) in Markdown, HTML,
and JSON (`report/v1.synthesis`). CSV/SARIF remain finding-row
formats. Bug-bounty reports carry validated chains and proof
counts only; the coverage matrix and intent queue are internal
and stripped. Narrative grounding accepts chain ids only when
they exist in the synthesis; invented chain ids are rejected.

## TUI engagement view + proof viewer

Screen 9 (`Engage`): coverage summary + per-class matrix, budget
gauge, proof/chain counts, and the prioritized intent queue with
scores. `Enter` opens the proof viewer (selected intent score
reasons, chains with per-link proof state, bound proof rows with
redacted verbatim quotes and retest verdicts). `A` approve /
`S` skip an intent through the same confirm modal discipline
(arming delay, Enter never confirms); `[`/`]` switch engagement.
Finding detail also shows bound proof rows. CLI parity:
`graph chains|prioritize`, `intent approve|skip`, `proof list`.

## Benchmark (§12, mock)

`rustysec benchmark --mock` includes a Phase 11 deep-hunting
scenario over a deterministic fixture engagement (27 assets,
4 findings): assets by kind, coverage tested %, proof-bound %,
chains validated/unverified, false promotions, planner tokens per
dispatch (deterministic 0 by construction; LLM digest estimated),
planner tokens per validated finding, duplicate intents on resume
(real storage dedup), prioritized-intent and synthesis sizes.
ARTEX is not run or measured; "exceed" remains mechanism parity
(coverage ledger + proof binding + retester) plus typed-only
execution, with lower tokens vs ARTEX unmeasured. See
`docs/benchmark/phase-11-measurements.md`.
