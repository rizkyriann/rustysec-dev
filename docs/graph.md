# Engagement graph, coverage ledger, intents (Phase 11 Wave A)

Plan: `docs/deep-hunting-plan.md` §4. Decision:
`docs/decisions/0014-phase-11-deep-hunting.md`.

An **engagement** binds a scope-file hash to durable hunting state:
an asset graph (domain/subdomain/host/service/endpoint/parameter/
technology/file/package), an exploration log (one row per gated
execution), a coverage ledger (**asset × vuln-class × auth-state**),
and typed **intents** (the unit of autonomous work for Wave B).

```sh
rustysec engagement new --name example --scope-file scope.toml --budget-tokens 200000
rustysec scan example.com --scope scope.toml --engagement example
rustysec graph assets --engagement example
rustysec graph coverage --engagement example
rustysec graph gaps --engagement example            # untested applicable cells
rustysec graph exploration --engagement example
rustysec intent list --engagement example
rustysec intent propose --engagement example --kind validate \
  --asset <asset-id> --vuln-class sqli --auth-state authenticated:alice \
  --risk-class intrusive
rustysec intent approve <intent-id>
rustysec engagement export example --out example-engagement.json
rustysec graph chains --engagement example       # Wave F, see docs/synthesis.md
rustysec graph prioritize --engagement example   # transparent scores
```

Rules that matter:

- Graph writes are deterministic Rust from **pre-cap parser
  observations** of all 11 adapters, after scope/approval/rate
  gates and evidence storage, before any LLM sees the envelope.
  Blocked and cache-hit executions never write.
- `--engagement` verifies the run's scope hash against the
  engagement before any provider/tool call (mismatch exits 3).
- Coverage is derived from evidence only. `tested-clean` means
  "tested with evidence", never "secure". Auth states:
  `unauthenticated`, `authenticated`, `authenticated:<profile>`.
- Approving an intent does not approve tool calls; intrusive
  execution remains approve-each at the policy gate.
- Exports are target-sensitive: redacted, `0600` when written to a
  file, audit-logged. Archived engagements retain data, refuse
  writes, and prune only under `data prune` retention.
