# Live smoke — Phase 8 reporting

Status: **pending a fresh provider key** for the narrative part.
Deterministic reporting needs no key and is covered by offline
tests. Never paste a key in chat/config; never reuse an exposed
key — export a fresh key via environment only.

## Prerequisites

- Release binary: `cargo build --release -j 2`
- Provider config at `~/.config/rustysec/config.toml` (endpoint +
  model names; no key stored).
- Fresh key: `export RUSTYSEC_API_KEY=…` (environment only).
- Findings in the store (e.g. from the Phase 5/6 lab fixtures).

## Run

```sh
./scripts/live-smoke-phase-8.sh
```

The script generates deterministic reports (Markdown/HTML/JSON),
runs `report check`, then one executive narrative call under the
reporting budget and prints usage.

## Pass criteria

- Deterministic reports contain no secret values; unverified
  findings only in the UNVERIFIED appendix.
- Narrative is either grounding-accepted (labeled AI-drafted,
  diff sidecar written) or rejected with deterministic fallback —
  never silently edited, never inventing IDs/assets/severities.
- `rustysec usage` shows the narrative call under the reporting
  phase; `data audit-verify` passes after `report_exported`.
- Record date, model, narrative tokens/cost, and validator outcome
  in `docs/benchmark/` labeled live. The PRD §24.3 hypothesis
  remains unproven live until the broader live benchmark runs.
