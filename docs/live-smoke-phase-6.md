# Live verification — Phase 6 sessions, findings, memory

Status: **pending a fresh provider key**. All Phase 6 verification
so far is mock/fixture (mock provider, fake gitleaks, offline CLI
tests). This procedure is the only live check. Never paste a key in
chat or config; never reuse a previously exposed key (the Phase 1
Groq key must be treated as exposed).

## Prerequisites

- Release binary: `cargo build --release -j 2`
  (`TMPDIR=~/workspace/.tmp` on the VM).
- Tools installed by you (RustySec never installs/downloads):
  gitleaks ≥8 for the audit step; httpx ≥1 for the lab scan step.
- Fresh provider key in env only:
  `export RUSTYSEC_API_KEY=<fresh key>`
- Targets: **localhost lab fixture + planted-secret repo only**.
  No third-party live targets in project verification.

## Run

```sh
./scripts/live-smoke-phase-6.sh
```

The script refuses without `RUSTYSEC_API_KEY` (exit 2) and uses an
isolated throwaway `HOME`/data dir so it never touches operator
state. It runs:

1. `audit` the planted-secret repo with pinned `gitleaks_scan`
   (deterministic, one synthesis call) — finding becomes durable.
2. `session list` / `findings list` — session idle, finding
   unverified with evidence ID; planted secret never printed.
3. `memory add` a false-positive note for the fixture.
4. `session resume <id> "follow up…"` — resume context + memory
   injection disclosed; approvals not carried.
5. Repeat the audit in the resumed session (or a new session):
   findings dedup visible (`seen x2`, same durable ID), cache hit
   disclosed.
6. `findings export --format md`, `data status`,
   `data audit-verify`, `usage`.

## Pass criteria

- Planted secret value never appears in transcript, envelopes,
  findings, memory, exports, or logs.
- Resume restores working memory / prior summary / findings counts
  without resending a full transcript; status line shows transcript
  mode, resumed session, prior tokens, memory items injected.
- Repeat scanner run dedups to one finding row (`seen x2`).
- `data audit-verify` reports chain OK.
- Record provider/model, session IDs, token usage, and any defects
  in the phase deliverable. Mock benchmark numbers are not a live
  claim; this run is the measurement (plan §12).
