# Live verification — Phase 5 external adapters

Status: **pending installed tools + fresh provider key**. All Phase 5
verification so far is mock/fixture (fake binaries, recorded JSONL).
This procedure is the only live check. Never paste a key in chat or
config; never reuse a previously exposed key.

## Prerequisites

- Release binary: `cargo build --release -j 2`
- Tools installed by you (RustySec never installs/downloads):
  gitleaks ≥8, semgrep ≥1 with local rules in
  `tools.semgrep_rules_dir`, subfinder ≥2, httpx ≥1, nuclei ≥3 with
  user-installed templates (`tools.nuclei_templates_dir` or default).
- Fresh provider key in env: `export RUSTYSEC_API_KEY=...`
- Targets: **localhost lab fixture + planted-secret repo only**.
  No third-party live targets in project verification (D5-16).

## Step 0 — verify flag spellings (Appendix C)

For each installed binary, check `--help` for the injected flags
recorded in `docs/decisions/0006-phase-5-decisions.md` (gitleaks
`--redact` report coverage, semgrep `--metrics=off`, httpx
`-follow-redirects=false`/`-deny`, nuclei `-ni -or -ot
-disable-redirects -exclude-hosts -etags`, subfinder `-oJ -pc`).
Record exact versions; fix spellings in code before proceeding if
any differ.

## Run

```sh
./target/release/rustysec tools doctor
./scripts/live-smoke-phase-5.sh
```

The script refuses without `RUSTYSEC_API_KEY` (exit 2), builds a
throwaway planted-secret repo and a localhost scope file, then runs:
tools doctor, audit with pinned gitleaks+semgrep, scan of the lab
target with pinned httpx (pre-approved network-active class), a
repeat scan, and `usage`. Guided pins execute deterministically in
Rust before one synthesis call (decision 0007); the script asserts
the planted secret never prints and the repeat scan discloses
`cache hits=1`.

## Pass criteria

- `tools doctor` reports real versions/paths for installed tools.
- Audit findings cite evidence IDs; the planted secret value never
  appears in transcript, envelope, or logs.
- Scan completes with a non-empty final answer; only in-scope hosts
  in envelopes; rate flags visible in audit records.
- Repeat scan discloses cache hit + age (script-asserted); each
  guided run makes exactly one synthesis LLM call and the model
  never sees the scope file path.
- Record date, tool versions, token totals, envelope sizes, and any
  deviation in `docs/decisions/0006-phase-5-decisions.md`. Only then
  may live numbers sit beside the mock benchmark — labeled live.
