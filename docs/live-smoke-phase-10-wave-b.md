# Live verification — Phase 10 Wave B (ffuf, whatweb, trivy)

Status: **pending operator-installed ffuf/whatweb/trivy + fresh
provider key**. Wave B verification so far is mock/fake-binary
only. This procedure is opt-in and is the only live check. Never
paste a provider key or session cookie into chat, argv, or config;
never reuse a previously exposed provider key.

## Safety boundaries

- Targets: **localhost lab only** for project verification. DVWA,
  if used, stays bound to `127.0.0.1:8080` and is never
  network-exposed.
- Scope file must allow only the lab target (for example
  `127.0.0.1:8080`); exclusions win and ambiguity fails closed.
- Tools, the ffuf wordlist, and the trivy DB are installed /
  provisioned by the operator. RustySec never installs, downloads,
  updates, or bundles ffuf, whatweb, trivy, wordlists, or the
  trivy DB. Provisioning the trivy DB (`trivy --download-db-only`)
  is a separate explicit operator step, never part of a scan.
- Fresh provider key via environment only:
  `export RUSTYSEC_API_KEY=...` in the shell that runs the check.
- Auth material enters only through `auth add` stdin or
  `--from-file`. ffuf receives it via argv (`-b`/`-H`, no
  header-file channel): expect the approval prompt and envelope to
  disclose that, and expect the value to be visible in the local
  process list while ffuf runs. Do not run the authenticated ffuf
  check on a shared host.

## Prerequisites

- Release binary built with bounded parallelism, for example:
  `TMPDIR=~/workspace/.tmp cargo build --release -j 2`
- Operator-installed `ffuf` ≥2.0.0, `whatweb` ≥0.5.0 (Ruby
  runtime), and `trivy` ≥0.50.0 on PATH, or configured via
  `tools.ffuf_path` / `tools.whatweb_path` / `tools.trivy_path`.
- A small operator wordlist configured as `tools.ffuf_wordlist`
  (local file only; start with ≤1,000 entries for the lab check).
- A provisioned trivy DB (`tools.trivy_cache_dir` or
  `~/.cache/trivy`); record its age from `tools doctor` first.
- A localhost lab service. For the authenticated check, DVWA on
  `127.0.0.1:8080` with an operator-controlled lab account/session.

Example lab scope (`lab-scope.toml`):

```toml
name = "dvwa-lab"
allowlist = ["127.0.0.1:8080"]
```

## Step 0 — verify flag spellings and output shapes first

Before any scan, record exact versions and check installed
`--help` against the unverified list in
`docs/decisions/0013-phase-10-expansion.md` (Wave B section):

- ffuf: `-V` version format (including `git-…` source builds),
  `-u/-w/-json/-s/-rate/-t/-timeout/-maxtime/-maxtime-job/-mc/-X/
  -e/-d/-H/-b`, whether `-config <file>` suppresses a stray
  `ffufrc` and what config format it expects, stdout JSONL record
  shape (`input/status/length/words/lines/content-type/
  redirectlocation/url`), extension multiplier semantics, and
  exit codes with/without matches.
- whatweb: `--version`, `-a`, `-t`, `--wait` units,
  `--max-redirects`, `--log-json=<file>`, `--plugins=` spelling,
  JSON log shape (`target/http_status/plugins{version,string}`),
  redirect/cookie/header flag spellings (auth injection stays
  disabled until a channel is verified), exit codes.
- trivy: `--version` + DB metadata fields, `fs`/`config`
  subcommands, `--format json --output`, `--cache-dir`,
  `--config`, the offline flag set (`--skip-db-update
  --skip-java-db-update --skip-check-update --offline-scan
  --skip-version-check --disable-telemetry`),
  `--list-all-pkgs=false`, `--scanners`, `--severity`,
  `--ignore-unfixed`, `--timeout`, `--quiet`, JSON
  `Results[].Vulnerabilities/Misconfigurations/Secrets/Licenses`
  shapes, and behavior with a missing/stale DB (must be a typed
  error / disclosed warning, never a download).

If any spelling, unit, or shape differs, stop, fix code/fixtures,
and rerun offline gates before proceeding. Do not improvise flags
live.

## Run

```sh
./target/release/rustysec tools doctor
# Expect: ffuf/whatweb/trivy versions, ffuf wordlist entry count,
# trivy DB presence + age. No downloads happen here.

# Content discovery against the localhost lab only. The approval
# prompt must show the request-volume estimate before you approve.
./target/release/rustysec --scope lab-scope.toml scan 127.0.0.1:8080 \
  --tool ffuf_discover --approve-class network-active

# Authenticated discovery (argv disclosure expected, see above).
./target/release/rustysec --scope lab-scope.toml auth add dvwa-lab
./target/release/rustysec --scope lab-scope.toml scan 127.0.0.1:8080 \
  --tool ffuf_discover --auth dvwa-lab --approve-class network-active

# Fingerprint the lab service (-a 1 default).
./target/release/rustysec --scope lab-scope.toml scan 127.0.0.1:8080 \
  --tool whatweb_fingerprint --approve-class network-active

# Local SCA/misconfig scan of a fixture project (offline DB).
./target/release/rustysec audit ./fixture-project --tool trivy_scan

# Repeat the ffuf scan to check cache disclosure.
./target/release/rustysec --scope lab-scope.toml scan 127.0.0.1:8080 \
  --tool ffuf_discover --auth dvwa-lab --approve-class network-active

./target/release/rustysec usage
./target/release/rustysec auth forget dvwa-lab
```

Optional checks, each separately approved and localhost-only:

- ffuf body-mode fuzzing of a lab search parameter (intrusive,
  approve-each; credential fields must be refused before approval).
- WhatWeb `-a 3` on the lab service (intrusive, approve-each);
  `-a 4` must be refused as a validation error.
- Trivy with the DB directory temporarily renamed: the scan must
  fail as a typed tool-missing error with a provisioning hint and
  must not download anything. Restore the directory afterwards.
- Wordlist changed between approval and execution is covered by
  unit tests; live, confirm the approval prompt estimate matches
  the wordlist entry count × extension multiplier.

## Pass criteria

- `tools doctor` reports real ffuf/whatweb/trivy versions/paths,
  the wordlist entry count, and trivy DB presence/age.
- ffuf approval prompt shows entries, multiplier, estimated
  requests/seconds, and the argv-auth disclosure when `--auth` is
  used; envelope stays within the 1,000 est.-token cap, shows
  soft-404 suspects flagged (not dropped), and cookie/header
  values, query values, and `commandline` never appear in
  transcript, envelope, evidence, findings, reports, or audit
  records (argv/process-list visibility during execution is the
  disclosed residual).
- WhatWeb envelope stays within 600 est. tokens, plugins are
  informational/UNVERIFIED, redirect targets out of scope are
  counted and not shown, and auth non-injection is disclosed.
- Trivy envelope stays within 1,500 est. tokens, discloses DB
  age/staleness and the offline profile, secret match/code values
  never appear anywhere, and a missing DB is a typed error with
  no download.
- Repeat ffuf scan discloses cache hit + age; changing the
  wordlist or auth profile changes the cache key.
- Record date, tool versions, provider/model, token totals,
  envelope sizes, cache behavior, and every deviation in decision
  0013. Only then may live numbers sit beside the mock benchmark —
  labeled live.
