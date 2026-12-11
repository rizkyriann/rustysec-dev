# Live verification — Phase 10 Wave C (dalfox + validation engine)

Status: **pending operator-installed dalfox v3 + fresh provider
key (only if synthesis is exercised)**. Wave C verification so
far is mock/fake-binary only; the validation engine was verified
against fake loopback HTTP servers in tests, never against a
live target. This procedure is opt-in and is the only live
check. Never paste a provider key or session cookie into chat,
argv, or config; never reuse a previously exposed provider key.

## Safety boundaries

- Targets: **localhost lab only** for project verification. DVWA,
  if used, stays bound to `127.0.0.1:8080` and is never
  network-exposed.
- Scope file must allow only the lab target (for example
  `127.0.0.1:8080`); exclusions win, port-aware, ambiguity
  fails closed. Validation probes and dalfox both re-check scope
  in Rust; a finding asset outside scope must be refused before
  any request.
- dalfox is installed by the operator. RustySec never installs,
  downloads, or updates dalfox, payloads, or wordlists. Blind /
  OOB / interactsh, remote payloads/wordlists, WAF evasion, and
  custom payload files have no argv path in v1 — if any appears
  in a dalfox invocation, stop and treat it as a defect.
- dalfox **v3 is required**; v2 must be refused by the version
  gate with an upgrade hint. Verify first:
  `dalfox -V` and `rustysec tools doctor` (dalfox_xss row).
- Auth material enters only through `auth add` stdin or
  `--from-file`. Dalfox has no header-file channel, so it
  receives auth via argv (`--cookies` / `-H`), exactly like
  ffuf: expect the approval prompt and envelope to disclose
  that, and expect the value to be visible in the local process
  list while dalfox runs. Do not run the authenticated dalfox
  check on a shared host. Validation probes inject auth
  in-process (never argv) and never record header values.
- Fresh provider key via environment only, and only for the
  optional guided-scan synthesis step:
  `export RUSTYSEC_API_KEY=<redacted>`
  `findings validate` itself makes **zero LLM calls** and needs
  no key.
- Stored-XSS profile (`profile: "stored"`) is a separate
  intrusive approve-each run whose payloads may persist in the
  lab database. Only run it with explicit approval for that
  step, and reset the DVWA database afterwards.

## Prerequisites

- Release binary built with bounded parallelism, for example:
  `TMPDIR=~/workspace/.tmp cargo build --release -j 2`
- Operator-installed dalfox ≥3.0.0 on PATH, or configured via
  `tools.dalfox_path`.
- DVWA running on `127.0.0.1:8080`, database set up, security
  level low, and an auth profile bound to the lab scope:

```sh
rustysec auth add dvwa-lab --scope ./scope-lab.toml   # cookie via stdin
rustysec tools doctor                                  # dalfox_xss available, v3
```

- Before the first scan, verify the real binary's flag spellings
  against the adapter's argv contract (decision 0013 Wave C):
  `dalfox scan --help` for `-i url`, `-f jsonl`, `-S`,
  `--no-color`, `-p name:query`, `-r`, `--workers`,
  `--max-concurrent-targets`, `--max-targets-per-host`,
  `--timeout`, `--scan-timeout`, `--retries`,
  `--insecure=false`, `--min-confidence`,
  `--max-payloads-per-param`, `--skip-mining`,
  `--skip-ast-analysis`, `--skip-reflection-header/cookie/path`,
  `--waf-bypass off`, `--skip-waf-probe`, `--encoders`,
  `--only-poc`, `--exclude-url`, `--out-of-scope`, `-X`, `-d`,
  `--cookies`, `-H`, `--on-session-loss abort`, and the
  `--sxss*` family. Record any spelling drift as a defect;
  do not work around it with ambient config.

## Step 1 — dalfox reflected scan (intrusive approve-each)

```sh
rustysec --scope ./scope-lab.toml scan \
  "http://127.0.0.1:8080/vulnerabilities/xss_r/?name=test" \
  --tool dalfox_xss --auth dvwa-lab
```

Expect, in order:

1. An intrusive approval prompt **even if**
   `--approve-class network-active` was passed, showing the
   volume preflight (pinned params × payload cap, discovery
   allowance, rate ≤10/s, estimated seconds, scan-timeout cap),
   `cache: none`, the denied-surface list, the auth label, and
   the argv-auth disclosure. The prompt must not contain the
   session value or the target's query values.
2. One deterministic dalfox execution in Rust, then exactly one
   synthesis LLM call (guided-pin contract, decision 0007).
3. Envelope ≤1,000 est. tokens: V/R counts, payload hashes
   (never raw payloads), PoC URLs with query values stripped,
   no session value anywhere in envelope, findings, or report.
4. Findings land `unverified` with `validation.class:
   xss-reflected` hints. Dalfox V/R is evidence, not promotion.

Negative checks (each must send zero payload requests):

- Same scan with a bare host target (`127.0.0.1:8080`): guided
  pin refuses with exit 2 (parameterized URL required; mining
  denied v1).
- Same scan non-interactively without approval: denied,
  exit 3, dalfox never executes.
- Expired/wrong session cookie in the profile: dalfox
  `SESSION_LOST` surfaces as a typed tool error (incomplete,
  not clean), never as zero findings.
- Repeat scan: no cache hit — dalfox re-executes (DX-17) and
  the approval prompt is shown again.

## Step 2 — validation engine promotion

```sh
rustysec --scope ./scope-lab.toml findings list
rustysec --scope ./scope-lab.toml findings validate <id> \
  --auth dvwa-lab --dry-run
rustysec --scope ./scope-lab.toml findings validate <id> \
  --auth dvwa-lab --yes
```

Expect:

1. Dry-run prints the probe plan (class, target with query
   values stripped, 2 marker requests, volume, rate, zero LLM
   calls) and sends zero requests.
2. Without `--yes` in a non-TTY: denied, exit 3, zero requests.
3. Approved run against DVWA reflected XSS (low): positive
   verdict, `unverified -> validated`, evidence id linked,
   `validation_attempts` appended to the finding detail, audit
   events `finding_validation_planned/approved/executed` plus
   `finding_validation_recorded`. The marker probe sends no
   script/event payload — confirm in the DVWA access log that
   only `rustysecmarker…` values arrived.
4. Validate a finding whose parameter is properly encoded
   (e.g. DVWA security level high, or a patched page): negative
   verdict, status stays `unverified`, note says negative
   probes never auto-false-positive.
5. Validate an ffuf sensitive-path finding and a nuclei
   header finding if present from earlier waves: exposed-file
   and header-tls playbooks run 2 and 1 requests respectively.
6. A secret finding (`findings validate` on a gitleaks row) is
   refused with exit 3 and zero requests — secret validity is
   never tested against third parties.
7. HTTPS target: typed limitation, exit 6 before approval
   (validation transport is HTTP-only v1; use dalfox/nuclei/
   httpx re-checks for HTTPS). Record this as the known
   deviation, not a failure.

## Step 3 — stored profile (only with separate explicit approval)

Run the stored profile against the DVWA stored-XSS page via a
chat tool call or guided pin equivalent with
`profile: "stored"` and an in-scope `sxss_url`. Expect the
approval prompt to disclose that payloads may persist, findings
titled `Stored XSS (dalfox sxss)`, and no promotion path via
`findings validate` (stored findings are not auto-classified;
operator judgment only). Reset the DVWA database afterwards.

## Step 4 — report

```sh
rustysec report findings --format md
```

Expect validated findings in the body with evidence references,
unverified dalfox findings only in the appendix marked
UNVERIFIED, no raw payloads, no session values, redaction gate
clean.

## Recording results

Record: dalfox version, flag-spelling verification outcome,
approval-prompt contents, envelope token estimate, V/R counts,
session-lost behavior, validation verdicts and request counts
(from the lab access log), promotion/evidence/audit trail, and
any deviation from decision 0013 Wave C. Update the decision
record's "Unverified against real binaries (Wave C)" list with
what was actually verified; do not claim live verification for
anything not run.
