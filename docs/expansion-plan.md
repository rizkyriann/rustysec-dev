# RustySec Expansion Plan — Phase 10: Tool Coverage + Penetration Knowledge

Status: **complete — Waves A, B, C, and D implemented**
(2026-12-11) after Rizky approved the defaults in §3; see
`docs/decisions/0013-phase-10-expansion.md` (Wave D + final
integration §10.9). Live verification remains the opt-in
consolidated procedure in `docs/live-smoke-phase-10-dvwa.md`;
no live tool/provider claim is made from mock gates.
Wave C deviations from §7 as built: parameter mining is denied
v1 (pinned/derived params required), blind/remote/WAF-evasion/
custom-payload surfaces are denied rather than separately gated,
the stored profile is implemented as a separate intrusive
approve-each profile, and the validation probe transport is
HTTP-only v1 (HTTPS findings get a typed limitation).
Predecessors: Phases 1–6, 8, 9 implemented; Phase 7 skill authoring
skipped by owner decision (bring your own skills; compat adapter,
decision 0011, loads the operator's 184-skill collection).

## 1. Why expand, and what is weak today

Live evidence (DVWA localhost lab + Groq runs, 2026-12-10):

- Recon/audit/reporting are strong and cheap: guided audit ≈3,903
  tokens, guided scan ≈2,865–2,958 tokens, estimator median delta
  +0.7% live, cache hits and deterministic pinned execution proven.
- Coverage gaps are real: no port/service scanning (nmap), no
  crawling (katana), no content discovery (ffuf), no authenticated
  testing (cookie/header session), findings stay `unverified`
  because there is no validation engine.
- The operator's skill corpus already assumes these tools. Skill
  mentions across 184 `SKILL.md` files (counted 2026-12-11):
  burp 59, nuclei 34, interactsh 28, ffuf 25, httpx 18, nmap 14,
  subfinder 14, sqlmap 13, katana 8, dalfox 8, amass 7, whatweb 6,
  dirsearch 4, gobuster 3, trivy 3. The agent knows the methodology;
  its hands do not reach. (Burp/interactsh are deliberately not
  adapters: Burp is an interactive GUI/proxy, interactsh is OAST
  egress that breaks scope containment — see §10 non-goals.)
- Phase 5 deferred nmap/katana/amass/whatweb/trivy explicitly
  (D5-1/D5-2) until the core five proved out. They have. This plan
  revisits each deferral with current official documentation
  (researched 2026-12-11, Appendix C).

### 1.1 Phase 10 in one sentence

Add five adapters in waves (nmap, katana, ffuf, whatweb, trivy),
one approval-gated active adapter (dalfox), an auth-session vault,
a safe validation engine, and a knowledge layer over the existing
skills — without weakening scope, approval, redaction, or token
discipline. sqlmap is deferred to a separate detection-only phase.

### 1.2 Waves (recommended order)

| Wave | Contents | Rationale |
|---|---|---|
| A | Auth-session vault + nmap + katana | Auth unlocks every later tool; nmap/katana close the two biggest recon gaps |
| B | ffuf + whatweb + trivy (local) | Discovery + fingerprint breadth + SCA/misconfig, all lower risk |
| C | Dalfox (gated) + validation engine | Active validation only after auth + scope plumbing is proven |
| D | Knowledge layer | Reference indexing, CWE/CVE depth, engagement prioritization; can start after A |

Each wave ends with its own gates and local commit; Rizky can stop
after any wave and still have a coherent product.

## 2. Invariants that do not change

From `AGENTS.md` and decisions 0006/0011/0012 — release-blocking:

1. No raw LLM shell; typed adapters, argv allowlists, no flag
   pass-through from model or skill text.
2. Scope gate in Rust; targets generated from scope ∩ intent,
   results post-filtered, exclusions win, ambiguity fails closed.
   Port-aware scope (decision 0012) applies to every new adapter.
3. Approvals explicit/scoped/logged; intrusive = approve each run,
   never blanket, never pre-approvable. Non-interactive fail-closed.
4. Secrets redacted before LLM/logs/findings/reports; credentials
   never model-visible, never in argv where a file/env path exists.
5. No auto-install/auto-download of tools, templates, wordlists,
   browsers, or databases. Detect-and-probe only.
6. Compact envelopes only; raw output in evidence store; lists
   capped with counts; truncation disclosed.
7. Skill files are never modified; knowledge is derived/indexed.
8. Token targets are hypotheses until measured (PRD §24).

## 3. Defaults for approval (DX-1 … DX-18)

| ID | Decision | Recommended default |
|---|---|---|
| DX-1 | Scope/order | Waves A→D as §1.2; sqlmap deferred to Phase 11 detection-only |
| DX-2 | nmap profile | Explicit `-sT` connect scan default (unprivileged, deterministic); SYN/UDP/OS only as named opt-in profiles disclosing root need; `-A` never default |
| DX-3 | NSE scripts | Allowlist named scripts/categories (`safe`, `version`, selected `discovery`); `dos/exploit/fuzzer/malware/external/broadcast/auth` denied in v1; no user script paths |
| DX-4 | XML parser | `quick-xml` streaming, no serde feature, exact pin, cargo-audit gate (only new dependency in Phase 10) |
| DX-5 | Katana scope | Force `-field-scope fqdn` or scope-derived regex; `rdn` default and `-no-scope` banned; depth ≤3, duration cap, rate ≤10/s |
| DX-6 | Katana headless | Standard mode default; headless opt-in approval-gated, system Chrome only, never `-no-sandbox`, never root |
| DX-7 | ffuf wordlists | Operator-supplied local files only, pre-flight line/byte caps + request-volume estimate in approval prompt; no downloads |
| DX-8 | ffuf modes | GET path discovery default; POST/body/param fuzzing = intrusive profile, approve each run |
| DX-9 | WhatWeb aggression | `-a 1` default; `-a 3` approval-gated; `-a 4` denied v1; threads clamped 1, wait injected |
| DX-10 | Trivy profile | Local `fs`/`config` only v1; offline DB profile mandatory (`--skip-db-update --offline-scan --disable-telemetry` etc.); DB age disclosed; `repo` remote/`k8s` denied |
| DX-11 | Dalfox profile | Reflected-only, single in-scope URL, pinned params where known, forced rate-limit, workers clamped, TLS verify on; blind/stored/remote/WAF-evasion separately gated or denied |
| DX-12 | Auth vault storage | Operator-supplied cookie/headers in 0600 files under data dir, bound to scope hash + host, expiry required, never model-visible, redacted everywhere |
| DX-13 | Auth injection | Via 0600 header files where tool supports it; argv only where unavoidable and then redacted from audit/evidence/envelope |
| DX-14 | Validation promotion | Deterministic safe re-probe + evidence required to promote `unverified → validated`; model opinion never promotes; false-positive needs notes (existing rule) |
| DX-15 | Knowledge source | Index operator skills/references only; no authored skill catalog; validation playbooks are data tables in Rust, not new skills |
| DX-16 | Rate ceiling | Existing 10 req/s class ceiling applies to every new network adapter; scope may only lower |
| DX-17 | Cache classes | nmap/katana/ffuf/whatweb = active-network 2h; trivy = local content-hash + DB-age in key; dalfox = no cache (active payloads) |
| DX-18 | Envelope caps | nmap ≤1,200, katana ≤1,200, ffuf ≤1,000, whatweb ≤600, trivy ≤1,500, dalfox ≤1,000 est. tokens (hypotheses, measured in benchmark) |

Open questions (non-blocking, Appendix C): ffuf default wordlist
path convention, dalfox v3 minimum version floor, trivy image
scanning in Wave B or later, auth vault passphrase encryption
vs 0600-only.

## 4. Candidate evaluation (official docs, 2026-12-11)

| Tool | Output | Risk class | License | Verdict |
|---|---|---|---|---|
| nmap | XML file (`-oX`) | network-active; intrusive profiles | NPSL (not GPL-compatible) | Wave A |
| katana | JSONL (`-jsonl`) | network-active; headless intrusive | MIT | Wave A |
| ffuf | JSONL stdout (`-json`) | network-active; body fuzz intrusive | MIT | Wave B |
| whatweb | JSON log file | network-active (light) | GPL-2.0 | Wave B |
| trivy | JSON/SARIF | read-only local | Apache-2.0 | Wave B |
| dalfox | JSONL/SARIF | intrusive | MIT (verify primary) | Wave C gated |
| sqlmap | JSON report (new) | intrusive/exploitation | GPL-2.0+ clarifications | Defer Phase 11 |
| amass | v5 engine+DB | passive/active | Apache-2.0 | Defer (unchanged) |

Licensing posture for all: user-installed subprocess only, never
bundled or redistributed. nmap and sqlmap specifically must never
ship inside RustySec releases without legal review.

## 5. Wave A — auth vault, nmap, katana

### 5.1 Auth-session vault (foundation, build first)

Problem: DVWA and every real target need login state; today no
adapter can send a cookie, so authenticated surface is invisible.

Design:

- CLI: `rustysec auth add|list|show|forget` (offline). `add` reads
  cookie/header material from stdin or a file path — never from a
  CLI argument (shell history, `ps`), never from chat/model.
- Storage: one 0600 file per profile under the data dir
  (`auth/<profile>.toml`, dir 0700), containing header name/value
  pairs, bound scope hash, host allowlist, created/expiry
  timestamps, label. Not in SQLite (keeps secrets out of DB
  backups/exports); not in config.toml.
- Binding: a profile is usable only when the active scope hash
  matches and every target host is in the profile allowlist.
  Mismatch = fail closed before approval. Expiry is mandatory
  (default 12h, max 7d); expired profile = hard error, not warning.
- Injection: adapters receive header material from Rust at exec
  time via the safest channel per tool (0600 temp header file for
  katana/nuclei-style `-H file`, ffuf/dalfox header flags only if
  no file path exists — then argv is redacted in audit/evidence).
  Temp files are created 0600 in the evidence sandbox and deleted
  after execution.
- Visibility: model sees only `auth profile: dvwa-lab (cookie,
  expires in 3h)` — never names/values. Envelopes, findings,
  reports, audit events carry profile label + hash prefix only.
  Redaction corpus gains cookie/Authorization patterns.
- Session-loss detection: adapters that can detect logged-out
  responses (dalfox natively; httpx/katana via status/redirect to
  login heuristics disclosed as heuristic) report
  `auth: session-lost` instead of silently returning clean results.
- TUI: auth profiles listed (label/expiry only), add/forget with
  destructive confirmation; values never rendered.
- Encryption at rest: 0600 + disk encryption in v1 (consistent
  with Phase 6 deferral); passphrase-encrypted vault is an open
  question, not silently assumed.

### 5.2 nmap adapter (`nmap_scan`)

- Detection: `nmap -V`, floor 7.x (pin at build), PATH +
  `tools.nmap_path`.
- Profiles (typed enum, not free flags):
  - `connect` (default): `-sT -sV --version-light`, top-ports or
    explicit port list from typed args, `-n` (no DNS), `--max-rate`
    from policy, `--host-timeout`, `--max-retries 1`.
  - `syn`/`udp`/`os`: opt-in, intrusive, disclose root requirement;
    if unprivileged, typed error before execution (never silent
    fallback to a different scan type).
  - `scripts-safe`: allowlisted NSE categories/scripts only.
- Banned argv: `-iR`, `-b`, `-D`, `-S`, `--spoof-mac`, `-f`,
  `--badsum`, `--proxies`, `--data*`, `--script=all`, user script
  paths, `-A`, `-iL` (targets come from Rust scope generation).
- Targets: Rust-generated from scope (host/IP/CIDR ∩ intent, cap
  256 as Phase 5); `--exclude` injected from scope exclusions;
  XML `host/address` post-filtered, exclusions win.
- Parser: streaming `quick-xml` over `-oX <tempfile>`; extract
  host status, open/filtered ports, service product/version/CPE,
  script outputs (capped/redacted). `nmaprun@args` stripped before
  persist (command-line secret leak). Malformed XML = parse-failed
  with raw evidence preserved, no fabricated structure.
- Envelope: per-host open ports/services summary, counts of
  closed/filtered aggregated (`extraports`), cap 1,200 est.
  tokens; findings normalized (exposed service = informational
  unless version maps to known CVE via knowledge layer).
- Cache: active-network 2h, key includes profile, ports, version.
- Pipeline: nmap open HTTP ports hand off to httpx/katana/nuclei
  target generation (port-aware scope already supports this).

### 5.3 katana adapter (`katana_crawl`)

- Detection: `katana -version`, floor pinned at build; always
  `-disable-update-check`; never `-update`.
- Default profile: standard mode, `-jsonl -omit-raw -omit-body`,
  `-field-scope fqdn`, crawl-out-scope regexes from exclusions,
  `-depth 3`, `-crawl-duration` cap, `-rate-limit` ≤10,
  `-concurrency` clamped, `-timeout 10`, `-retry 0`,
  `-max-response-size` capped, `-silent`.
- Opt-ins (approval-gated): `-js-crawl`, `-known-files`,
  headless (system Chrome only; if katana would download Chrome,
  refuse), form extraction `-fx`/`-xhr` (JSONL enrichments).
  Denied v1: `-no-scope`, `-automatic-form-fill`,
  `-chrome-ws-url`, `-no-sandbox`, arbitrary `-headless-options`.
- Parser: JSONL streaming; endpoint dedup by normalized URL
  (scheme/host/port/path, query-param names), status/technology
  aggregation, form/param inventory. Response headers redacted
  (Set-Cookie), bodies never persisted (omit flags + parser drop).
- Envelope: endpoint count by class (page/api/js/form), top
  parameterized endpoints, technologies; cap 1,200 est. tokens;
  full endpoint list in evidence, sliceable.
- Auth: header file injection from vault (§5.1) — authenticated
  crawl is the headline DVWA scenario.
- Cache: active-network 2h; auth profile hash in key (different
  session = different surface).

## 6. Wave B — ffuf, whatweb, trivy

### 6.1 ffuf adapter (`ffuf_discover`)

- Detection: `ffuf -V` (parse release tag and `git-…` source
  builds), floor 2.x.
- Default profile: GET path discovery, single Rust-validated URL
  with one `FUZZ` keyword, `-json` stdout streaming (never file
  JSON — it embeds `commandline` with credentials), `-rate` ≤10,
  `-t` clamped, `-timeout 10`, `-maxtime`/`-maxtime-job` always,
  `-r` off, matchers default, auto-calibration disclosed (extra
  probes counted in volume estimate).
- Wordlist: operator path from config/flag, pre-flight count +
  byte cap (default ≤100k entries), request estimate =
  entries × extensions × modes shown in approval prompt and
  enforced against rate/time caps. Clusterbomb multi-wordlist and
  recursion denied v1 (volume multipliers); pitchfork single-list
  only. `-input-cmd`, `-replay-proxy`, `-od` banned.
- Ambient config: explicit controlled `-config` so a stray
  `ffufrc` cannot inject headers/options (verify suppression
  semantics against installed binary, Appendix C).
- Intrusive profile: POST/body/header/param fuzzing, approve each
  run, method allowlist, no login-credential fuzzing ever
  (credential attacks are a non-goal, §10).
- Parser: JSONL results (status/length/words/url), soft-404
  clustering deterministic in Rust, cap 1,000 est. tokens.
- Auth: `-H`/`-b` from vault with argv redaction.

### 6.2 whatweb adapter (`whatweb_fingerprint`)

- Detection: `whatweb --version`; Ruby runtime probed indirectly.
- Profile: `-a 1` default, `-t 1`, `--wait` from rate policy,
  `--max-redirects` pinned low, single Rust-generated URL (no
  CIDR/files), `--log-json=<tempfile>`, plugin allowlist optional.
  `-a 3` approval-gated; `-a 4` denied v1.
- Honest limit: no global req/s limiter and no exclusion flag —
  single-target generation + post-filter + threads=1 is the
  containment; redirect targets post-filtered and disclosed.
- Envelope: plugin name/version/evidence summary deduped against
  httpx tech results, cap 600 est. tokens, findings
  informational/UNVERIFIED by construction.

### 6.3 trivy adapter (`trivy_scan`, local)

- Detection: `trivy --version` (+ DB metadata probe if available,
  verify at build).
- Profile: `fs`/`config` on in-scope local path; scanners
  `vuln,misconfig` default (secret scanner off initially — gitleaks
  covers it; license scanner opt-in). Mandatory offline flags:
  `--skip-db-update --skip-java-db-update --skip-check-update
  --offline-scan --skip-version-check --disable-telemetry`,
  explicit `--cache-dir`, `--format json`, severity filter,
  `--list-all-pkgs=false` evaluated for token economy.
- DB lifecycle: operator-provisioned like nuclei templates;
  `trivy --download-db-only` is a separate explicit operator step,
  never inside a scan; envelope discloses DB age, stale DB is a
  warning, missing DB is a typed error with provisioning hint.
- Denied v1: `repo` remote URLs, `k8s`, registry pulls.
- Parser: JSON results → findings (CVE id, package, installed/
  fixed version, severity) with dedup across targets; cap 1,500
  est. tokens; SARIF pass-through alignment with Phase 8.
- Cache: local content-hash + DB version/age in key.

## 7. Wave C — dalfox + validation engine

### 7.1 dalfox adapter (`dalfox_xss`, intrusive)

- Detection: `dalfox -V`; **v3 required** (v2 flags differ;
  doctor refuses v2 with upgrade hint).
- Default profile: reflected only, single in-scope URL, pinned
  params (`-p`) when known from katana inventory, `-f jsonl`,
  `-r` forced ≤10, `--workers` clamped, `--timeout`/
  `--scan-timeout` caps, `--insecure=false` forced, silence mode,
  min-confidence threshold.
- Denied/separately gated: `--blind*`/interactsh OOB (egress
  breaks containment — denied v1), `--sxss` stored (persists
  payloads — intrusive profile, approve each), `--remote-payloads`/
  `--remote-wordlists` (download — denied), `--waf-evasion` and
  custom payload files (allowlist approval), parameter mining
  beyond pinned params (volume disclosure).
- Auth: headers/cookies from vault; session-check enabled when
  profile present, `SESSION_LOST` surfaced as typed outcome.
- Exit codes mapped: 0 clean, 1 findings, 2 error/session-lost.
- No cache. Envelope cap 1,000; payloads in evidence, redacted
  summaries to LLM.

### 7.2 Validation engine (safe re-probes)

Goal: move findings from `unverified` to `validated` with
deterministic evidence, not model opinion.

- `findings validate <id>` / workflow step: per vuln class, a
  Rust data table defines the safe probe (method, path shape,
  marker, expected differential), approval required, scope and
  auth binding re-checked, rate capped, single target.
- Classes v1: reflected XSS marker reflection (non-executing
  unique marker first; dalfox confirmation optional), SQLi error/
  boolean differential with benign payloads only (no extraction),
  SSRF via in-scope callback to operator lab listener only (no
  public OAST), exposed-file/config presence re-check, header/
  TLS misconfig re-check, secret validity never tested against
  third parties.
- Promotion rules: probe evidence attached → `validated`;
  probe negative → stays `unverified` with note (never auto
  false-positive); operator can still set statuses manually under
  existing Phase 6 rules. Every probe is an audit event.
- Playbooks are data (probe tables + expected signals), derived
  from CWE classes — not authored skills (DX-15). Operator skills
  may be pinned for narrative context only.

## 8. Wave D — knowledge layer

Respecting the no-skill-authoring rule: knowledge is indexed and
derived, never a shipped catalog.

1. **Reference indexing**: compat skills' `references/` and body
   sections get a persistent index (section titles, keywords,
   CWE/CVE/tool mentions) in the Phase 4 cache; routing can pull
   a named section slice on demand (`--reference` exists; make it
   discoverable via `skills show` section list).
2. **CWE/CVE mapping depth**: deterministic mapping tables
   (rule id / nuclei tag / trivy CVE / dalfox class → CWE, CVSS
   vector hints, remediation pointers) used by findings/report;
   version matching for nmap/whatweb service banners against
   operator-local data only (no live CVE fetch in v1 — that needs
   its own network-tool design).
3. **Engagement prioritization**: deterministic scoring over
   findings + asset inventory (severity, exposure, auth-required,
   seen-count, validation status, tech stack) producing a
   next-steps list in Rust; LLM explains, never ranks alone.
4. **Methodology coverage check**: map routed skills + executed
   tools against a phase checklist (recon → crawl → discovery →
   vuln classes → validation → report) and disclose gaps
   (e.g. "no authenticated crawl yet") in session/report.
5. Token discipline: index metadata only in context; slices
   capped as today (≤1,200/skill); prioritization output capped
   list with counts.

## 9. Cross-cutting design

### 9.1 Registry, risk, approvals

| Adapter | Risk | Assisted | Autonomous |
|---|---|---|---|
| trivy_scan | read-only | auto | auto |
| whatweb_fingerprint | network-active | approve class | approve class |
| nmap_scan connect | network-active | approve class | approve class |
| katana_crawl standard | network-active | approve class | approve class |
| ffuf_discover GET | network-active | approve class | approve class |
| nmap syn/udp/os/scripts | intrusive | approve each | approve each |
| katana headless/js | intrusive | approve each | approve each |
| ffuf body fuzz | intrusive | approve each | approve each |
| dalfox_xss | intrusive | approve each | approve each |
| validation probe | intrusive | approve each | approve each |

Learn mode sees none of the network adapters (existing rule).
Scope `allowed_risk_classes` can further restrict. Guided
deterministic execution (decision 0007) applies to every new pin;
default scan pipeline grows only by explicit workflow templates,
not silently.

### 9.2 Dependencies

One new crate: `quick-xml` (streaming, default features off, exact
pin; current 0.42 requires Rust 1.86 — within TUI's 1.88 floor,
verify MSRV story at build). Everything else JSON/JSONL with
existing serde_json. cargo-audit gate on the new dep. External
tools remain user-installed integrations, never dependencies.

### 9.3 Token impact (hypotheses, benchmark-measured)

- Envelope caps DX-18; raw XML/JSONL never reaches the LLM.
- Authenticated crawl replaces repeated manual probing; validation
  probes are single-request class, cheaper than re-scans.
- Knowledge slices replace whole-skill loads (median compat slice
  already 1,066 tokens vs 1,629 median body).
- Benchmark extension: mock nmap/katana/ffuf envelopes, auth
  profile context cost (label only), validation probe scenario,
  prioritization output size. Live numbers only from lab runs.

### 9.4 CLI/TUI surface

- `tools list|doctor` gains five adapters + dalfox, auth profile
  presence, trivy DB age, wordlist config check.
- `auth add|list|show|forget`; `--auth <profile>` on scan/chat/
  audit guided forms; TUI auth screen (labels only).
- `findings validate`, workflow templates `recon-full`,
  `web-authenticated`, `validate-findings`.
- Exit codes unchanged (§19); session-lost and DB-missing are
  typed tool errors (6) with hints.

## 10. Non-goals (explicit)

- Unrestricted exploitation, persistence, credential theft or
  credential brute-forcing, destructive testing, DoS.
- sqlmap in Phase 10 (Phase 11 detection-only candidate after
  `--report-json` fixture validation + license review).
- Burp integration, public OAST/interactsh, amass v5, browser
  automation beyond katana headless opt-in, multi-agent.
- Auto-download of tools/wordlists/templates/DBs/browsers.
- Authoring skills or a knowledge catalog; live CVE fetching.
- Bundling/redistributing nmap/sqlmap/whatweb binaries.

## 11. Testing

- Parser goldens per adapter: normal, malformed, huge (10k+
  records/ports/endpoints), adversarial (injection banners,
  hostile hostnames, ANSI, secret-bearing args/commandline/raw).
- Fake-binary argv snapshot tests: every banned flag absent,
  rate/concurrency/depth overrides present, auth material only in
  approved channel, redaction of argv in audit/evidence.
- Scope matrix per adapter incl. port-scoped entries, exclusions,
  redirect-to-out-of-scope, crawl scope escape, CIDR expansion
  refusal, wordlist volume estimate enforcement.
- Auth vault: binding mismatch fail-closed, expiry, 0600 perms,
  model-context absence assertion, session-lost surfacing,
  forget deletes material, export/backup excludes auth files.
- Validation engine: DVWA-class fixtures per vuln class, negative
  probe stays unverified, promotion requires evidence, approval
  denial = zero requests (fake server counter).
- Knowledge: index determinism, slice caps, prioritization
  ordering fixtures, coverage-gap disclosure.
- Corpus: compat routing still selects hunt-* skills; new tool
  mentions flip `required_tools` availability correctly.
- Live lab procedure (opt-in, fresh key): DVWA authenticated
  katana crawl, nmap connect scan of 127.0.0.1, ffuf discovery
  with small operator wordlist, dalfox reflected on DVWA XSS page,
  validation promotion of one finding, report generation.
  Localhost scope only; DVWA never exposed.

## 12. Work breakdown (estimates are human-effort sizing)

| Step | Contents | Size |
|---|---|---|
| 10.1 | Auth vault + injection plumbing + redaction corpus | M |
| 10.2 | nmap adapter + quick-xml + pipeline hand-off | M |
| 10.3 | katana adapter + authenticated crawl | M |
| 10.4 | ffuf adapter + wordlist volume gate | M |
| 10.5 | whatweb + trivy adapters | S–M |
| 10.6 | dalfox adapter (v3 gate) | M |
| 10.7 | Validation engine + probe tables | L |
| 10.8 | Knowledge layer (index, mapping, prioritization) | M |
| 10.9 | CLI/TUI/workflows/docs/benchmark/live procedure | M |

Waves: A = 10.1–10.3, B = 10.4–10.5, C = 10.6–10.7, D = 10.8;
10.9 spans all. Each wave: fmt, clippy `-D warnings`, tests,
release build, cargo-audit, offline smoke, local commit.

## 13. Risks

| Risk | Mitigation |
|---|---|
| Credential leakage via argv/XML/commandline/raw | File-channel injection, strip/redact pre-persist, corpus tests |
| Crawl/fuzz volume explosion | Rate/depth/duration/volume gates, approval shows estimate |
| Authenticated state-changing requests | Form-fill denied, method profiles, intrusive approval |
| nmap privilege confusion | Explicit `-sT` default, typed errors, no silent fallback |
| Trivy stale DB false confidence | DB-age disclosure, missing-DB typed error |
| Dalfox stored/blind side effects | Denied/separately gated, reflected-only default |
| Validation probe side effects | Benign markers, single target, approval, audit |
| Knowledge index poisoning | Operator corpus only, trust labels, data-not-instructions |
| License (nmap NPSL, whatweb GPL) | Detect-and-exec only, never bundle, legal note |
| Token creep from bigger envelopes | Caps DX-18 asserted in benchmark |

## 14. Definition of done (per wave)

- [ ] Adapters typed, argv-allowlisted, version-probed, missing
      tools degrade gracefully and are never advertised.
- [ ] Scope/approval/rate/redaction/audit invariants tested,
      including blocked attempts.
- [ ] Envelopes within caps, measured in mock benchmark; live
      numbers labeled live, hypotheses labeled hypotheses.
- [ ] Auth material never model-visible; vault binding/expiry/
      forget proven by tests.
- [ ] Docs: README, decision record per wave, live-smoke
      procedure, tools doctor hints.
- [ ] No skill files modified; corpus hash assertion still green.
- [ ] Local commits only; no push without Rizky's approval.

## Appendix A — Corpus demand vs coverage

Skill mentions (184 files): ffuf 25 → Wave B; nmap 14 → Wave A;
sqlmap 13 → deferred Phase 11; katana 8 → Wave A; dalfox 8 →
Wave C; amass 7 → deferred; whatweb 6 → Wave B; trivy 3 → Wave B.
Burp 59 and interactsh 28 are non-goals (§10) — methodology
knowledge only, execution stays in RustySec adapters.

## Appendix B — Example operator flows (post-build)

```sh
rustysec auth add dvwa-lab --scope ~/dvwa/scope.toml --from-file headers.txt
rustysec --scope scope.toml scan 127.0.0.1 --tool nmap_scan --approve-class network-active
rustysec --scope scope.toml scan http://127.0.0.1:8080 --tool katana_crawl --auth dvwa-lab --approve-class network-active
rustysec findings validate find_…        # approval-gated safe re-probe
rustysec report --type audit --out report.md
```

## Appendix C — Sources and unverified items

Researched 2026-12-11 from official docs: nmap Reference Guide
and XML DTD (nmap.org), katana usage/running docs
(docs.projectdiscovery.io), ffuf README + output types (GitHub/
pkg.go.dev), dalfox CLI reference (dalfox.hahwul.com), sqlmap
wiki + LICENSE (GitHub), WhatWeb repo/README, Trivy docs
(trivy.dev), quick-xml docs.rs.

Unverified — probe against installed binaries at build time:
nmap XML attribute completeness; katana dev-branch flags and
JSONL `source/tag/attribute` nesting, Chrome auto-download
behavior; ffuf `-config` suppression of default ffufrc and file
JSON top-level shape; dalfox JSON schema stability and MIT at
primary source; whatweb redirect/cookie-jar flag spellings;
trivy DB-age JSON fields and `--list-all-pkgs=false`
completeness; sqlmap `--report-json` schema (Phase 11 gate).

Open questions for Rizky (non-blocking): ffuf wordlist path
convention; dalfox minimum v3 floor; trivy image scanning timing;
auth vault passphrase encryption vs 0600-only; validation classes
beyond v1 list.
