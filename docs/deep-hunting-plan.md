# RustySec Deep-Hunting Plan — Phase 11: Autonomous Hunting Depth

Status: **Waves A–F built 2026-12-11** (DH defaults approved by Rizky;
decision 0014, `docs/graph.md`, `docs/hunt.md`, `docs/proxy.md`,
`docs/deep-recon.md`, `docs/active-validation.md`,
`docs/synthesis.md`; mock §12 measurements in
`docs/benchmark/phase-11-measurements.md`).
Written 2026-12-11 after Rizky
asked for "deep hunting seperti artex": hunting depth matching or
exceeding ARTEX, on RustySec's own architecture.
Predecessors: Phases 1–6, 8, 9, 10 implemented (11 typed adapters,
auth vault, validation engine, knowledge layer, skills compat adapter
loading the operator's 184-skill collection, TUI, deterministic
reporting). Live-verified on a localhost DVWA lab.

Clean-room note: ARTEX is AGPL-3.0. This plan uses only public,
high-level concept descriptions (planner/worker intents, asset and
exploration graphs, recording proxy, coverage, retester) and designs
every mechanism independently in Rust on RustySec's existing seams.
No ARTEX code, schema, prompts, or UI are copied.

## 1. Where we stand vs ARTEX

| Capability | ARTEX (public info) | RustySec today | This plan |
|---|---|---|---|
| Exploration loop | Planner dispatches intents, workers execute | Single bounded agent loop + deterministic guided forms | Planner–worker intent loop over typed tools (Wave B) |
| Execution freedom | Bash + Kali toolchain in containers | Typed adapters only, no raw shell | Typed only — deliberately; breadth via more adapters |
| State model | Asset graph + exploration graph | Sessions/findings/memory tables | Asset + exploration graph + coverage ledger (Wave A) |
| Traffic evidence | Recording MITM proxy, findings bound to req/resp | Evidence store (tool output), no traffic capture | Scope-bound recording proxy + proof binding (Wave C) |
| Coverage tracking | Asset test coverage | Coverage-gap disclosure (Phase 10 D) | Coverage ledger asset × vuln class (Wave A) |
| Retest | Retester agent | Validation engine (safe re-probes) | Retester over recorded proof (Wave C/E) |
| Recon depth | Kali breadth | 11 adapters | Wayback/crt.sh/DNS/JS/param/vhost (Wave D) |
| Active validation | Worker-driven | Dalfox + safe re-probes | SSRF/SSTI/SQLi/IDOR/race/cache/smuggling probes (Wave E) |
| Token discipline | Token/turn budgets | Enforced budgets, envelopes, estimator +0.7% live | Planner deterministic-first; per-intent budgets |
| Footprint | Go + Next.js + PostgreSQL + Docker | One ~16.6 MiB binary + SQLite | Same; proxy/graph in-process |
| Approvals | Interception rules | Policy gate, intrusive approve-each | Unchanged, extended to intents |

The thesis: ARTEX wins on autonomous depth and traffic-bound proof;
RustySec wins on token efficiency, execution safety, and footprint.
Phase 11 closes the depth gap without surrendering the other three.
"Exceed" is defined measurably in §12, not asserted.

### 1.1 Phase 11 in one sentence

Add an engagement graph (assets, exploration, coverage), a
deterministic-first planner–worker intent loop over typed tools, a
scope-bound recording proxy that binds findings to request/response
proof, deep-recon adapters (archives, certificates, DNS, JS, params),
and gated active-validation probes — every step budgeted, approved,
and audited exactly as today.

### 1.2 Waves (recommended order)

| Wave | Contents | Rationale |
|---|---|---|
| A | Asset/exploration graph + coverage ledger + intent model (migration 0005) | State foundation; everything else writes here |
| B | Planner–worker loop (deterministic planner, optional LLM planner, concurrency, resume) | The autonomy engine; useless without A |
| C | Recording proxy + proof binding + retester | Evidence depth; needs graph anchors from A |
| D | Deep recon adapters: wayback/gau, crt.sh, DNS/takeover, JS analysis, param discovery, vhost | Surface depth feeding the planner |
| E | Active validation: SSRF callback, SSTI, SQLi detection, IDOR two-account, race/cache/smuggling safe probes | Highest risk last, on proven gates |
| F | Chaining/correlation, prioritization, TUI/CLI engagement view, coverage/proof reporting | Synthesis layer over A–E |

Each wave ends with gates + local commit; stopping after any wave
leaves a coherent product. Waves D and E adapters can interleave
with C if Rizky prefers surface before proof.

## 2. Invariants that do not change

From `AGENTS.md`, decisions 0006–0013 — release-blocking:

1. No raw LLM shell, ever. Workers execute typed adapters and typed
   HTTP probes only. The planner proposes intents; Rust validates
   every intent against scope, risk class, and budget before a
   worker claims it.
2. Scope gate in Rust; targets generated from scope ∩ intent,
   results post-filtered, exclusions win, port-aware (0012).
   The recording proxy enforces scope on every request it forwards.
3. Approvals explicit/scoped/logged; intrusive = approve each run,
   never blanket, never pre-approvable, never carried across
   resume. Planner autonomy never overrides scope/budget/approval.
4. Secrets redacted before LLM/logs/findings/reports; auth material
   never model-visible (vault rules unchanged); proxy recordings
   redact credentials/cookies before persistence.
5. No auto-install/auto-download of tools, templates, wordlists,
   browsers, databases, or CA trust stores. Detect-and-probe only.
6. Compact envelopes only; raw output and traffic in the evidence
   store; lists capped with counts; truncation disclosed.
7. Skill files never modified; knowledge derived/indexed only.
8. Token targets are hypotheses until measured (PRD §24); mock and
   live numbers always labeled separately.
9. Localhost lab boundary: DVWA and any callback listener bind
   loopback unless the operator explicitly configures otherwise for
   an authorized engagement; never exposed by default.

## 3. Defaults for approval (DH-1 … DH-20)

| ID | Decision | Recommended default |
|---|---|---|
| DH-1 | Scope/order | Waves A→F as §1.2; stop-after-any-wave coherent |
| DH-2 | Graph storage | SQLite migration 0005 in existing DB; no graph DB, no PostgreSQL |
| DH-3 | Planner default | Deterministic coverage-driven planner; LLM planner opt-in per engagement, budgeted, proposals validated by Rust |
| DH-4 | Worker execution | Typed adapters + typed HTTP probe only; no Bash, no shell templates beyond existing Git read-only |
| DH-5 | Concurrency | Max 3 workers, per-host rate ceiling 10 req/s shared across workers; scope may only lower |
| DH-6 | Intent budgets | Per-intent token/tool/time caps + engagement cap; hard stop = deterministic summary, resumable |
| DH-7 | Approval model | Intent risk classes inherit adapter classes; intrusive intents approve-each; planner cannot approve its own intents |
| DH-8 | Proxy mode | Opt-in per engagement; loopback bind; scope-bound forwarding; non-scope requests blocked + logged |
| DH-9 | Proxy CA | Operator-generated local CA, key 0600, never auto-installed into system trust; per-tool CA flags only |
| DH-10 | Proof binding | Finding promotion to `validated` requires bound req/resp proof or validation-engine evidence; model opinion never promotes |
| DH-11 | Archive recon | gau/waybackurls user-installed; passive class; results scope-post-filtered; no fetching archived bodies by default |
| DH-12 | JS analysis | Local analysis of fetched JS (endpoint/secret/sourcemap extraction in Rust or jsluice-class tool); secrets redacted pre-persist |
| DH-13 | Param discovery | Arjun/x8-class adapter or typed probe; GET-first, volume estimate in approval, rate ceiling applies |
| DH-14 | SSRF callback | Operator-owned listener only (self-hosted, loopback or operator VPS); public OAST denied; unique token per probe |
| DH-15 | SSTI/SQLi | Detection-only differential probes; no data extraction, no stacked queries, no file read/write payloads |
| DH-16 | IDOR | Two operator auth profiles; read-only comparison default; state-changing = intrusive approve-each |
| DH-17 | Race/cache/smuggling | Safe-probe profiles only (timing/differential, no cache poisoning of shared caches, no smuggling desync payloads v1) |
| DH-18 | Chaining | Deterministic correlation rules + LLM hypothesis labeled unverified; chain promotion needs proof per link |
| DH-19 | Dependencies | Prefer zero new; evaluate TLS/proxy crates explicitly with cargo-audit gate; no AGPL code |
| DH-20 | Envelope caps | Per-adapter caps in §8/§9 tables; planner context ≤2,500 est. tokens per dispatch (hypothesis) |

Open questions (non-blocking, Appendix C): proxy TLS interception
scope (full MITM vs HTTP-only + CONNECT metadata), callback listener
hosting guidance, gau vs waybackurls choice, JS tool choice,
engagement export format.

## 4. Wave A — engagement graph, coverage ledger, intent model

### 4.1 Schema (migration 0005, forward-only, pre-migration backup)

New tables in the existing SQLite database (schema v4 → v5):

```sql
engagements(id, name, scope_hash, scope_label, mode, autonomy,
            budget_tokens, created_at, updated_at, status)
assets(id, engagement_id, kind,            -- domain|subdomain|host|service|endpoint|parameter|technology
       canonical,                           -- normalized identity (0012 rules)
       parent_id, first_seen, last_seen, source, attrs_json)
asset_edges(src_id, dst_id, kind, first_seen, last_seen)
intents(id, engagement_id, kind,           -- recon|enumerate|fingerprint|crawl|discover|validate|chain|report
        asset_id, vuln_class, skill_ref, risk_class, status,
        -- proposed|approved|claimed|running|done|failed|blocked|skipped
        priority, budget_tokens, budget_tools, created_by, -- planner|llm|operator
        created_at, claimed_by, finished_at, result_summary)
exploration(id, engagement_id, intent_id, asset_id, action, outcome,
            evidence_id, finding_id, created_at, detail_json)
coverage(engagement_id, asset_id, vuln_class, state,
         -- untested|queued|tested-clean|finding|validated|false-positive|not-applicable
         last_intent_id, updated_at, PRIMARY KEY(engagement_id, asset_id, vuln_class))
proof(id, finding_id, request_evidence_id, response_evidence_id,
      verbatim_quote, captured_at, source)  -- proxy|validation|adapter
```

Design rules:

- Assets are deduplicated by canonical identity (host/port/path
  normalization from decision 0012); re-observation updates
  `last_seen`, never duplicates — same discipline as findings.
- Every adapter envelope gains an optional graph-write seam: parsed
  records upsert assets/edges/exploration rows deterministically in
  Rust before the envelope reaches any LLM (mirrors the Phase 6
  findings seam). No model involvement in graph writes.
- Coverage is derived, not asserted: a cell becomes `tested-clean`
  only when an intent of that vuln class completed against that
  asset with evidence; `finding`/`validated` follow finding status.
- Existing sessions/findings link via `engagement_id` (nullable;
  pre-Phase-11 data stays valid). Findings gain asset + proof links.
- Retention: graph rows follow engagement retention; evidence/proof
  follow Phase 6 evidence retention; prune stays dry-run default.
- Indexes on (engagement_id, kind), (asset_id, vuln_class),
  intent status/priority. WAL, 0600, audit hash chain unchanged;
  graph mutations of consequence (intent approval, promotion) are
  audit events.

### 4.2 Intent model

An intent is the unit of autonomous work: one asset (or asset set),
one action class, optional vuln class and skill reference, risk
class, and hard caps (tokens, tool calls, wall-clock, requests).
Intents are typed records, not free text — the planner (deterministic
or LLM) emits intent proposals that Rust validates:

- target assets must exist in-graph and be in scope (re-checked at
  claim time, not just proposal time);
- risk class must match the adapter/probe it will run;
- budget must fit remaining engagement budget;
- duplicate intents (same asset+class+action within freshness TTL)
  are coalesced, not re-run — cache discipline applied to planning.

### 4.3 CLI (offline unless noted)

```sh
rustysec engagement new --scope scope.toml --name <name>
rustysec engagement list|show|archive|export
rustysec graph assets|coverage|gaps [--engagement <id>] [--json]
rustysec intent list|show|approve|skip
```

## 5. Wave B — planner–worker loop

### 5.1 Deterministic planner (default)

A Rust planner reads graph + coverage + knowledge layer and emits
intents by rule, in priority order:

1. Untested high-value assets (new subdomains/services/endpoints)
   → enumerate/fingerprint/crawl intents.
2. Technology/CVE signals → template/validation intents.
3. Coverage gaps on in-scope endpoints → vuln-class intents,
   skill-routed (operator corpus; hunt-* primary, decision 0012).
4. Unverified findings → validation intents (Wave E probes).
5. Stale assets (freshness TTL) → re-enumeration intents.

No LLM call is needed to decide *what to test next* in the common
case — this is the token-efficiency wedge against ARTEX-style
planners. Planner context per dispatch is a compact graph digest
(counts, gaps, top assets), target ≤2,500 est. tokens (DH-20).

### 5.2 LLM planner (opt-in)

`--planner llm` lets the model propose intents from the same digest
plus routed skill slices, for hypothesis-driven hunting (attack
chains, odd surfaces). Proposals are untrusted input: Rust
validates scope/risk/budget/duplicates and drops invalid proposals
with disclosure. LLM planner spend comes from a capped planning
budget; deterministic planner remains the fallback when it is
exhausted or the model proposes nothing valid.

### 5.3 Workers

- Bounded pool (DH-5: ≤3), each worker claims one intent
  atomically (SQLite transaction), executes via existing typed
  adapters/probes through the full policy gate, writes graph +
  exploration + findings, and returns a compact envelope.
- Per-host noise governor: shared token bucket across workers,
  ceiling 10 req/s, scope may lower; backoff on 429/5xx storms;
  automatic intent pause on WAF/block signals with disclosure.
- Approvals: risk-class rules unchanged. In Assisted mode intrusive
  intents queue for operator approval (TUI/CLI); in Autonomous mode
  only pre-approved classes run and intrusive intents wait — autonomy
  never widens scope or approval (invariant 3).
- Stop conditions: engagement budget exhausted, coverage target
  reached, no valid intents, operator interrupt, or wall-clock cap.
  Every stop produces a deterministic summary and a resumable state;
  resume re-validates scope hash and never carries approvals.
- Failure handling: worker crash/timeout marks intent failed with
  evidence; planner may re-propose with backoff, capped retries;
  no silent loops (intent dedup + attempt caps).

### 5.4 Engagement run

```sh
rustysec hunt --scope scope.toml --engagement <name> \
  [--planner deterministic|llm] [--budget-tokens N] \
  [--autonomy assisted|autonomous] [--skills-compat <dir>]
rustysec hunt resume <engagement-id>
```

## 6. Wave C — recording proxy, proof binding, retester

### 6.1 Recording proxy

An in-process HTTP(S) recording proxy, opt-in per engagement:

- Binds loopback only (DH-8); adapters/probes that support proxy
  flags are pointed at it; direct egress from typed probes routes
  through it where the transport allows.
- Scope-bound forwarding: requests to out-of-scope hosts are
  blocked and logged, never forwarded — the proxy is a second
  scope enforcement point, not a bypass.
- Records request/response pairs to the evidence store with
  redaction (Authorization/Cookie/Set-Cookie and secret patterns
  scrubbed before persistence, Phase 10 vault rules), size caps,
  and content-type aware truncation disclosed in metadata.
- TLS: operator-generated local CA (DH-9), key 0600, certificate
  pinning failures disclosed as typed limitations, never silently
  downgraded. Full-MITM vs metadata-only is an open question
  (Appendix C); v1 recommends HTTP + HTTPS with per-tool CA flags.
- The proxy never injects auth material itself; vault injection
  stays adapter-side so recordings can be scrubbed deterministically.

### 6.2 Proof binding and retester

- Findings link to proof rows: request/response evidence IDs plus a
  verbatim quote that must literally occur in the recorded response
  (deterministic check). Promotion to `validated` requires proof
  or validation-engine evidence (DH-10).
- Retester: replays the recorded request (typed probe, scope and
  approval re-checked, auth profile re-supplied by operator) and
  diffs the response deterministically — status, length, quote
  presence — to confirm still-vulnerable / fixed / inconclusive.
- Reports cite proof IDs; report redaction gate (Phase 8) covers
  recorded traffic excerpts.

## 7. Wave D — deep recon adapters

All user-installed, detect-and-probe, typed argv, scope post-filter,
envelope caps, cache classes per §10. Candidate evaluation in
Appendix A (official docs; unverified items marked).

### 7.1 Archive URLs (`archive_urls`, passive)
gau or waybackurls class tool: historical URLs from Wayback/Common
Crawl/OTX-class sources. Passive risk class; output deduplicated,
parameterized URLs extracted into endpoint/parameter assets;
archived bodies not fetched by default (DH-11). Envelope: counts +
top parameterized endpoints, cap ≤1,200 tokens.

### 7.2 Certificate mining (`cert_mining`, passive)
crt.sh JSON API via typed HTTP probe (no external binary needed):
SAN/wildcard mining, issuer/expiry signals, subdomain candidates
fed to DNS resolution. Rate-limited, cached 24h (passive class).

### 7.3 DNS resolution + takeover (`dns_resolve`, passive/active)
dnsx-class adapter or typed resolver: A/AAAA/CNAME/MX/TXT, wildcard
detection, dangling-CNAME takeover candidates checked against a
deterministic fingerprint table (data, not authored skills).
Takeover *claiming* is a non-goal; candidates are findings only.

### 7.4 JS analysis (`js_analyze`, local/passive)
Fetch in-scope JS through the recording proxy or typed probe, then
analyze locally: endpoint/route extraction, parameter names,
secret-pattern detection (redacted pre-persist), sourcemap
discovery. Implementation choice (Rust extractor vs jsluice-class
tool) in Appendix A. Discovered endpoints become assets; secrets
become unverified findings, never printed.

### 7.5 Parameter discovery (`param_discover`, network-active)
Arjun/x8-class: hidden GET/POST parameter mining with volume
estimate in the approval prompt, GET-first, rate ceiling, soft-404
calibration. POST mining = intrusive profile.

### 7.6 Vhost + content depth
ffuf vhost mode as a named intrusive profile; content discovery
depth via multi-wordlist sequencing in the planner (coverage-driven
re-runs with different wordlists), not bigger single runs.

## 8. Wave E — active validation depth

All probes: intrusive approve-each, single in-scope target/parameter
per run unless stated, rate ceiling, unique canary tokens, evidence
bound to proof rows, findings `unverified` until proof criteria met.
Detection only — no data extraction, no persistence, no credential
attacks (see §13 non-goals).

### 8.1 SSRF with operator callback
Self-hosted interactsh-class listener owned by the operator
(loopback for lab, operator VPS for engagements); public OAST
denied (DH-14). RustySec stores server URL + token reference
(vault/env), generates per-probe unique payloads, DNS-only
confirmation first, HTTP callback second. Callback = egress
evidence, not exploitable-SSRF proof; promotion needs response
differential or internal-service evidence. SMB/NTLM listeners off.
This also unlocks nuclei OAST templates under the same approval,
replacing today's OAST-off default only per-engagement opt-in.

### 8.2 SSTI differential (typed probe, no tplmap/SSTImap)
Deterministic arithmetic-canary probes per engine family
(`{{7*7}}`-class, rendered-value check), error-differential, and
context breakout checks — no code-execution, file, or shell
payloads. Nuclei ssti tags as first tier. tplmap is unmaintained
and exploitation-first; SSTImap stays a manual operator tool, not
an adapter (Appendix A).

### 8.3 SQLi detection-only
Tier 1: nuclei sqli tags on known parameters. Tier 2 (separate
approval): sqlmap adapter with a hard flag allowlist —
`--level=1 --risk=1 --threads=1 --delay`, single in-scope
parameter, detection verdict only; enumeration/dump/os/stacked
flags are never constructed by the adapter. Text-parse envelope
marked lower-confidence (no JSON output documented).

### 8.4 IDOR / broken access control (two-account)
Two operator auth profiles (vault), read-only comparison default:
same endpoint/ID space requested as account A and B plus
unauthenticated; deterministic diff (status, length, field
presence) with proof binding. State-changing comparisons are
intrusive approve-each. ID enumeration bounded and rate-capped;
no bulk data collection — proof is the differential, not the data.

### 8.5 Race, cache, smuggling safe probes
- Race: bounded parallel identical requests to operator-chosen
  idempotent-ish endpoints; timing/count differential only.
- Cache: cache-key/header differential probes; never poison shared
  caches — unique cache-buster paths, no stored malicious content.
- Smuggling: detection-only timing/differential profiles v1; no
  desync payloads that can poison connection pools (DH-17).

### 8.6 XSS depth
Dalfox reflected (existing) + stored profile already gated;
DOM XSS via katana headless evidence + JS analysis sinks; blind
XSS only via operator callback (8.1), never public OAST.

## 9. Wave F — chaining, prioritization, engagement UX

- Deterministic correlation rules over graph+findings (e.g. exposed
  service + known CVE + reachable endpoint; SSRF + internal service
  asset; IDOR + sensitive endpoint) producing chain hypotheses.
- LLM chain hypotheses allowed, labeled unverified, each link
  needs proof before the chain is reportable as validated (DH-18).
- Prioritization score per intent: asset value, coverage gap,
  signal strength, cost estimate — shown to operator, planner
  consumes it; score inputs disclosed, never a black box.
- Skill routing per intent (existing compat engine): hunt-* primary
  for vuln intents, recon skills for enumeration, report skills at
  synthesis; slice caps unchanged.
- TUI engagement view: graph/coverage matrix, intent queue with
  approval actions (same modal safety), proof viewer, budget gauge.
  CLI parity for every TUI action (Phase 9 rule).
- Reporting: coverage section (tested/untested per asset×class),
  proof citations, chain section, retest status; deterministic
  default, narrative grounding validator unchanged.

## 10. Token-efficiency design (vs ARTEX)

ARTEX budgets tokens/turns but workers run Bash with raw output in
context. RustySec's wedge, preserved and extended:

1. Deterministic planner default — zero LLM tokens for routine
   next-step decisions; LLM planner is opt-in and capped.
2. Graph digest, not graph dump: planner/worker context is counts,
   gaps, and top-K assets; detail fetched by typed query.
3. Envelopes per adapter with caps (DH-20); raw traffic/output in
   evidence store, cited by ID.
4. Intent dedup + cache classes: identical work is never re-run
   inside freshness TTL; retest replays proof, not whole scans.
5. Per-intent budgets with hard stops; engagement budget is the sum
   of intent caps, visible before the run starts.
6. Skill slices per intent (≤1,200 tokens), not catalog loading.
7. Model routing unchanged: cheap for classification/synthesis of
   routine envelopes, strong only for chain hypotheses.

Hypotheses to measure (§12): planner dispatch ≤2,500 tokens;
engagement recon-to-coverage cost vs single-loop baseline; tokens
per validated finding. All labeled mock vs live.

## 11. Security invariants and abuse resistance

- Intent validation is Rust code; LLM/skill/tool text cannot create
  approvals, widen scope, raise budgets, or mark coverage tested.
- Proxy is scope-bound and loopback; CA key 0600; recordings
  redacted; proof quotes checked verbatim against recordings.
- Callback listener is operator infrastructure; payloads carry
  unique tokens; callback data minimized and redacted.
- Concurrency governor prevents self-DoS of target; 429/WAF signals
  pause intents with disclosure instead of hammering.
- Graph/proof data is target-sensitive: 0600, retention, export
  warnings, redaction gate on reports (Phase 8) covers excerpts.
- AGPL/GPL tools (Arjun, subzy, x8, sqlmap) are user-installed
  subprocesses only — never vendored, linked, or bundled; license
  boundary stated in docs (Appendix A).
- DVWA/lab boundary unchanged: localhost only, never exposed.

## 12. Benchmark and definition of "exceed"

Measured on DVWA lab + fixture engagements, mock and live labeled:

| Metric | Today | Phase 11 target (hypothesis) |
|---|---|---|
| Assets discovered (DVWA lab) | httpx/katana endpoints only | + archive/JS/param assets, counted |
| Coverage cells tested | n/a (no ledger) | ≥90% of applicable asset×class cells in lab run |
| Tokens per validated finding | unmeasured | measured; deterministic planner < LLM planner |
| Proof-bound findings | 0% (evidence IDs only) | 100% of validated findings proof-bound |
| Planner tokens per dispatch | n/a | ≤2,500 est. (deterministic: 0) |
| Resume correctness | session-level | engagement resume, zero duplicate intents |
| False promotion | 0 (validator) | 0 — proof criteria enforced |

"Exceed ARTEX" claim requires: coverage ledger + proof binding +
retester at parity, with lower tokens per validated finding and
typed-only execution. Until measured, it is a hypothesis.

## 13. Non-goals (explicit)

- No raw Bash/shell for workers; no Kali toolchain bundling.
- No unrestricted exploitation, persistence, credential attacks,
  password spraying, or data exfiltration/dump.
- No public OAST; no takeover claiming; no cache poisoning of
  shared caches; no smuggling desync payloads v1.
- No auto-install/download of tools, wordlists, browsers, DBs, CAs.
- No skill authoring/catalog; no copying ARTEX code/design (AGPL).
- No multi-tenant/server mode; single-operator CLI/TUI stays.

## 14. Testing

- Graph: migration from v4 fixture, canonical dedup, coverage
  derivation, intent dedup/coalescing, resume idempotence.
- Planner: deterministic intent generation golden tests on fixture
  graphs; LLM proposal validation (scope/risk/budget rejects);
  stop conditions; budget hard stops with summary.
- Workers: claim atomicity, concurrency governor, approval queue,
  intrusive approve-each, crash/timeout recovery, no duplicate runs.
- Proxy: scope blocking, redaction corpus, CA handling, proof quote
  verbatim check, retester diff (still-vuln/fixed/inconclusive).
- Adapters: parser goldens (normal/malformed/huge/adversarial),
  fake-binary argv snapshots, flag-injection rejects, envelope caps.
- Active probes: DVWA lab scenarios per class (SSRF callback to
  loopback listener, SSTI canary, SQLi detection, IDOR two-account
  DVWA users, race/cache differentials), approval semantics.
- Corpus: operator skill collection hash unchanged; routing per
  intent asserted on fixture prompts.
- Gates per wave: fmt, clippy -D warnings, tests, release build,
  cargo-audit, benchmark mock; live DVWA procedure updated.

## 15. Work breakdown (human-effort sizing)

| Step | Contents | Estimate |
|---|---|---|
| 11.1 | Migration 0005 graph/coverage/intents/proof + storage API | 2–3 d |
| 11.2 | Envelope graph-write seam for existing 11 adapters | 2 d |
| 11.3 | Deterministic planner + intent validation/dedup | 3 d |
| 11.4 | Worker pool, governor, approvals queue, hunt CLI, resume | 3–4 d |
| 11.5 | LLM planner opt-in + budget + proposal validation | 1–2 d |
| 11.6 | Recording proxy + CA + redaction + proof binding | 4–5 d |
| 11.7 | Retester + report proof/coverage sections | 2 d |
| 11.8 | Deep recon adapters (gau, crt.sh native, dnsx, JS, param, vhost) | 4–5 d |
| 11.9 | Active probes (SSRF/SSTI/SQLi/IDOR/race/cache/smuggling) | 4–5 d |
| 11.10 | Chaining/prioritization + TUI engagement view | 3 d |
| 11.11 | Benchmark, docs, decision record, live DVWA procedure | 2 d |

Total ≈ 30–38 human-days across six waves; each wave independently
shippable. Estimates are sizing, not calendar promises.

## 16. Risks

- Scope creep into ARTEX-clone: mitigated by wave gates and
  non-goals; depth first, platform never.
- Proxy TLS complexity/pinning: metadata-only fallback disclosed.
- Callback listener abuse surface: operator-owned, token-gated,
  DNS-first, documented hardening.
- Planner loops burning budget: dedup, caps, hard stops, summaries.
- False coverage confidence: coverage derived from evidence only;
  `tested-clean` wording avoids "secure" claims.
- Tool dormancy/licenses (Appendix A): subprocess-only boundary,
  reject list honored, flag verification vs real binaries per wave.
- Target harm from concurrency: governor, backoff, pause signals.

## 17. Definition of done (per wave)

Tests/gates green, docs + decision record updated, benchmark numbers
recorded labeled mock/live, DVWA lab procedure exercised for the
wave's surface, no invariant weakened, operator skill corpus
byte-identical, local commit per wave, no push without approval.

## Appendix A — Candidate tool evaluation (official docs, 2026-12-11)

Adopt: gau (MIT, `--json`; provider allowlist wayback+commoncrawl
default, otx/urlscan opt-in disclosure), crt.sh native source (one
cached query/domain, `deduplicate=Y&exclude=expired`, candidates
only), dnsx (MIT, JSONL, always `-duc`, explicit `-rl/-t`, wildcard
filtering), katana `-jc/-jsl` extension + jsluice offline (MIT,
JSONL, secrets redacted), ffuf vhost profile (existing adapter,
redirects off, baseline calibration), interactsh self-hosted only
(MIT; operator infrastructure), nuclei sqli/ssti tags first tier.

Adopt with hard constraints: subzy (GPL-2.0 subprocess-only, JSON,
CNAME evidence first, UNVERIFIED, never claim) or nuclei takeover
templates — one path; param discovery Arjun (AGPL, `--ratelimit`,
JSON, fewest requests) vs x8 (GPL, Rust, JSON, dormant) — pick one
at Wave D start; sqlmap detection-only flag allowlist (GPL-2.0
subprocess-only, text-parse lower-confidence).

Reject: waybackurls (no license, redundant), massdns (no rate/
wildcard controls, disproportionate), LinkFinder/SecretFinder (no
JSON, dormant, raw secrets), tplmap (unmaintained, exploitation-
first), SSTImap as adapter (exploitation-first, interactive),
massdns-style brute force by default, public OAST.

License boundary: GPL/AGPL candidates are user-installed
subprocesses, never vendored/linked/bundled into RustySec releases.

Unverified before build (probe vs pinned binaries): gau rate flag,
subzy fingerprint freshness/JSON schema, x8 delay flag names,
interactsh-client JSON flags, sqlmap structured output, nuclei
sqli/ssti template coverage, exact latest versions.

## Appendix B — Example operator flow (post-build)

```sh
rustysec engagement new --scope scope.toml --name example-com
rustysec hunt --engagement example-com --autonomy assisted \
  --skills-compat ~/bug-bounty-skill --budget-tokens 200000
rustysec graph coverage --engagement example-com
rustysec intent list --status awaiting-approval
rustysec findings validate <id>          # retester over proof
rustysec report --type bug-bounty --format md --out report.md
```

## Appendix C — Open questions (non-blocking)

1. Proxy v1: full TLS MITM vs HTTP + CONNECT metadata?
2. Callback listener: loopback-only v1 or operator-VPS guidance too?
3. Param discovery: Arjun vs x8 vs defer?
4. JS analysis: Rust extractor vs jsluice subprocess?
5. Engagement export: bundle format reuse (session-bundle) or new?
6. LLM planner default tier and planning budget share?

## Appendix D — Implementation seams and known friction (architecture inventory)

- Graph ingestion must hook the existing finding-sink seam but consume
  pre-cap parser observations, not capped envelopes; a typed
  observation contract per adapter is Wave A work. Asset identity
  tension to resolve: findings are project-scoped, evidence is
  session-scoped, graph is engagement-scoped.
- Coverage cells include auth-state as a dimension; today's coverage
  is tool-executed booleans and cannot distinguish tested-clean from
  untested — the ledger fixes exactly that.
- Workers contend on the synchronous `ApprovalHandler`, `&mut`
  PolicyGate, and shared store; Wave B includes the concurrency
  redesign (serialized approvals, gate/store locking discipline)
  rather than assuming parallelism is free.
- The recording proxy is the hardest fit: no TLS stack in the tools
  crate today (validation transport is HTTP-only), current adapters
  deliberately omit raw bodies, and capture approval semantics for
  operator-initiated traffic differ from per-tool-call approval.
  Wave C starts with the TLS/CA/lifecycle decision; HTTPS validation
  shares that decision.
- New contracts (intent, asset, coverage cell, capture) follow the
  existing `*/v1` schema pattern; new subsystems inject persistence
  via traits like today's AuditSink/EvidenceSink/ToolCache.
