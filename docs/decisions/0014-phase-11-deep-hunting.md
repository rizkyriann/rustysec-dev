# Decision 0014 — Phase 11 deep hunting implementation

Append-only by wave. Rizky approved defaults DH-1..DH-20 in
`docs/deep-hunting-plan.md` on 2026-12-11. This section covers
Wave A only; Waves B–F append their own sections when approved
and built.

## Wave A — engagement graph, coverage ledger, intent model (2026-12-11)

Implemented plan §4 (steps 11.1–11.2): SQLite migration 0005,
asset graph + exploration graph + coverage ledger
(asset × vuln-class × auth-state) + intent model, deterministic
graph-write seam from pre-cap parser observations, CLI inspection
commands. Verification is mock/fixture only; no live target, no
provider key. The operator skill collection was not modified.

### Schema (migration 0005, forward-only, pre-migration backup)

- Tables: `engagements`, `assets`, `asset_edges`, `intents`,
  `exploration`, `coverage`, `proof`; nullable
  `sessions.engagement_id`, `findings.engagement_id`,
  `findings.asset_id`. Indexes per plan §4.1. WAL/0600/audit hash
  chain unchanged; engagement create/archive/export, intent
  approve/skip, proof binding, and graph ingest/failure are audit
  events.
- Deviations from the §4.1 sketch: coverage primary key includes
  `auth_state` (`unauthenticated` | `authenticated` |
  `authenticated:<profile-label>`, Appendix D); asset kinds add
  `file`/`package` for the local adapters
  (gitleaks/semgrep/trivy have no network asset); intents add
  `auth_state`, `budget_seconds`, `attempts`, `dedup_key`,
  `claimed_at`, `updated_at`; exploration adds
  `tool_execution_id` + `auth_state`. Migration DDL is idempotent
  (`IF NOT EXISTS` + conditional column adds) so a partially
  applied 0005 resumes.
- Asset identity is canonical (decision 0012: lowercased host,
  default scheme port dropped, port-aware service/endpoint forms;
  query values stripped, parameter names kept). Re-observation
  updates `last_seen`/attrs, never duplicates. Host kind heuristic:
  IP/single-label → `host`, two labels → `domain`, more →
  `subdomain` (no public-suffix dependency; `co.uk` apexes
  mislabel kind only, identity unaffected).

### Graph-write seam (Appendix D)

- Typed observation contract in `rustysec-tools::observations`:
  all 11 adapters emit pre-cap observations (assets/edges/coverage
  signals) from their full scope-post-filtered parsed lists,
  before envelope list caps/`cap_data`. Observations are never
  serialized into the envelope (not model-visible) and carry
  redacted fields only.
- The policy gate hands observations to an injected `GraphSink`
  after evidence storage and before the envelope returns (pre-LLM),
  only for real executions: blocked and cache-hit executions never
  write (a cache hit is not new exploration and must not refresh
  `last_seen`/coverage). Graph failure is disclosed on the
  envelope + audit, never silent. Observation fan-out is bounded
  (100k) with truncation disclosed.
- Binding is operator-only: `chat|scan|audit --engagement <id|name>`
  verifies the run's scope hash against the engagement before any
  provider/tool call (mismatch/archived/missing-scope-for-scan
  exits 3). Sessions and findings link to the engagement; finding
  coverage linkage uses deterministic class extraction
  (validation class / adapter class / template tag).

### Coverage derivation

- Cells are derived, never asserted: `tested-clean` requires an
  evidence-backed precise signal (dalfox→xss on pinned
  endpoint/params, completed run only — session-lost/incomplete
  never marks) or a done intent with evidence; `finding` from
  adapter signals (gitleaks→secrets, trivy→cve/secrets/misconfig,
  nuclei only when a template tag names a known class — a nuclei
  run alone never marks a class tested) or linked findings.
  Stronger states are never downgraded by weaker later signals.
  Direct operator override is limited to
  `not-applicable`/`false-positive`/`untested`.
- Gaps are computed (applicable classes per asset kind × requested
  auth states; a profile-specific authenticated cell satisfies the
  generic authenticated dimension), not materialized.
  `tested-clean` means tested with evidence, not secure.

### Intent model

- `propose_intent` validates deterministically: kind/risk-class/
  created-by enums, asset must exist in-graph, vuln-class/auth-state
  slugs, budget fits the engagement cap. Duplicates (same
  engagement+kind+asset+class+auth) coalesce while open or done
  within a 24 h freshness TTL. Proposing queues the coverage cell.
- Lifecycle: proposed → approved (operator; audit) → claimed
  (atomic single-winner UPDATE for Wave B workers) → done/failed/
  blocked; skip from proposed/approved/blocked. Approving an
  intent never pre-approves the tool call: intrusive stays
  approve-each at the gate (DH-7). Scope is re-checked at claim/
  execution time in Wave B; Wave A has no worker/planner.
- CLI: `engagement new|list|show|archive|export`,
  `graph assets|edges|coverage|gaps|exploration`,
  `intent list|show|approve|skip|propose` (all offline, `--json`
  supported; export is `engagement-export/v1`, redacted, 0600 to
  file). Contracts follow the `*/v1` pattern
  (`engagement/v1`, `asset/v1`, `intent/v1`, `coverage/v1`;
  `schemas/engagement-export.schema.json`).

### Retention

- Graph rows follow engagement retention: archived engagements
  past `session_retention_days` (default 0 = keep forever) prune
  via `data prune` (dry-run default), findings/sessions kept with
  links nulled. Evidence/proof follow Phase 6 evidence retention.

### Deferred (not Wave A)

Planner/worker loop and `hunt` CLI (Wave B), recording proxy +
proof capture/retester (Wave C; Wave A ships the proof table/API
only), deep-recon adapters (Wave D), active probes (Wave E),
chaining/TUI engagement view/report coverage section (Wave F).
Zero new dependencies (DH-19).

## Wave B — planner–worker loop (2026-12-11)

Implemented plan §5 (steps 11.3–11.5): deterministic
coverage-driven planner (default, zero provider tokens, no API key
required), opt-in budgeted LLM planner with Rust validation of
proposals, ≤3 typed-tool workers, noise governor, serialized
approval queue, `hunt`/`hunt resume` CLI. Mock/fixture verified
(fake adapters + mock provider); no live target, no provider key.
Operator skill collection not modified. Zero new dependencies, no
schema migration.

### Planner

- Pure function of the graph snapshot, priority order per §5.1:
  unverified findings → validation; domain → passive enumerate,
  subdomain/host/service → fingerprint, endpoint → crawl;
  adapter-backed coverage gaps (xss/cve/misconfig/info-disclosure)
  → vuln-class intents, skill-routed `hunt-*`/`vuln-*` only when
  the name exists in the operator index; stale (>7d) assets →
  re-enumeration. Gap classes without an adapter (Wave E) are
  disclosed, never fake-tested. Scope allowlist seeds assets
  deterministically (wildcard apex → domain, host:port → service,
  URL prefix → endpoint; CIDRs disclosed, not seeded).
- LLM planner (`--planner llm`): digest ≤2,500 est. tokens
  (DH-20), strict-JSON proposals, asset-in-graph + enum + scope
  re-check + risk-must-equal-Rust-mapped-risk validation, any
  tool/command/target field rejects the proposal. Planning budget
  pre-flight (estimate + 1,000 reserve) refuses before provider
  spend; usage recorded as `planning` phase; empty/invalid →
  deterministic fallback with disclosure. Skill bodies are not
  sent (names/routing only) — deviation from §5.2 "skill slices",
  deferred until a measured need; digest cap is the binding
  constraint either way.

### Workers, governor, approvals

- Intent→tool mapping is a single Rust table; arguments are
  Rust-built (endpoint query values were stripped at ingest, so
  parameterized probes use a synthetic `=test` value, disclosed).
  Mapped risk above declared risk blocks the intent. `chain` has
  no executor until Wave F; `report` is a deterministic summary.
  Coverage tested-clean on completion only for class-precise
  adapters (dalfox→xss, gitleaks→secrets).
- Claim is one atomic UPDATE…(SELECT … ORDER BY priority) in
  storage; autonomous mode leaves intrusive intents
  approved-but-unclaimed. Each worker owns a policy gate sharing
  the store, governor, and one serialized approval queue (exactly
  one prompt in flight; Appendix D redesign). No tool-output cache
  in hunt workers: intent dedup is the cache discipline, and a
  cache hit must not refresh coverage (Wave A rule).
- Governor: global + per-host token buckets at
  min(10, scope/config) req/s; adapter-internal rate flags divided
  across workers; 429/5xx/WAF signals pause the host 30s→300s
  doubling and block the intent with disclosure. Governor counts
  dispatches; per-request pacing inside an adapter remains the
  adapter's injected rate flag.
- Non-intrusive planner intents auto-approve as queue state in
  assisted/autonomous (gate approval unchanged); intrusive stays
  proposed for `intent approve` + approve-each at the gate;
  manual auto-approves nothing.

### Budgets, stop, resume, accounting

- Per-intent caps (planner 2,500 tokens/1 tool/900s, clamped to
  the engagement cap so tiny budgets still plan); engagement cap
  counts cumulative provider tokens across bound sessions plus
  this run's envelope context estimate (labeled estimate in the
  summary). Stop reasons: budget_exhausted (exit 4),
  coverage_target_reached, max_intents_reached, wall_clock_cap,
  operator_interrupt (SIGINT between intents), awaiting_approval,
  no_valid_intents. Every stop prints `hunt-summary/v1` (JSON) or
  the text equivalent and audits `hunt_started`/`hunt_stopped`.
- Resume re-validates scope hash (exit 3), requeues
  claimed/running intents, fresh gate (approvals never carried),
  done intents coalesce within the 24h TTL so finished work is
  not re-executed. Failed intents requeue while attempts < 2.
- Each hunt is a session+task bound to the engagement (scope hash,
  project link); deterministic rounds write zero usage rows.
- Bug fixed en route (Wave A latent): the findings sink held the
  store lock across the engagement-link re-lock and deadlocked on
  the first engagement-bound finding; hunt workers exposed it.

### Verification (mock/fixture)

342 tests (333 + 9: 7 hunt unit incl. mock-provider LLM planner,
1 storage claim/requeue, 1 CLI e2e with fake
subfinder/httpx/katana/nuclei/dalfox), clippy `-D warnings` clean,
cargo-audit clean. E2E: enumerate→fingerprint→crawl→validate
rounds, excluded/out-of-scope hosts never enter the graph,
intrusive dalfox proposed but never executed (0 runs), resume
executes 0 duplicate intents, tiny budget exits 4, scope mismatch
exits 3, planner provider tokens = 0 in deterministic mode.
Deferred: Waves C–F unchanged.

## Wave C — recording proxy, proof binding, retester (2026-12-11)

Implemented plan §6 (steps 11.6–11.7): in-process loopback
scope-bound HTTP/HTTPS recording proxy, operator CA, checked
proof binding, DH-10 promotion gate, replay-diff retester,
report proof citations. Mock/fixture verified (local fixture
servers only, incl. HTTPS MITM against a fixture TLS upstream);
no live target, no provider key, zero LLM calls. Operator skill
collection not modified. `docs/proxy.md` is the operator guide.

### TLS dependency evaluation (DH-19)

- rustls 0.23 + rustls-pki-types + rustls-native-certs were
  already in the tree via reqwest (aws-lc-rs provider); making
  them direct adds zero crates and no second crypto stack.
- rcgen 0.14.12 is the only genuinely new dependency (trimmed
  to ring+pem; compiled additions: rcgen, pem, yasna, base64,
  ring; x509-parser & friends appear in Cargo.lock as optional
  rcgen deps but are not compiled). Justification: CA/leaf
  certificate generation; hand-rolling X.509 DER + signing in a
  security tool is worse. cargo-audit clean (see below).
- Sync threaded proxy on rustls blocking streams; no tokio in
  the tools crate, no hyper.

### Proxy (DH-8/DH-9)

- Loopback bind enforced in Rust (non-loopback refused);
  peer-loopback check as defense in depth. Every forwarded
  request scope-checked (HTTP absolute/origin form; HTTPS
  inside CONNECT with Host == CONNECT authority); exclusions
  win; out-of-scope = local 403 + blocked capture + audit,
  never forwarded. DNS-rebinding guard: scope hostname
  resolving private/loopback blocked unless that IP is itself
  in scope. Per-host rate ceiling ≤10 req/s (429, not
  forwarded). Smuggling shapes refused (CL+TE, conflicting CL,
  obs-fold, userinfo authority). ≤32 concurrent connections.
- Full HTTPS MITM (Appendix C Q1 resolved: not metadata-only):
  operator CA from `proxy ca init` (0700 dir, cert 0644, key
  0600, overwrite refused without --force, group/world-readable
  key refused at run). Never auto-installed; per-tool CA flags
  documented. Without `--ca-dir`, CONNECT = typed 501 +
  blocked capture. Client handshake failure (pinning/CA not
  trusted) recorded blocked with disclosure, never downgraded.
  Only `proxy ca init` CAs load (issuer DN reconstructed; no
  x509-parser dep) — foreign CA PEMs refused typed.
- Upstream TLS verified vs system roots + optional
  `--upstream-ca` lab bundle; no insecure mode; failure = 502.
- Redaction before persistence: credential headers, sensitive
  query/form/session/csrf/auth fields, exact credential values
  echoed in bodies, generic secret corpus; binary bodies as
  length+SHA-256. Recording cap 1 MiB/message (truncation
  disclosed); forwarded bodies buffered (req 16 MiB / resp
  32 MiB caps). Proxy never injects auth. Captures persist as
  evidence (0600) + `captures` rows (migration 0006, schema
  v6) and upsert endpoint/parameter graph assets. HTTP/1.1
  only (ALPN http/1.1); WebSocket/h2c upgrades refused typed.
- Run approval: network-active single run (`--yes` /
  interactive / fail-closed non-interactive), engagement
  scope-hash verified, audit `proxy_started/stopped/denied`,
  Ctrl-C graceful stop, `--max-requests/--max-seconds` bounds.

### Proof binding + promotion gate (DH-10)

- `proof bind` requires a forwarded capture and a verbatim
  quote literally present in the recorded redacted response;
  secret-shaped quotes refused. Proof rows gain `capture_id`.
- `validated` now requires a proof row in storage: bare
  evidence IDs and `--force` do not promote, new findings
  cannot be born validated/reported/resolved, merge moves
  proof/retests to the survivor. `findings validate`
  promotion writes a validation-source proof row, so every
  newly validated finding is proof-bound. Legacy validated
  rows without proof get a report completeness warning.
- Reports cite proof IDs/source/capture/quote (Markdown/HTML/
  JSON); redaction gate unchanged.

### Retester

- `findings retest` replays the recorded request: scope +
  engagement hash re-checked, intrusive approve-each
  (`--yes`/interactive/fail-closed, `--dry-run` sends zero),
  recorded credentials never replayed (redacted at capture) —
  `--auth` re-supplies from the vault with binding validation.
  Truncated recordings refuse replay. Deterministic diff
  (status/length/quote): still-vulnerable / fixed /
  inconclusive, conservative (status change or wild length
  change = inconclusive, never false-fixed). Replay persists
  as capture + `retests` row; finding status never auto-changes.

### Deferred (disclosed, not faked)

`scan`/`hunt --proxy` adapter plumbing (operator-run tools use
their own proxy/CA flags meanwhile), WebSocket/h2c recording,
streaming bodies beyond buffer caps, foreign-CA loading, TUI
proof viewer (Wave F), coverage/proof report sections beyond
proof citations (Wave F). Waves D–F unchanged.

### Verification (mock/fixture)

352 tests (342 + 10: 7 proxy unit/integration incl. HTTPS MITM
+ verified upstream, scope block, rate ceiling, smuggling
shape, redaction corpus, retester diff; 2 storage
proof/capture; 1 CLI e2e CA→proxy→capture→proof→validated→
retest→report), clippy `-D warnings` clean, fmt clean,
cargo-audit clean (318 lockfile deps, --deny warnings).
Release binary 18.5 MiB (19,390,840 bytes).

## Wave D — deep recon adapters (2026-12-11)

Implemented plan §7 (step 11.8): archive URLs, certificate mining,
DNS + takeover candidates, JS analysis, parameter discovery, ffuf
vhost, katana `-jsluice`. Mock/fixture verified plus passive/
localhost live checks (below); no provider key, zero LLM calls.
Operator skill collection not modified. `docs/deep-recon.md` is
the operator guide. Zero new dependencies (DH-19): typed HTTPS
reuses the Wave C rustls stack.

### Adapters

- `archive_urls` (gau, network-passive, cap 1,200 tok): provider
  allowlist wayback+commoncrawl default, otx/urlscan opt-in with
  third-party disclosure in the approval prompt (DH-11); archived
  bodies never fetched; query values stripped in envelope,
  evidence, and observations; parameterized endpoints first;
  controlled empty `--config`. Flag spellings verified against
  gau 2.2.4 (Appendix A unverified item resolved: gau has no rate
  flag — `--threads 1` + `--timeout 30` + `--retries 1` is the
  pacing control).
- `cert_mining` (native crt.sh, network-passive, cap 1,000):
  one query/domain, `deduplicate=Y&exclude=expired`, hardcoded
  host, same-host redirects only, DNS-rebinding guard, 24 h
  passive cache, auth material never sent. SAN candidates only;
  wildcards disclosed, never expanded.
- `dns_resolve` (dnsx, network-passive, cap 1,200): always
  `-duc`, explicit `-rl` ≤10 / `-t 5`, `-auto-wildcard` +
  `-wt 5`, record-type allowlist (axfr/any/trace/bruteforce
  unreachable; flags verified against dnsx 1.3.1). Takeover
  candidates from a deterministic provider fingerprint table
  (CNAME suffix + no address answer) → unverified findings +
  `subdomain-takeover` coverage signals (finding / tested-clean /
  inconclusive-unresolved). Claiming remains a non-goal; subzy
  (GPL) not adopted — one path, the fingerprint table (Appendix A
  "one path" resolved in favor of no extra subprocess).
- `js_analyze` (network-active, cap 1,200): typed fetch (≤32 JS
  URLs, 2 MiB each, rate-paced, no redirect following, rebinding
  guard, vault auth in-process) + Rust extractor (endpoints,
  routes, param names, sourcemap discovery-not-fetch, secret
  patterns). Secret values are SHA-256-prefix hashed pre-persist
  and never stored/shown (DH-12); findings unverified with
  `secrets` coverage signals. Optional jsluice runs offline only
  on the fetched file (`urls`/`secrets`; secret records reduced
  to kind/severity/hash); absence is typed unavailable in
  `tools doctor`, Rust extractor primary (Appendix C Q4 resolved:
  both, Rust first). `katana_crawl` gains `jsluice: true`
  (`-jsluice`, verified katana 1.9.0; intrusive like `js_crawl`)
  extracting AST endpoints scope-post-filtered.
- `param_discover` (GET network-active / POST intrusive
  approve-each, cap 850): typed differential probe chosen over
  Arjun (AGPL) / x8 (dormant) per DH-13 + Appendix C Q3 — no new
  subprocess, deterministic, batch+bisect (16/batch), baseline +
  random-control calibration (soft-404/catch-all/dynamic),
  volume estimate in approval, hard cap 250 requests, rate ≤10/s,
  credential-naming candidates never probed, built-in candidate
  table or operator `tools.param_wordlist` (never downloaded).
- ffuf `vhost` mode (intrusive approve-each, cap 850):
  `Host: FUZZ.<vhost_domain>` against an in-scope service,
  wordlist entries must be single DNS labels (validated before
  approval), redirects off, wildcard-baseline clustering in Rust
  (no `-ac`), candidates scope post-filtered (exclusions win),
  apex/wildcard scope re-checked at execution. Chat/tool-call
  only; the guided-scan pin has no vhost-domain input (disclosed).

### Graph, coverage, planner

- All five adapters emit pre-cap observations (endpoint/parameter
  assets from archive/JS/params, host assets from cert/dns/vhost)
  through the Wave A seam; blocked/cache-hit executions never
  write. Cache classes: passive-network 24 h (archive/cert/dns),
  active-network 2 h (js/param).
- Coverage: `dns_resolve`→subdomain-takeover and
  `js_analyze`→secrets are class-precise (parser signals +
  intent-completion); archive/cert/param mark no vuln class.
- Hunt: new intent kinds `archive|certs|dns|js|params` (dedup
  must not coalesce them with enumerate/crawl); deterministic
  planner emits the passive domain trio, dns on subdomains/hosts,
  js on JS endpoints, GET params on other endpoints, and
  takeover/secrets gap intents; LLM planner may propose the new
  kinds under the same Rust validation. Secrets gaps off JS
  endpoints are disclosed, never fake-tested with nuclei.
- Guided-scan pins for all five tools (GET profile for params);
  TUI scan-form parity; `tools doctor` shows gau/dnsx versions,
  built-in adapters, and jsluice presence. Knowledge coverage
  gains a `deep-recon` phase.

### Tools installed on the VM (operator-approved Wave D install)

gau 2.2.4 and dnsx 1.3.1 from official GitHub releases into
`~/.local/bin`, SHA-256 verified against the release checksums
files (gau `10e2e248…`, dnsx `438b9646…`). jsluice has no
official release binaries and no Go toolchain is present, so it
was not installed; the adapter reports typed unavailable and the
Rust extractor covers JS analysis. RustySec itself still never
auto-installs anything.

### Deferred (disclosed, not faked)

Sourcemap fetching/source extraction, ffuf vhost via guided-scan
pin or hunt intent (needs a service+domain pair the intent model
does not carry), multi-wordlist content-depth sequencing beyond
planner re-runs, JS DOM-sink analysis (Wave E XSS depth),
takeover provider claim-state checks. Waves E–F unchanged.

### Wave D live verification (passive/localhost only, 2026-12-11)

Deterministic hunt (0 planner tokens, no provider key) against a
localhost fixture (`127.0.0.1:18099`: JS file + search endpoint)
plus passive `example.com` domain: js/params/dns/archive/
enumerate intents executed through the gate, graph grew to 12
assets, secrets + subdomain-takeover coverage tested, envelope
est. 3,512 tokens for the mixed run; localhost-only hunt: 6/6
intents done, 11 assets, 2,770 envelope est. tokens. Two live
defects found and fixed: (1) socket writes in the typed fetch
now use `MSG_NOSIGNAL` — the CLI's deliberate SIGPIPE=SIG_DFL
meant a reset crt.sh connection killed the whole hunt (exit
141); now a typed failure. The same latent issue in the Wave
B/C proxy/validation transports is a disclosed follow-up.
(2) Finally-failed intents (attempt cap reached) now coalesce
on re-proposal within the dedup TTL; previously the planner
re-proposed a failing cert intent every round. VM egress
limits disclosed: gau providers returned 0 URLs and direct
crt.sh TLS was reset (curl via proxy env works; typed fetch
deliberately ignores proxy env), so archive/cert live data
remains fixture-verified, not live-proven. dns_resolve live
against example.com completed. Release binary 19,855,864
bytes (18.9 MiB, +0.44 MiB vs Wave C).

## Wave E — active validation (2026-12-11)

Seven typed intrusive probes (`crates/rustysec-tools/src/active_validation.rs`),
all approve-each through the policy gate, Lab/BugBounty only, no
cache, rate ≤10 req/s (scope/config may lower), compact envelopes
(≤~1,000 est. tokens), findings `unverified` with proof candidate;
`validated` still requires bound proxy proof or validation-engine
evidence (DH-10). Coverage is marked only on conclusive runs;
inconclusive verdicts leave the cell untested (enforced in the
probe outcome and in hunt intent completion). Credential-naming
parameters are refused. Operator guide: `docs/active-validation.md`.

### Probes

- `ssrf_probe` (DH-14): baseline + one callback probe against a
  native loopback listener (`127.0.0.1:0`, unique token path,
  concurrent accept) or an operator-owned
  `tools.ssrf_callback_url`. Public OAST/collaborator suffixes are
  denied in config validation and rechecked at prepare; nuclei
  `-ni` stays on. Callback receipt is egress evidence (medium,
  unverified), not exploitable-SSRF proof. Operator-URL mode
  cannot confirm egress locally: verdict
  `inconclusive-egress-unconfirmed`, no coverage marked.
- `ssti_probe` (DH-15): baseline + arithmetic canaries for five
  template families; detection requires rendered product absent
  from baseline and literal expression absent. Reflection alone is
  not a finding; no code-execution/file/shell payloads. The
  validation engine gained an `ssti` class reusing the same
  canaries, so promotion needs deterministic evidence.
- SQLi (DH-15): nuclei `sqli`/`ssti` profiles (intrusive,
  tag-selected, blind/time-based/OAST/OOB excluded, `-ni`) plus
  `sqlmap_detect`, a detection-only subprocess with a hard argv
  allowlist (`-r` 0600 request file, `-p`, level/risk 1,
  threads 1, delay ≥1, `--technique=BE`, batch/flush/fresh,
  timeout/retries bounded). No union/time/stacked, no
  dump/enumeration/os/file flags are ever constructed; auth rides
  in the request file, never argv; `Payload:` lines are dropped.
  Text-parse verdict is lower-confidence (medium, unverified).
- `idor_probe` (DH-16): two distinct operator profiles
  (`--auth` + `--auth-b`, both binding-validated by the gate
  before approval), GET-only, ≤3 ids, A/B/unauthenticated
  comparison on status/length/hash/similarity/owner-marker;
  bodies are hashed, never stored. No bulk enumeration.
- `race_probe` / `cache_probe` / `smuggling_probe` (DH-17):
  bounded parallel burst (2–8, finding only on duplicate POST
  success markers), unique cache-busters with an inert `.invalid`
  canary (never poisons shared caches), and raw-head parser
  differentials with no CL/TE conflict or desync payloads.
  Differentials alone are inconclusive; smuggling consistency
  does not rule out desync, and the envelope says so.

### Hunt / CLI integration

Deterministic planner proposes Wave E validate intents from
coverage gaps (priority 48) and unverified Wave E findings (92);
IDOR requires `--auth-b`; SQLi prefers `sqlmap_detect`, falling
back to the nuclei `sqli` profile. Guided-scan pins, chat/scan
`--auth-b`, TUI guided-scan tool list, knowledge coverage phase,
and tools doctor (callback mode/host, public-OAST denial) are
wired. Endpoint coverage classes gained race/cache/smuggling.

### Tools installed on the VM (operator-approved Wave E install)

sqlmap 1.10.12 from the official PyPI sdist into
`~/.local/share/sqlmap-1.10.12/` with a `~/.local/bin/sqlmap`
wrapper, SHA-256 verified against PyPI metadata
(`e5acfbea…119f`). GPL-2.0: subprocess only, never bundled,
linked, or vendored. RustySec itself still never auto-installs
anything. Zero new Rust dependencies (318 in Cargo.lock).

### Deferred (disclosed, not faked)

SSRF DNS-only confirmation; nuclei OAST/self-hosted interactsh
(`-ni` always); blind XSS via operator callback; IDOR
state-changing comparisons (GET-only is stricter than the
read-only default); IDOR coverage auth-state keyed to account A
(both profiles disclosed in envelope/audit); sqlmap subprocess
request count unknown (`requests_sent: 0`, disclosed); TUI
guided scan has no `--auth-b` field, so IDOR pins need CLI/chat;
guided nuclei pin remains the default profile (sqli/ssti via
tool call/hunt).

### Verification (mock/fixture)

Fixture tests cover: intrusive denial despite pre-approved
class, SSRF callback receipt, SSTI evaluation, cache canary,
race duplicate success, smuggling consistency, credential
parameter refusal, out-of-scope block, public-OAST config
rejection, two-account IDOR (bodies hashed, cookie absent,
missing `--auth-b` typed error), sqlmap argv allowlist + parser
(payload lines dropped) and a fake-binary gate flow, planner
mapping (IDOR gated on second auth, sqlmap preferred/nuclei
fallback, under-classified intents blocked), and CLI
doctor/pins. Full workspace suite, clippy `-D warnings`, and
cargo-audit results are recorded in the Wave E commit message.

### Wave E live verification (DVWA localhost only, 2026-12-11)

DVWA restored on `127.0.0.1:8080` only (setup re-run after VM
reset; two lab accounts, security low, isolated data dir, rate
5 req/s, deterministic hunt, zero LLM tokens). Nuclei default
profile exceeded 12 minutes on DVWA and was killed/disabled for
the live run (disclosed; sqli profile remains fixture-verified).
Two live defects found and fixed: (1) inconclusive Wave E
envelopes could become tested-clean via hunt intent completion —
now coverage requires a conclusive envelope state; (2) completed
exploration intents starved coverage-gap intents (638 gaps,
planner proposed nothing) — planner now filters dedup-coalesced
intents before truncation. After fixes, hunt rounds proposed and
executed intrusive intents approve-each (PTY gate prompts):
sqlmap 3× not-injectable on the discovered parameterized
endpoints (`fi/?page`, `instructions.php?doc`; katana surface
was login-limited, so the DVWA SQLi endpoint was not in the
graph — no vulnerable verdict is claimed), SSRF/SSTI
inconclusive session-lost on `fi/?page` with coverage correctly
left untested, SSRF no-callback and SSTI not-evaluated
tested-clean on `instructions.php?doc`, IDOR 14 done
tested-clean (shared pages, no owner-bound object — no IDOR
finding claimed), race/cache/smuggling 15 done each.
Coverage tested rose 2 → 71 cells; envelope est. 625–827 tokens
per Wave E probe. Findings stayed `unverified`; the only finding
was the pre-existing PHP fingerprint. Release binary
20,235,512 bytes (19.3 MiB, +0.36 MiB vs Wave D). Operator skill
files verified byte-identical against the pre-Wave-E hash
manifest (249 files).

### Wave F — chaining, prioritization, synthesis, final gate (built)

- **Synthesis core** (`rustysec-report/src/synthesis.rs`, zero new
  dependencies, no schema migration — synthesis is derived from the
  existing graph/findings/proof tables): `engagement-synthesis/v1`
  aggregates coverage summary (tested/applicable with per-class
  matrix; gaps = applicable − tested), proof summary (validated,
  proof-bound validated %, proof rows, latest-retest verdict counts),
  attack chains, and prioritized open intents. Caps disclosed:
  findings 500, chains 50, intents 50.
- **Chaining (DH-18 proof-per-link):** deterministic correlation
  rules over stored findings/assets (exposed-service→CVE→endpoint,
  SSRF→internal service, IDOR→sensitive endpoint, secret→authenticated
  surface, open-redirect→auth, same-host multi-class). A chain is
  `validated` only when every finding link has bound proof; asset
  links are context ("asset-observed"), never proof; missing proof is
  listed per chain; false positives never form links. LLM-proposed
  chains are validated against stored IDs (invented links dropped with
  disclosure, <2 surviving links or no finding link rejected) and the
  status is recomputed from stored proof — the model cannot assert a
  validated chain.
- **Transparent prioritization:** score = asset value (0–25) +
  coverage gap (0–25) + signal strength (0–35) + cost efficiency
  (0–15), every component and reason printed; envelope-token estimates
  disclosed. The hunt planner (deterministic and LLM) now ranks by
  this score; model priority is only a signal input, never the final
  rank. The deterministic planner proposes a read-only `chain` intent
  when ≥2 unverified findings exist; the executor correlates offline
  with zero tokens and asserts no coverage.
- **CLI:** `graph chains [--validated]`, `graph prioritize [--limit]`
  (text + `--json`), synthesis line in `engagement show`,
  `report --engagement <name|id>` (findings filtered to the
  engagement, synthesis embedded; unknown engagement exits 2).
- **Reporting:** Markdown/HTML render the engagement-synthesis
  section (coverage ledger, proof + retest summary, chains with
  per-link proof state, prioritized intents); JSON carries
  `synthesis`. CSV/SARIF remain finding-row formats (no synthesis
  section — disclosed). Bug-bounty reports keep only validated chains
  and strip the coverage matrix/intent queue. Narrative projection
  includes top chain IDs + coverage %; the grounding validator
  rejects invented `chain_…` IDs.
- **TUI:** screen 9 `Engage` — engagement summary, coverage matrix,
  proof/retest counts, chain counts, prioritized queue with scores,
  budget gauge; `Enter` opens the proof viewer (score reasons, chains
  with per-link proof state, bound proof rows with redacted quotes and
  retest verdicts); `A`/`S` approve/skip intents through the existing
  confirm-modal discipline (arming delay, Enter never confirms;
  approval is queue state only — intrusive tool calls still
  approve-each); `[`/`]` switch engagement; finding detail shows bound
  proof rows. Browsing creates no database.
- **Benchmark (§12, mock, honest):** deterministic fixture engagement
  (27 assets, 4 findings) in `benchmark --mock`: coverage 420/442 =
  95.0% tested (scripted fixture state, disclosed — not a lab run),
  proof-bound validated 2/2 = 100%, chains 4 (2 validated, 2
  unverified), planner tokens/dispatch deterministic 0 vs LLM digest
  est. 398, planner tokens/validated finding 0.0 vs 199.0, duplicate
  intents on resume 0 (real storage dedup), false chain promotions 0
  (incl. invented LLM chain), top-20 prioritized intents 705 est.
  tokens, synthesis JSON 1,205 est. tokens. Phase 4 totals in the same
  run: baseline 101,362 in / 27 calls / rubric 5/6; Phase 3 stack
  37,339 / 22 / 4/6; optimized 30,460 / 18 calls / 8 cache hits / 6/6;
  zero false positives. Full table:
  `docs/benchmark/phase-11-measurements.md`. **ARTEX was not run,
  installed, or measured** — "exceed ARTEX" is mechanism parity plus
  typed-only execution; lower tokens vs ARTEX remains unmeasured.
- **Verification:** 378 tests passing (372 → 378: synthesis unit
  tests, Wave F CLI integration, TUI engagement/proof-viewer test,
  benchmark assertions; the pre-existing D9-13 frame-render timing
  test is marginal on this VM — 15–19 ms vs the 16 ms budget — and
  fails intermittently at Wave E HEAD too, verified in a clean
  worktree, so it is environment noise, not a Wave F regression); clippy `--workspace --all-targets -D
  warnings` clean; `cargo fmt --check` clean; cargo-audit clean (318
  dependencies, 1,640 advisories, zero vulnerabilities); zero new
  dependencies. Release binary 20,619,384 B (19.66 MiB, +384 KB vs
  Wave E), cold start `--version` median 5.8 ms (first run 155 ms
  page-cache cold). Skills corpus byte-identical (249 files,
  aggregate SHA-256 manifest unchanged).
- **Deviations/deferred (disclosed):** no new schema migration;
  CSV/SARIF carry no synthesis; bug-bounty synthesis strips coverage
  matrix + intent queue; tokens/validated-finding counts planner
  dispatch only, not envelope synthesis; mock coverage is scripted
  fixture state — live ≥90% coverage remains unproven (Wave E live
  DVWA: 71 tested cells, login-limited surface); Wave F generates no
  new live traffic, so a fresh end-to-end live DVWA hunt + synthesis
  pass remains operator verification.
