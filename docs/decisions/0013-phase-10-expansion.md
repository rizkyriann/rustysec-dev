# Decision 0013 — Phase 10 expansion implementation

This record is append-only by wave. Rizky approved defaults DX-1..DX-18
in `docs/expansion-plan.md` on 2026-12-11. Waves B, C, and D append
their own sections; this section covers Wave A only.

## Wave A — auth vault, nmap, katana (2026-12-11)

Implemented steps 10.1–10.3: the auth-session vault, `nmap_scan`, and
`katana_crawl`. Verification is mock/fake-binary only: no real nmap or
katana was installed, no live provider key was used, and no live target
was contacted. Live verification remains the opt-in procedure in
`docs/live-smoke-phase-10-wave-a.md`.

### Auth-session vault (DX-12, DX-13)

- CLI: `rustysec auth add|list|show|forget`. `add` accepts material
  only from stdin or `--from-file`; there is no argv/chat/model path for
  header names or values. A scope is required (`--scope`, configured
  scope file, or default scope path). Hosts come from repeatable
  `--host` or are derived from the scope allowlist.
- Storage: `<data-dir>/auth/<label>.toml`, directory `0700`, profile
  `0600`, atomic temp-file-plus-rename writes, symlink and
  loose-permission refusal on load. Profiles are not stored in SQLite
  or `config.toml`, are excluded from backups/exports, and do not carry
  over session resume; the operator re-supplies `--auth <label>` per
  run.
- Binding: every profile is bound to a scope hash and host allowlist
  (exact host/IP or `*.suffix`) with mandatory expiry (default 12 h,
  allowed 1–168 h). Scope mismatch, out-of-allowlist target, and expiry
  fail closed before approval; execution never silently downgrades to
  unauthenticated.
- Selection is operator authority: `--auth <label>` on `scan`/`chat`.
  The model sees only label/kind/expiry (for example, auth profile
  "dvwa-lab" (cookie, expires in …)). Normalized approval/audit args
  carry `auth_profile: <label>` only. Audit events carry label, kind,
  target host where relevant, and hash prefix — never header names or
  values.
- Injection: httpx, nuclei, and katana receive a `0600` header file in
  the adapter temp directory and only its path in argv (`-H <path>`).
  Tool stdout/stderr and parse-failure evidence are scrubbed for exact
  header/cookie values before parsing or persistence, in addition to
  the generic redaction corpus. Cookie/Set-Cookie values are now
  redacted as whole header values, including JSON-quoted forms.
- Cache keys include the full auth-profile hash component for
  auth-capable adapters; only a hash prefix is ever disclosed.
- Session loss is disclosed heuristically where the tool output can
  support it: httpx/katana set `data.auth.session_lost` and warn when
  all shown results look like login/401/redirect-to-login. Nuclei
  discloses the profile used but makes no session-state claim from
  findings alone.
- At-rest protection is `0600` plus the operator's disk encryption.
  No passphrase-encrypted vault is claimed in v1.

Deviation: nmap does not inject auth. Nmap has no safe header-file
channel, and NSE `http.cookie` script arguments would place material
in argv and potentially XML. When `--auth` is selected, nmap discloses
the profile as unused and warns instead of leaking material. Guided
scan and chat still pre-validate profile scope/expiry; per-target host
binding is gate-enforced for adapters that actually inject material.

Deviation: the TUI auth screen with add/forget is deferred to the
cross-cutting step 10.9. Wave A provides the CLI and label/kind/expiry
presence in `tools doctor`; TUI tool rows gain nmap/katana through the
shared descriptors. Values are never rendered.

### nmap adapter (`nmap_scan`) (DX-2, DX-3, DX-4, DX-16–DX-18)

- User-installed binary only (`nmap -V`, floor 7.0.0, PATH or
  `tools.nmap_path`); RustySec never bundles nmap (NPSL) and never
  downloads it. Missing/too-old/disabled tools are not advertised and
  a pinned missing tool exits 6 with an install hint.
- Typed profiles only: `connect` default (`-sT -sV --version-light`,
  unprivileged), and intrusive approve-each `syn`, `udp`, `os`, and
  `scripts-safe`. Privileged profiles are refused before approval when
  the effective UID is not root; there is no silent fallback.
- NSE is allowlist-only (`safe`, `version`, `banner`, `dns-recursion`,
  `http-headers`, `http-methods`, `http-robots.txt`, `http-title`,
  `rpcinfo`, `smb-os-discovery`, `snmp-info`, `ssh-hostkey`,
  `ssl-cert`, `ssl-enum-ciphers`). Scripts require `scripts-safe`.
  Banned flags (`-iR`, `-b`, `-D`, `-S`, `--spoof-mac`, `-f`,
  `--badsum`, `--proxies`, `--data*`, `--script=all`, user script
  paths, `-A`, `-iL`, `--script-args`) are unreachable from typed args.
- Targets are concrete Rust-generated hosts from scope ∩ intent, cap
  256; CIDR intent is refused rather than expanded. Port specs are
  validated/canonicalized with expanded cap 1024; `ports` and
  `top_ports` are mutually exclusive. Rate is clamped to at most
  10/s; host timeout and retries are injected. Plain exclusions use
  `--exclude`; port-scoped exclusions and scope are post-filtered from
  parsed XML, exclusions winning.
- Parser: streaming `quick-xml` over `-oX <tempfile>`, with depth,
  host, and per-host port caps. DOCTYPE entities are refused;
  malformed/truncated/non-nmap XML is a parse failure with sanitized
  raw evidence and no fabricated structure. `nmaprun@args` is scrubbed
  before persistence. Evidence is a sanitized summary, never raw XML.
- Envelope: at most 25 hosts shown, extraports aggregated, exposed
  services as informational findings (at most 10 shown), HTTP/HTTPS
  `handoff_targets` for httpx/katana/nuclei. Cache class is
  active-network (2 h TTL through existing settings).
- Sole new dependency: `quick-xml = "=0.42.0"`, default features off,
  no serde feature. Justification: streaming, bounded parsing of nmap
  XML without loading a DOM; std/existing deps have no XML parser.
  Exact pin because the crate is pre-1.0. `cargo audit` is a gate.

### katana adapter (`katana_crawl`) (DX-5, DX-6, DX-16–DX-18)

- User-installed binary only (`katana -version`, floor 1.0.0, PATH or
  `tools.katana_path`); never downloaded or updated by RustySec.
- Standard crawl is network-active; `js_crawl`, `known_files`,
  `form_extraction`, and `headless` opt-ins are intrusive
  approve-each. Seeds are generated from scope ∩ intent and
  scheme-normalized. Injected argv forces `-jsonl -omit-raw
  -omit-body -field-scope fqdn`, depth 1–3, crawl-duration cap,
  rate ≤10/s, concurrency 5, timeout 10, retry 0, response-size cap,
  `-silent`, and `-disable-update-check`. Plain-host exclusions become
  crawl-out-scope regexes; anything not expressible is post-filtered
  and disclosed. `-no-scope`, `-automatic-form-fill`,
  `-chrome-ws-url`, `-no-sandbox`, arbitrary headless options, and
  `-update` are unreachable.
- Headless requires approval, refuses root, and uses only an operator
  system Chrome/Chromium (`tools.chrome_path` or PATH lookup). Missing
  Chrome is a typed missing-tool outcome; RustySec never downloads a
  browser.
- Parser handles nested `request`/`response` and flat endpoint JSONL
  shapes. Headers/body/raw are dropped by construction. Endpoints are
  normalized to scheme/host/path plus sorted query parameter names
  only — query values never persist. Dedup is by method + normalized
  URL + parameter names; scope post-filtering drops and counts
  out-of-scope, malformed, and capped records. Classes are
  page/api/js/form; parameterized endpoints are shown first (max 40)
  and handed off (max 50). Cache class is active-network; auth hash is
  in the key.

### Registry, skills, and pipeline integration

- `external::DEFS` descriptors drive detection, `tools list|doctor`,
  config path validation, disabled-tool validation, and skill
  availability. New config keys: `tools.nmap_path`,
  `tools.katana_path`, `tools.chrome_path`.
- Guided scan pins accept `nmap_scan` and `katana_crawl` with
  deterministic Rust execution before one synthesis call. The default
  scan pipeline remains subfinder → httpx → nuclei; it does not grow
  silently.
- Compat derivation maps skill mentions `nmap → nmap_scan` and
  `katana → katana_crawl` into `required_tools`; operator skill files
  are never rewritten. The gated corpus check passed read-only
  (184 found, 184 compat) and the aggregate `SKILL.md` hash was
  unchanged.
- Agent hand-off extraction also reads `data.handoff_targets[]`.

### Measured mock results (not live)

Mock benchmark (`benchmark --mock --runs 1`), generated fixtures only:

| tool | records | raw est. tokens | envelope est. tokens | cap | within cap |
|---|---:|---:|---:|---:|---|
| nmap_scan | 100 hosts | 7,178 | 1,189 | 1,200 | yes |
| katana_crawl | 100 deduped endpoints from 1,000 records | 33,448 | 1,180 | 1,200 | yes |

These are mock measurements of parser/envelope behavior, not live
provider or live tool results. DX-18 remains a cap to re-check against
real tool output in the live procedure.

Offline gates on 2026-12-11: `cargo fmt --all -- --check`;
`cargo clippy --workspace --all-targets -- -D warnings`;
`cargo test --workspace -j2` — 287 passed (baseline 272);
`TMPDIR=~/workspace/.tmp cargo build --release -j2` — binary
16,520,440 bytes; `cargo audit` — 301 crate dependencies scanned
against 1,640 advisories, no vulnerabilities reported; release
`tools doctor` smoke in a hermetic HOME (exit 0) —
gitleaks/subfinder/httpx/nuclei detected, semgrep version probe timed
out in the hermetic HOME, nmap/katana missing with install hints, auth
profiles none. The gated
skill-corpus compat test passed read-only (184 found, 184 compat) with
the aggregate `SKILL.md` hash unchanged.

### Interfaces for Waves B/C/D

- Auth material: `rustysec_tools::auth::{AuthVault, AuthMaterial,
  AuthProfileMeta, AuthKind}`. `AuthVault::{new, add, list, meta,
  load, forget, dir}`; `AuthMaterial::{meta, label, kind, hash_prefix,
  cache_key_component, model_label, disclosure, validate_binding,
  write_header_file, scrub, scrub_bytes}`.
  `AuthMaterial::header_pairs()` is `pub(crate)` for later argv-only
  channels (ffuf/dalfox) and must be paired with audit/evidence
  redaction plus `scrub`/`scrub_bytes`. Prefer `write_header_file`
  whenever the tool supports a header file.
- Settings: `ExternalSettings.auth: Option<Arc<AuthMaterial>>` is
  operator-selected material resolved by the CLI; adapters must not
  accept profile selection or header material from model tool args.
  `ExternalSettings.chrome_path` is the system-browser path.
  `assume_privileged` is a test seam only and must never be set from
  operator config.
- Gate contract: `PreparedCall.auth: Option<AuthBinding>` and
  `PreparedCall.requires_privilege: bool`. The policy gate validates
  auth scope/host/expiry and privilege after the scope verdict and
  before approval, emitting secret-free `auth-used`/`auth-blocked`
  audit records. New adapters that inject auth must set `auth` with
  the concrete target hosts; adapters that cannot inject safely must
  disclose non-use rather than placing material in argv.
- Adapter pattern: add a descriptor to `external::DEFS`, implement a
  typed `Tool` in a wave module, register it from
  `register_adapters`, add cache kind/TTL mapping, config path key +
  known-leaf entry, compat `REGISTRY_TOOLS` mapping, and guided-scan
  pin handling only where deterministic pinning is intended. Shared
  `pub(crate)` helpers in `external.rs` (`Adapter`, `TempDir`,
  `descriptor`, `finding`, `cap_data`, `clean_field`, `parse_jsonl`,
  `validate_targets`, failure constructors, `with_auth_label`,
  `add_auth_disclosure`) are the reuse surface.
- Envelope auth shape: `data.auth = {profile, kind, hash_prefix,
  expires_at, session_lost?, heuristic?}` with warnings for
  session-lost or non-injection. Add disclosure after parsing/scrubbing;
  keep the total envelope within its DX-18 cap.

### Unverified against real binaries

Flag spellings and output shapes below are implemented from the plan
and documentation, fake-binary fixtures, and installed-tool help where
available. They must be verified in the live procedure before any
live claim:

- httpx `-H <file>` semantics (installed help lists `-H` headers but
  does not state file support); nuclei `-H` file support was verified
  from installed help on 2026-12-11.
- Katana `-H <file>`, `-omit-raw`/`-omit-body`, `-field-scope`,
  `-crawl-duration` units, `-max-response-size` units,
  `-known-files all`, `-form-extraction`/`-xhr`, `-system-chrome`,
  JSONL nesting/source/tag/attribute shapes, and Chrome
  auto-download behavior. Katana was not installed during Wave A.
- Nmap XML attribute completeness against a real binary; the fixture
  follows the documented shape. Nmap was not installed during Wave A.
- Minimum versions nmap 7.0.0 and katana 1.0.0 are pinned floors, not
  live-verified compatibility claims.
- Katana headless root/Chrome checks currently run at execute time
  after approval; missing Chrome therefore surfaces as a typed tool
  outcome rather than a pre-approval refusal.

## Wave B — ffuf, whatweb, trivy (2026-12-11)

Implemented steps 10.4–10.5: `ffuf_discover`,
`whatweb_fingerprint`, and the local `trivy_scan`. Verification is
mock/fake-binary only: no real ffuf, whatweb, or trivy was
installed, no live provider key was used, and no live target was
contacted. Live verification remains the opt-in procedure in
`docs/live-smoke-phase-10-wave-b.md`.

### ffuf adapter (`ffuf_discover`) (DX-7, DX-8, DX-13, DX-16–DX-18)

- User-installed binary only (`ffuf -V`, floor 2.0.0, PATH or
  `tools.ffuf_path`); version parsing anchors on the
  `ffuf version:` label so `git-…` source-build hashes are never
  read as a version. Missing/too-old/disabled tools are not
  advertised and a pinned missing tool exits 6 with an install
  hint.
- Wordlist is operator authority: `tools.ffuf_wordlist` local file
  only (URL refused in config validation and pre-flight), never
  model/skill-supplied, never downloaded. Pre-flight (bounded
  streaming read of the operator path in `prepare`, so the
  estimate is part of the approval prompt) counts entries, bytes,
  and the content SHA-256; caps are entries ≤100,000
  (`tools.ffuf_max_wordlist_entries` may only lower), file
  ≤32 MiB, estimated requests ≤100,000. Entries with
  whitespace/control/backslash, absolute URLs, `//` prefixes,
  `..` segments, or `FUZZ` are refused so discovery stays under
  the approved target prefix. Execution re-pre-flights and
  refuses if the wordlist hash changed since approval — the
  approved volume is the executed volume.
- Volume estimate in normalized/approval args and the envelope:
  entries × (extensions+1), auto-calibration probes 0
  (calibration is off; soft-404 clustering is deterministic in
  Rust), rate cap ≤10/s (scope may lower), estimated seconds,
  maxtime cap 600s, and a may-truncate flag. Guided-scan pins
  pre-check wordlist configuration/pre-flight before any provider
  call (exit 2 with hint).
- Modes: `discover` GET path discovery is network-active
  (approve class); `param`, `body` (POST/PUT/PATCH), and
  `header` fuzzing are intrusive approve-each, never
  pre-approvable. Exactly one `FUZZ` in the mode-appropriate
  place; FUZZ in the authority/host is refused. Credential
  parameter/body keys (`password`, `passwd`, `credential`,
  `secret`, `otp`, `pwd`) are refused — credential attacks are a
  non-goal. Routing/framing/auth headers cannot be fuzzed.
  Clusterbomb/pitchfork multi-wordlist modes and recursion are
  denied v1 (single list only).
- Injected argv: `-json` stdout streaming (never `-o` file JSON,
  which embeds `commandline`), `-s`, `-rate` ≤10 (scope-lowered),
  `-t 5`, `-timeout 10`, `-maxtime`/`-maxtime-job` always,
  fixed `-mc` matcher set, explicit controlled `-config` file in
  the adapter temp dir so a stray `ffufrc` cannot inject
  options, `-X` method, `-e` extensions (discover only). Banned
  and unreachable: `-input-cmd`, `-replay-proxy`, `-od`, `-o`,
  `-recursion`, `-ac`, `-r` (redirects never followed), `-x`,
  `-request`.
- Auth (DX-13): ffuf has no header-file channel, so the operator
  profile is injected via `header_pairs()` (`pub(crate)`) as
  `-b <cookie>` / `-H "Name: value"`. This argv visibility is
  disclosed in the approval prompt (`auth_injection`), the
  envelope (`data.auth.injection = "argv"` plus
  `argv_visible_disclosure`), and a warning; values are redacted
  from audit/evidence/envelope/model context and scrubbed from
  stdout/stderr before parsing/persistence. The residual —
  visible in the local process list during execution — is stated,
  not hidden. Header fuzzing that would overwrite an auth header
  is refused. Session-loss heuristic as in Wave A.
- Parser: JSONL records (whole-object `{"results":[…]}` accepted
  defensively); `commandline`/config fields dropped by
  construction, evidence is the sanitized result inventory, query
  values stripped (parameter names only), results post-filtered
  through scope (exclusions win, port-aware), out-of-scope
  redirect targets counted and never shown, dedup by
  input+URL+status, deterministic soft-404 clustering (identical
  status/length/words/lines in bulk flagged suspect, sorted last,
  never dropped), sensitive-path findings (`.git`, `.env`,
  `wp-config`, `credentials`, `backup`, `phpinfo`, `admin`,
  `config`) as unverified, `handoff_targets` for follow-up tools.
  Envelope cap 1,000 est. tokens; cache class active-network
  (2h), key includes wordlist hash + auth hash.

### whatweb adapter (`whatweb_fingerprint`) (DX-9, DX-16–DX-18)

- User-installed binary only (`whatweb --version`, floor 0.5.0,
  PATH or `tools.whatweb_path`); never bundled (GPL-2.0), Ruby
  runtime probed indirectly through the version probe.
- Single Rust-validated target (host, host:port, or http(s) URL;
  CIDR/target files refused), scheme-normalized like katana
  seeds, scope-checked before approval and again on the seed URL.
  `-a 1` default network-active; `-a 3` intrusive approve-each;
  `-a 4` (and any other value) is a validation error. Plugin
  allowlist is bare names only (≤20), never paths/flags.
- Injected argv: `-a <1|3> -t 1 --wait=<1/rate>
  --max-redirects=3 --log-json=<tempfile>` plus optional
  `--plugins=…`. Honest containment (plan §6.2): WhatWeb has no
  global req/s limiter and no exclusion flag — single-target
  generation, threads=1, injected wait from the ≤10/s rate
  policy, pinned redirects, and post-filtering are the
  containment; redirect targets are post-filtered and disclosed.
- Parser: `--log-json` array (single-object/JSONL defensively),
  plugin name/version/evidence capped and redacted, request
  config/cookie material dropped by construction, technologies
  deduplicated within the envelope (cross-tool dedup with httpx
  happens at synthesis), version-bearing plugins as
  informational/UNVERIFIED findings. Envelope cap 600 est.
  tokens; cache class active-network (2h).

Deviation: auth is not injected into whatweb. Its header/cookie
channel spelling is Appendix-C unverified, so material is never
guessed into argv; when `--auth` is selected the profile is
disclosed as unused with a warning that the fingerprint is
unauthenticated (same posture as nmap in Wave A). Verify the
channel in the live procedure before enabling injection.

### trivy adapter (`trivy_scan`, local) (DX-10, DX-17, DX-18)

- User-installed binary only (`trivy --version`, floor 0.50.0,
  PATH or `tools.trivy_path`); local `fs`/`config` profiles only
  — remote `repo`, `k8s`, image/registry pulls are denied v1 by
  construction (typed profile enum, URL paths refused).
  Read-only risk class (auto in assisted mode), filesystem-root
  confinement through the gate.
- Scanners `vuln,misconfig` default; `secret` and `license` are
  explicit typed opt-ins (gitleaks remains the primary secret
  scanner). `config` profile is misconfig-only. Severity filter
  is a typed subset; `--ignore-unfixed` opt-in.
- Mandatory offline profile in every argv: `--skip-db-update
  --skip-java-db-update --skip-check-update --offline-scan
  --skip-version-check --disable-telemetry`, explicit
  `--cache-dir` (`tools.trivy_cache_dir` or `~/.cache/trivy`),
  explicit controlled `--config`, `--format json --output
  <tempfile>`, `--list-all-pkgs=false`, `--timeout`, `--quiet`.
  No download path exists in a scan; DB provisioning
  (`trivy --download-db-only`) is a separate explicit operator
  step.
- DB lifecycle: metadata probe only (`db/metadata.json` +
  `trivy.db`, `java-db/` presence) in `prepare`, so DB
  presence/age/staleness is part of the approved/audited call and
  the envelope (`data.db`). Age is disclosed always; stale
  (>3 days or past `NextUpdate`) warns; age-unknown warns;
  missing DB is a typed tool-missing error with a provisioning
  hint. A DB that changes between approval and execution refuses
  rather than scanning under a different disclosed age.
  Target-local `trivy.yaml`/`.trivyignore` presence is disclosed
  as untrusted suppression risk.
- Parser: JSON `Results[]` → normalized findings (CVE id,
  package, installed/fixed version, severity, primary URL,
  remediation from fixed version; misconfig rule/resource/line;
  secret rule/line with match/code dropped before persistence;
  license name/package), dedup across targets with target counts,
  severity-ordered, asset paths relativized against the scanned
  root (absolute paths collapsed so home layout never leaks),
  `contains_secret_patterns` set when secret findings exist.
  Evidence is the sanitized findings inventory. Envelope cap
  1,500 est. tokens; cache is local-content (24h) with the DB
  metadata/version/age component in the key (DX-17), so content
  or DB changes invalidate.
- Auth is never injected (local scan); a selected profile is
  disclosed as unused.

### Registry, config, skills, and pipeline integration

- `external::DEFS` descriptors drive detection, `tools
  list|doctor`, config path validation, disabled-tool validation,
  and skill availability. New config keys: `tools.ffuf_path`,
  `tools.whatweb_path`, `tools.trivy_path`,
  `tools.ffuf_wordlist`, `tools.ffuf_max_wordlist_entries`,
  `tools.trivy_cache_dir`. `tools doctor` (text and `--json`)
  additionally reports ffuf wordlist pre-flight and trivy DB
  presence/age/staleness. TUI tool rows gain the three adapters
  through the shared descriptors (10 adapters + built-ins).
- Guided pins: `scan --tool ffuf_discover|whatweb_fingerprint`
  (deterministic Rust execution before one synthesis call;
  single-target, so no hand-off list replacement; ffuf discovers
  under the scan target or an operator FUZZ template) and
  `audit --tool trivy_scan`. The default scan pipeline remains
  subfinder → httpx → nuclei; it does not grow silently. TUI
  guided-scan/audit forms still list the Phase 5 tools only
  (cross-cutting step 10.9, consistent with Wave A).
- Compat derivation maps skill mentions `ffuf → ffuf_discover`,
  `whatweb → whatweb_fingerprint`, `trivy → trivy_scan` into
  required/optional tools (`ffuf` removed from the unmapped list);
  operator skill files are never rewritten. The gated corpus
  check passed read-only (184 found, 184 compat) and the
  aggregate `SKILL.md` hash was unchanged
  (`ca50f6f6…ab333` before and after).
- Cache: ffuf/whatweb active-network 2h TTL; trivy local-content
  24h with DB component. `content_hashes_for` now also returns
  the empty network set for nmap/katana (previously relied on
  extra hashes alone; no behavior change).

### Measured mock results (not live)

Mock benchmark (`benchmark --mock --runs 1`), generated fixtures
only:

| tool | records | raw est. tokens | envelope est. tokens | cap | within cap |
|---|---:|---:|---:|---:|---|
| ffuf_discover | 1,000 results | 35,945 | 817 | 1,000 | yes |
| whatweb_fingerprint | 100 plugins | 1,435 | 486 | 600 | yes |
| trivy_scan | 100 results | 5,082 | 1,330 | 1,500 | yes |

These are mock measurements of parser/envelope behavior, not live
provider or live tool results. DX-18 remains a cap to re-check
against real tool output in the live procedure.

Offline gates on 2026-12-11: `cargo fmt --all -- --check`;
`cargo clippy --workspace --all-targets -- -D warnings`;
`cargo test --workspace -j2` — 298 passed (baseline 287);
`TMPDIR=~/workspace/.tmp cargo build --release -j2` — binary
16,851,320 bytes; `cargo audit` — 301 crate dependencies scanned
against 1,640 advisories, no vulnerabilities reported; release
`tools doctor` smoke in a hermetic HOME (exit 0) — all ten
adapters missing with install hints under a hermetic PATH, ffuf
wordlist not configured, trivy DB not provisioned, auth profiles
none. The gated skill-corpus compat test passed read-only (184
found, 184 compat) with the aggregate `SKILL.md` hash unchanged.
No new dependencies in Wave B.

### Interfaces for Waves C/D

- Wordlist/volume: `rustysec_tools::wave_b::{preflight_wordlist,
  WordlistPreflight, ffuf_volume_estimate,
  ffuf_wordlist_status}`. Any future volume-multiplying adapter
  (dalfox parameter mining, validation probes) should reuse the
  pre-flight-in-`prepare` pattern so the estimate is inside the
  approval prompt, and re-check at execution.
- Trivy DB: `wave_b::{trivy_db_info, trivy_db_status,
  trivy_cache_dir, TrivyDbInfo::{disclosure, component}}` — the
  knowledge layer (Wave D) can read DB age/version from the same
  probe for CVE-mapping freshness disclosure.
- Parsers: `wave_b::{parse_ffuf, parse_whatweb, parse_trivy}` are
  public for benchmark/validation reuse. ffuf `handoff_targets`
  and sensitive-path findings are the Wave C validation inputs;
  trivy findings carry `cve_id`/`package`/`installed_version`/
  `fixed_version`/`class` fields for Wave D CWE/CVE mapping.
- Auth argv pattern: ffuf is the first `header_pairs()` consumer.
  Dalfox (Wave C) must follow the same contract — disclosure in
  approval args + envelope, scrub before parse/persist, process-
  list residual stated — or use a header file if dalfox supports
  one (verify first).
- Settings: `ExternalSettings::{ffuf_wordlist,
  ffuf_max_wordlist_entries, trivy_cache_dir}` are operator-only;
  adapters must not accept wordlist/DB paths from model args.

### Unverified against real binaries (Wave B)

Flag spellings and output shapes below are implemented from the
plan and documentation and fake-binary fixtures. None of
ffuf/whatweb/trivy was installed during Wave B. They must be
verified in the live procedure before any live claim:

- ffuf `-V` output format, `-json` + `-s` stdout record shape and
  exit codes, `-config` format and ffufrc-suppression semantics,
  `-mc` matcher syntax, `-e` extension multiplier semantics,
  `-b`/`-H` auth behavior, `-maxtime` units.
- WhatWeb `--version` format, `-a/-t/--wait/--max-redirects/
  --log-json/--plugins` spellings and units, JSON log shape,
  redirect/cookie/header channels (auth injection disabled until
  verified), exit codes, Ruby runtime behavior.
- Trivy `--version` and DB metadata fields
  (`UpdatedAt`/`NextUpdate`/`Version`, `db/` + `java-db/`
  layout), offline flag spellings, `--config` format,
  `--list-all-pkgs=false` completeness (including on the `config`
  subcommand), `--scanners`/`--severity`
  values, JSON result shapes, missing/stale-DB behavior.
- Minimum versions ffuf 2.0.0, whatweb 0.5.0, and trivy 0.50.0
  are pinned floors, not live-verified compatibility claims.

## Wave C — dalfox + validation engine (implemented 2026-12-11)

Scope per expansion plan §7 and defaults DX-11…DX-18. Fake
binaries/fixtures and fake loopback HTTP servers only; no tool
installed, no live key, no live target, skill corpus untouched.

### dalfox_xss adapter (`crates/rustysec-tools/src/wave_c.rs`)

- Descriptor: binary `dalfox`, version probe `-V`, minimum
  **3.0.0** — v2 is refused by the version gate with an upgrade
  hint (flag surface differs). Risk `intrusive` (approve-each,
  never pre-approvable, including under `--approve-class
  network-active`); not advertised in learn mode. Cache class
  `none (active payloads)`: `cache_kind_for` returns `None`, so
  every run re-executes and re-approves (DX-17). Envelope cap
  1,000 est. tokens (DX-18).
- Typed args: single explicit http(s) `target`; pinned `params`
  (`name` or `name:query|body`, ≤20; empty derives from the URL
  query, then POST body); `profile` `reflected` (default) or
  `stored`; GET/POST with form `data` ≤4 KiB; `sxss_url`
  required for stored, forbidden otherwise; `min_confidence`
  low|high (default low so R findings survive);
  `max_payloads_per_param` 1..=300 (default 100). Explicit
  denied fields (`blind`, `remote_payloads`, `remote_wordlists`,
  `waf_evasion`, `custom_payload_file`, `mining`) refuse with
  typed errors instead of being silently ignored.
- Containment: fragment targets refused; header/cookie/path/
  fragment param locations refused; credential-named params/body
  keys refused; scope verdict is port-aware `NetworkMulti`
  over target + stored retrieval URL, exclusions win, plain-host
  exclusions also passed as `--out-of-scope`, and every PoC URL
  is post-filtered through scope before it can become a finding.
- Volume preflight in the approval prompt (DX-11 pattern from
  ffuf): payload cap = params × max-payloads-per-param, plus
  discovery allowance 1 + params×16, upper-bound requests,
  rate clamped ≤10/s (scope may lower), estimated seconds,
  scan-timeout cap 300 s, `cache: none`, denied-surface list,
  target with query values stripped, body keys only. Stored
  profile adds a persistence disclosure. Auth label only.
- Rust-built argv only: controlled `--config` temp TOML
  (`format=jsonl`, `silence=true`) so ambient dalfox config
  cannot widen the run; `scan <target> -i url -f jsonl -S
  --no-color`, workers 5, max-concurrent-targets 1,
  max-targets-per-host 1, `-r ≤10`, `--timeout 10`,
  `--scan-timeout ≤300`, `--retries 0`, `--insecure=false`
  (TLS verification forced on; dalfox defaults it off),
  `--skip-mining --skip-ast-analysis
  --skip-reflection-header/cookie/path`, `--waf-bypass off
  --skip-waf-probe`, `--encoders url,html`, `--only-poc v,r`,
  `--exclude-url /logout`, pinned `-p name:location` per param.
  Stored adds `--sxss --sxss-url … --sxss-method GET
  --sxss-retries 2`. No argv path exists for blind/OOB/
  interactsh, remote payloads/wordlists, WAF evasion, custom
  payload files, proxy, redirect following, request/response
  capture, or non-URL input types.
- Auth: dalfox has no header-file channel (verified against
  official docs), so the ffuf argv contract applies — Cookie via
  `--cookies`, other headers via `-H`, `--on-session-loss
  abort`, disclosure in approval args + envelope + warning,
  stdout/stderr scrubbed before parse/persist, process-list
  residual stated. Auth binding validated over target +
  retrieval URL before approval.
- Exit semantics: 0 clean / 1 findings / 2 error parsed;
  `SESSION_LOST` in the JSONL meta (or exit 2) becomes a typed
  tool error preserving counts/evidence — incomplete, never
  clean. Incomplete-meta and stored-persistence warnings.
- Parser: JSONL meta-first (defensive whole-document form too);
  `request`/`response` dropped by construction; only V/R
  reflected findings admitted (sxss only under stored profile);
  A/I/OOB/blind/stored-under-reflected dropped and counted as
  denied-class; dedup by tier + stripped URL + param + payload;
  envelope carries payload SHA prefix + length only, raw
  payload/evidence only in the sanitized evidence inventory.
  Findings are `unverified`, CWE-79, with
  `validation:{class:xss-reflected|xss-stored,param,location,
  method,dalfox_tier,detection_method}` hints.

### Validation engine (`crates/rustysec-tools/src/validation.rs`)

- `rustysec findings validate <id>` with `--class/--url/
  --param/--method/--data/--auth/--ssrf-listener/--header/
  --yes/--dry-run`. Intrusive approve-each: `--yes` approves
  one run, TTY prompt otherwise, non-interactive without
  `--yes` denied (exit 3, zero requests). Scope required,
  `allowed_risk_classes` must permit intrusive, target scope
  verdict + auth binding checked before approval and rechecked
  per probe at execution. Rate clamped 1..=10/s with pacing.
  Zero LLM calls, no cache. Audit:
  `finding_validation_planned/approved/denied/executed` plus
  storage-side `finding_validation_recorded`.
- Classifier (Rust data tables, not authored skills): secret
  first (gitleaks/CWE-798/259 → never probed, exit 3);
  `detail.validation.class` hint; dalfox/CWE-79 → xss-reflected;
  CWE-89 → sqli; CWE-918 → ssrf; ffuf sensitive-path hint /
  CWE-200-class / exposed-file markers → exposed-file;
  CWE-693/1021/319 / header markers → header-tls. Stored-XSS
  findings are deliberately unclassified (no safe reflected
  playbook; operator judgment). Unknown → exit 2 with `--class`
  hint. Nuclei findings now carry `template_id`/`tags`/
  `cwe_ids` hints; ffuf sensitive-path findings carry
  `validation:{class:"exposed-file",…}`.
- Playbooks (fixed volume, benign only): reflected XSS —
  2 requests, unique `rustysecmarker…` baseline + marker with
  `"'<>`; positive only on raw special-char reflection adjacent
  to the marker; no script/event payload is ever sent. SQLi —
  4 requests (`1`, `1'`, `1 AND 1=1`, `1 AND 1=2`); positive on
  SQL error signatures absent from baseline or boolean
  similarity differential; no extraction/UNION/time-based.
  SSRF — 2 requests against an operator lab listener bound to
  a loopback IP literal only; callback URL scope-checked before
  sending (out-of-scope callback = zero requests, inconclusive
  with hint); unique token, 5 s wait; no public OAST.
  Exposed-file — presence GET + soft-404 control; signature
  names only in evidence, body hashed. Header/TLS — 1 GET,
  core security headers (+ optional `--header`).
- Transport: std-only HTTP/1.1, no new dependency; redirects
  never followed (Location recorded query-stripped with
  in-scope flag); 10 s timeouts; header/body caps with
  truncation disclosed; chunked decoding; auth headers injected
  in-process via `header_pairs()`, never argv/evidence;
  session-lost heuristic with auth → inconclusive; transport
  errors → inconclusive (exit 6), never negative.
- Evidence `validation-evidence/v1` in the evidence store:
  class, stripped target, param, marker, verdict, signals,
  per-request status/resolved IP/header subset/body length +
  SHA/truncation, rate, scope-hash prefix, auth label,
  promotion rule. Set-Cookie recorded as names+flags only.
- Promotion (DX-14): `Store::record_validation` links evidence,
  appends to `detail.validation_attempts` (newest 20), and
  promotes only `candidate|unverified -> validated` on a
  positive verdict. Negative/inconclusive never changes status
  and never auto-false-positives (Phase 6 FP notes rule
  unchanged); positive against `resolved` sets `regressed_at`;
  rejected-false-positive findings are refused up front.
  Model opinion never promotes — there is no model in the loop.

### Registry / config / skills / guided integration

- `tools.dalfox_path` config + known-leaf validation;
  `dalfox_xss` accepted in `disabled_tools`; example config
  updated. Skills compat maps `dalfox -> dalfox_xss` (removed
  from unmapped); corpus files byte-identical. Guided scan pin
  accepts `dalfox_xss` (reflected profile only; parameterized
  URL required, else exit 2 with katana-inventory hint).
  Benchmark mock: dalfox envelope 813 est. tokens over 100
  generated findings (raw 5,906), cap 1,000, within cap —
  mock-measured only. Validation probes are fixed-volume and
  not envelope-measured.

### Deviations from plan §7

- Parameter mining is **denied v1**, stricter than "requires
  volume disclosure": pinned or URL/body-derived params are
  required, so volume is always bounded and known pre-approval.
- Blind/OOB, remote payloads/wordlists, WAF evasion, and
  custom payload files are **denied**, not separately gated.
- Stored XSS **is** implemented, as a separate intrusive
  approve-each profile with persistence disclosure (plan allowed
  separate gating).
- Validation transport is **HTTP-only v1**: HTTPS findings exit
  6 with a typed limitation before approval. No TLS stack was
  added (zero-new-dependency constraint); dalfox/nuclei/httpx
  re-checks cover HTTPS until a TLS transport is approved.
- TUI guided forms and workflow templates for dalfox/validation
  remain deferred to Wave D/10.9; TUI tools screen lists
  dalfox_xss via descriptors (11 adapters + 7 built-ins).

### Offline gates (Wave C)

`cargo fmt --all -- --check` clean; `cargo clippy --workspace
--all-targets -j2 -- -D warnings` clean; `cargo test
--workspace -j2` — 315 passed (baseline 298; +17: 6 dalfox,
8 validation, 1 storage, 1 CLI integration, 1 compat);
`TMPDIR=~/workspace/.tmp cargo build --release -j2` — binary
17,168,248 bytes; `cargo audit` — 301 crate dependencies
scanned against 1,640 advisories, no vulnerabilities reported;
release `tools doctor` smoke in a hermetic HOME (exit 0) —
eleven adapters missing with install hints under a hermetic
PATH, dalfox_xss intrusive / cache none / v3 hint, ffuf
wordlist not configured, trivy DB not provisioned, auth
profiles none. The gated skill-corpus compat test passed
read-only (184 found, 184 compat, 0 invalid) with the aggregate
`SKILL.md` hash unchanged
(`11b76840f11f67eac7dd0f28a38d00e501e5398ddd2264c1417fcb92dc315bdc`
by sorted-path sha256). No new dependencies in Wave C.

### Interfaces for Wave D

- Dalfox: `rustysec_tools::wave_c::{parse_dalfox,
  dalfox_volume_estimate, register_wave_c}`; findings carry
  `validation` hints + CWE-79 for knowledge-layer mapping.
- Validation: `rustysec_tools::validation::{ValidationClass,
  FindingRef, classify_finding, ValidationOptions, ProbePlan,
  build_plan, ProbeTransport, HttpTransport, evaluate,
  execute_plan, Verdict, ValidationOutcome}` — `ProbeTransport`
  is the seam for a future TLS transport; `evaluate` is pure
  for playbook extension. Finding detail gains
  `validation_attempts[]`; storage seam is
  `Store::record_validation(id, evidence_id, attempt, promote)`.
- Nuclei/ffuf finding hints (`template_id`, `tags`, `cwe_ids`,
  `validation.class`) are the Wave D CWE/CVE mapping inputs
  alongside trivy `cve_id` fields from Wave B.

### Unverified against real binaries (Wave C)

Flag spellings and output shapes are implemented from the
official dalfox documentation (dalfox.hahwul.com CLI/output
references, checked 2026-12-11) and fake-binary fixtures.
Dalfox was not installed during Wave C. Verify in
`docs/live-smoke-phase-10-wave-c.md` before any live claim:

- `dalfox -V` output format and the 3.0.0 floor; `scan`
  subcommand and every injected flag spelling (`-i url`,
  `-f jsonl`, `-S`, `--no-color`, `-p name:location`, `-r`,
  `--workers`, `--max-concurrent-targets`,
  `--max-targets-per-host`, `--timeout`, `--scan-timeout`,
  `--retries`, `--insecure=false`, `--min-confidence`,
  `--max-payloads-per-param`, `--skip-mining`,
  `--skip-ast-analysis`, `--skip-reflection-*`,
  `--waf-bypass off`, `--skip-waf-probe`, `--encoders`,
  `--only-poc`, `--exclude-url`, `--out-of-scope`, `-X`, `-d`,
  `--cookies`, `-H`, `--on-session-loss`, `--sxss*`).
- `--config` TOML format and ambient-config suppression;
  JSONL meta/finding field shapes; exit codes 0/1/2;
  `SESSION_LOST` meta shape; auth argv behavior.
- Validation playbooks against a real DVWA (marker reflection,
  SQLi differential, exposed-file signatures) — verified only
  against fake loopback servers so far.

## Wave D — knowledge layer + final integration (implemented 2026-12-11)

Plan §8 + step 10.9, defaults DX-1…DX-18 as approved. No new
dependencies, no catalog authored or shipped, no live CVE fetch,
no installs, no live key, no live target. All numbers below are
mock/offline measurements, not live results.

### Reference indexing and slicing (§8.1)

- `crates/rustysec-skills/src/references.rs`: trusted native and
  compat skills get a metadata-only `reference_index` at
  discovery: declared `references:` union discovered
  `references/*.md` (bare filenames only, dotfiles and path
  separators refused, canonical-path confinement inside
  `references/` so symlink escapes are refused, ≤16 files,
  ≤512 KiB indexed per file with `index_truncated` disclosed,
  ≤64 sections per file with `omitted_sections` counted).
  Section metadata: heading, slug (duplicates suffixed `-2`,
  `-3`), level, estimated tokens, keywords, CWE/CVE IDs
  (year/sequence-validated), and tool mentions; file hash prefix
  recorded for provenance. Compat body `SectionInfo` gained the
  same keyword/CWE/CVE/tool mentions. Untrusted skills are
  neither indexed nor loaded.
- Slices remain explicit-need only (prior live-test rule):
  `suggest_reference_slices` scores metadata (keyword overlap,
  exact CWE/CVE, tool mentions) and returns the exact
  `--reference <skill>:<file>#<section-slug>` (or compat
  body-section slug) load hint; nothing auto-loads. Loaded
  slices disclose skill/file/section, source, trust, declared
  vs discovered-undeclared, omitted sections (count + up to five
  headings + load syntax), and are tightened to the remaining
  reference token cap with truncation disclosed; text stays
  priority 7, HTML-comment-stripped and secret-redacted, labeled
  data-not-instructions. `skills show` prints the index;
  `skills explain` prints/JSON-emits candidates.

### CWE/CVE mapping (§8.2)

- `crates/rustysec-report/src/knowledge.rs` (`KnowledgeMapping`,
  beside the exact `finding/v1` object because that schema is
  `additionalProperties: false`; mapped CWEs are unioned into the
  allowed `cwe_ids`). Deterministic source priority: explicit
  CWE → Wave C validation class (xss 79, sqli 89, ssrf 918,
  exposed-file 200, header-tls 693) → nuclei tags/template →
  trivy class/CVE (secret 798, misconfig 16, CVE 1395, license
  deliberately unmapped) → dalfox 79 → rule-ID keywords →
  title keywords only when nothing structured mapped. Trivy
  CVE/package/installed/fixed-version are extracted; remediation
  pointer is "upgrade <package> to <fixed>, then re-run
  trivy_scan" when known. CVSS vectors are class hints, labeled
  not-a-score; operator CVSS stays authoritative.
- Freshness: CVE/version data is operator-local only. Trivy DB
  age comes from metadata-only `trivy_db_status` and is repeated
  in findings/reports/coverage; unprobed freshness points at
  `tools doctor` instead of guessing. nmap/whatweb banners
  disclose that version-to-CVE matching was not asserted.

### Prioritization and coverage (§8.3, §8.4)

- `prioritize(findings, memory_texts, limit)`: deterministic
  score over severity, status, regression, seen-count (capped),
  confidence, CVSS, network-vs-loopback exposure, and explicit
  operator-memory mentions (capped boost); resolved and
  rejected-false-positive findings excluded; every item carries
  score reasons and a labeled next step (secret rotation without
  third-party validity testing, package upgrade + rescan,
  validate via `findings validate`, triage, manual review).
  Label states deterministic Rust scoring, not model-ranked,
  approvals still apply. Surfaces: `findings prioritize`
  (text/`--json` `prioritization/v1`), reports, TUI dashboard +
  finding detail.
- `coverage(...)`: phases recon/fingerprint/crawl/discovery/
  vuln-scan/local-audit/authenticated/validation/report from
  recorded executions and finding source classes; gaps name
  phases not covered, authenticated crawl/testing not done,
  unverified candidate areas, missing adapters (cheap binary
  presence only — `tools doctor` version probes remain
  authoritative), trivy DB freshness, and no-adapter classes
  (sqlmap deferred to Phase 11 detection-only; burp and
  interactsh/public OAST non-goals; amass deferred). Surfaces:
  `findings coverage` (`coverage/v1`), scan synthesis context
  line (instructs the model not to claim unrun coverage),
  reports, TUI dashboard.

### Final integration (step 10.9)

- CLI: findings list/show/export JSON carry `knowledge`;
  workflow templates `recon-full`, `web-authenticated`
  (refuses without `--auth`, exit 2), `validate-findings` join
  the existing three; `workflow run --auth <profile>` added.
  New workflows pin their named tools; `recon-report` keeps the
  default-pipeline skip-and-disclose behavior.
- TUI: guided scan form covers subfinder/httpx/nuclei/nmap/
  katana/ffuf/whatweb/dalfox plus an auth-label field (label
  only; changing it reprepares, never reuses old auth); guided
  audit adds trivy; Findings `v` opens the intrusive validation
  confirm (armed, default-deny; Enter/Space/paste cannot
  confirm) and runs the captured validation path; Auth screen
  (8, appended to preserve 1–7 mapping) lists label/kind/expiry/
  hosts only and `D` forgets after destructive confirm. Adding
  auth material stays CLI stdin/file only.
- Reports: Markdown/HTML prioritized-next-steps + coverage
  sections (omitted for bug-bounty), JSON
  `prioritization`/`coverage`/`knowledge_notes` (schema updated),
  CSV CWE/CVE/package/fixed columns, SARIF CWE/CVE properties
  and trivy code findings.
- Consolidated live procedure:
  `docs/live-smoke-phase-10-dvwa.md` (Waves A–D, authenticated
  DVWA, localhost-only). Not run during Wave D.

### Deviations and design choices

- Native skill body sections are not indexed (discovery reads
  frontmatter prefixes only by design); native coverage is
  `references/`, compat coverage adds enriched body sections.
- Routed skills are not recorded in the store, so coverage
  discloses routed-skill methodology as unverified rather than
  assuming it.
- Coverage missing-adapter detection uses binary presence, not
  version fitness, to keep reports fast and offline.
- TUI validation confirm is the single-run intrusive approval;
  the backend then calls the captured validation path with
  `yes=true` and no class/url/auth overrides.
- Prioritization top-10 JSON measured 1,268 est. tokens (mock,
  100 findings); the benchmark cap is set at 1,400 with reasons
  and labels included, disclosed rather than trimmed silently.

### Offline gates (Wave D)

`cargo fmt --all -- --check` clean; `cargo clippy --workspace
--all-targets -j2 -- -D warnings` clean; `cargo test
--workspace -j2` — 322 passed (baseline 315; +4 knowledge unit,
+1 reference index/slice, +1 CLI knowledge/workflows, +1 TUI
validate/auth keys); release build `-j2` with workspace
`TMPDIR` — binary 17,449,208 bytes (16.6 MiB); `cargo audit` —
301 crate dependencies, 1,640 advisories, no vulnerabilities;
mock benchmark Wave D rows: prioritization-top10 1,268/1,400
est. tokens, coverage-context-line 58/200, reference-index
metadata 468 vs 2,943 raw (20 sections); hermetic release
`tools doctor` exit 0 (eleven adapters missing with hints under
hermetic PATH, auth none, ffuf wordlist unconfigured, trivy DB
not provisioned). Gated corpus test passed read-only
(`RUSTYSEC_SKILL_CORPUS`, 184 compat, before/after hashes
asserted byte-identical); aggregate sorted-path content hash
`64fdbf311102362f25fdedfa495c98b73414889bcfb394cacb1892519444bcaf`
(concatenated `SKILL.md` contents in sorted relative-path
order; the Wave C aggregate used a different, unrecorded
framing, so the two aggregates are not directly comparable —
the before/after assertion is the unchanged proof). No new
dependencies in Wave D (`Cargo.toml`/`Cargo.lock` untouched).

### Unverified (Wave D)

- Knowledge/report/CLI/TUI surfaces are mock/unit/integration
  verified only; no live provider, live DVWA, or real scanner
  binary was exercised. Wave A–C real-binary flag/output-shape
  caveats above remain open.
- Trivy DB metadata field spellings remain Appendix-C
  unverified; freshness degrades to age-unknown, never
  fabricated.
- TUI validation and auth-forget paths are key/modal tested,
  not live-tested against DVWA.
- The consolidated DVWA procedure is documentation until the
  operator runs it with a fresh environment-supplied key.

## Phase 10 final summary (Waves A–D)

Eleven typed adapters (gitleaks, semgrep, subfinder, httpx,
nuclei, nmap, katana, ffuf, whatweb, trivy, dalfox), auth-session
vault, safe validation engine, and deterministic knowledge layer
(reference indexing, CWE/CVE mapping, prioritization, coverage
disclosure) across CLI, TUI, workflows, and reports. Test count
grew 268 (compat adapter) → 315 (Wave C) → 322 (Wave D), all
offline mock/fake-binary verification; live claims remain
limited to the earlier Phase 1–9/DVWA runs recorded in memory,
and Phase 10 live verification is the consolidated opt-in
procedure above. Deferred/non-goals unchanged: sqlmap (Phase 11
detection-only), burp, interactsh/public OAST, amass, live CVE
fetch, shipped knowledge catalog, skill authoring.

## Live verification prep (2026-12-11, adapter-level, no LLM)

Operator-approved install on the VM, official sources with
checksum verification where published: katana 1.9.0, ffuf 2.3.0,
dalfox 3.3.0, trivy 0.77.0 (GitHub releases, SHA-256 OK) into
`~/.local/bin`; nmap 7.94 and whatweb 0.5.5 (Ruby 3.2) via apt
(Ubuntu archive; system packages incl. PHP/MariaDB had been reset
overnight and were reinstalled). DVWA restored localhost-only
(127.0.0.1:8080/3306), login verified.

Adapter-level live checks against DVWA (deterministic guided
execution, synthesis pointed at a dead loopback provider so zero
LLM calls): nmap 1 host/1 open port; whatweb 9 plugins;
authenticated katana 48 endpoints; authenticated httpx 1 alive;
dalfox reflected 1 unverified XSS finding (approve-each via PTY;
an earlier dead session correctly surfaced SESSION_LOST);
trivy typed DB-not-provisioned error (no download in scan).

Two live-found defects fixed: ffuf controlled config must be
empty TOML, not JSON `{}` (ffuf 2.3.0 parse error); katana
session-loss heuristic now recognizes the login-only crawl shape
(root + login + assets, all 200) and the summary discloses it.
Authenticated ffuf then returned 6 in-scope results. Cookie
material never appeared in logs.

Remaining: LLM synthesis steps of the consolidated procedure
(fresh env key), trivy DB provisioning as a separate operator
step, TUI parity pass.
