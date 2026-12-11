# RustySec Phase 5 Implementation Plan — External Tool Integrations

Status: **plan only — not approved, not built.** Rizky: "Rencanakan
Phase 5, jangan build dulu" (2026-12-10). Building starts only after
separate approval of this plan and its §3 defaults.

Sources: PRD §6 (non-goals), §7.4 (FR-TOOL-1…6), §10.4
(modes/autonomy), §11 (token optimization), §14 (tool execution),
§15.4 (dependencies), §17 (storage), §18 (SEC-1…SEC-13), §19 (CLI),
§20 (config), §21 (MVP/Later), §22 Phase 5, §23 (testing), §24
(benchmark), §25 (AC-1…AC-16); repo `AGENTS.md`;
`docs/decisions/0001`–`0005`; Phase 4 plan/report; the Phase 1–4
codebase at commit `0c2a445` (155 tests); official tool documentation
researched 2026-12-10 (Appendix C, with unverified items marked).

## How to use this plan

- §3 lists pre-build decisions (D5-1…) with recommended defaults.
  Approving the plan approves the defaults; deviations are recorded in
  `docs/decisions/0006-phase-5-decisions.md` during the build.
- §6 is the executable work breakdown: sequenced steps, each sized for
  roughly one coding-agent session, tests-green at each boundary.
- **Adapters are added one at a time** (PRD §22 Phase 5): framework
  first, then one tool per step with its parser fixtures, scope tests,
  and envelope filter. No step ships a tool without its golden files.
- **Measurement honesty is normative** (AGENTS.md rule 5): every token
  figure in §11 is a hypothesis/target until the extended benchmark
  measures it. The PRD §24.3 hypothesis is still **not proven live**
  (decision 0005); Phase 5 must not claim otherwise.
- **No skill authoring** (Rizky's standing instruction): Phase 5 makes
  `required_tools` satisfiable for his existing skills; it does not
  write skills.
- External tools are **user-installed only** (SEC-12): detect, probe,
  degrade gracefully, print install guidance — never auto-install,
  auto-download, or bundle binaries.

---

## 1. Goal, scope, and PRD mapping

### 1.1 Goal

Give the agent real, typed, scope-bound access to external security
tools — local static analysis and network recon/vuln scanning — through
the same policy gate, compact-envelope, cache, budget, and audit
machinery Phases 2–4 built, so that:

- a Bug Bounty/Lab `scan` can run subfinder → httpx → nuclei against a
  declared scope with approvals and rate limits enforced in Rust;
- an Audit can run gitleaks + semgrep over a local path with secrets
  never reaching the model, logs, or cache in plaintext;
- every raw byte stays in the evidence store; the LLM sees only
  deterministic, capped, redacted envelopes (AC-7);
- Rizky's skills whose `required_tools` name these tools transition
  from *unavailable* to *available* when the binary is present.

### 1.2 Scope in

| Area | Deliverable | PRD |
|---|---|---|
| Adapter framework | External-tool trait/registry entries: binary detection, version probe, capability flags, argv templates, streaming/file parsers, envelope filters, cache policy | §14.1–14.3, FR-TOOL-4 |
| Local tools | `gitleaks_scan`, `semgrep_scan` adapters | §14.3, FR-TOOL-4 |
| Network tools | `subfinder_enum`, `httpx_probe`, `nuclei_scan` adapters | §14.3, FR-TOOL-4 |
| Scope depth | Per-tool scope enforcement: target-list generation from scope, result post-filtering, exclusion injection, redirect policy, rate/concurrency caps | SEC-1, SEC-9, AC-4 |
| CLI | `scan` becomes real (guided), `tools list\|doctor`, audit gains scanner steps | §19, FR-CLI-1 |
| Skills | `required_tools` availability wired to detected binaries | §12.2, FR-SKILL-4 |
| Findings | Deterministic finding normalization from scanner output into finding schema (basic) | FR-SEC-4 |
| Benchmark | Mock benchmark extended with recon/audit tool tasks; live procedure gated | §24, AC-14 |

### 1.3 Scope out (explicit non-goals)

- **nmap, katana, amass, whatweb, trivy** — deferred with reasons in
  §4.3 (nmap is a gated stretch step, §6 step 5.10, only if the core
  five land cleanly and D5-2 is approved).
- Skill authoring/catalog (Phase 7; Rizky has his own skills).
- Reporting workflows beyond basic finding normalization (Phase 8).
- Long-term memory/session depth (Phase 6), TUI (Phase 9).
- Auto-install/auto-update of tools or templates; template/rule
  downloads at runtime (nuclei templates, semgrep registry packs,
  trivy DB are user-managed, see D5-9/D5-10).
- Exploitation, persistence, credential theft, destructive or DoS
  capability in any profile (SEC-11, §6). Nuclei templates are
  detection-only by allowlist (§7.4).
- Container/VM sandboxing claims (SEC-4 Later). Confinement is
  cwd/env/timeout/output-cap, stated honestly.
- Parallel agent loops / multi-agent (FR-AGENT-7 Later). Tool
  execution stays sequential per task; concurrency lives *inside* each
  tool under caps RustySec injects.

### 1.4 Adaptation note (PRD order vs this plan)

PRD §22 Phase 5 orders tools "httpx, subfinder, nmap, nuclei, WhatWeb,
Katana, Amass, Semgrep, Gitleaks, Trivy, Git adapter" and FR-TOOL-4 is
priority **L** ("one or two proof integrations may land in MVP if
Phase 2–4 are solid"). This plan deviates in order, not in kind:

1. **Local tools first** (gitleaks, semgrep): they exercise the adapter
   framework, parser goldens, redaction, and cache invalidation with
   zero network risk, and they complete the Audit mode that live
   testing just hardened. Network scope enforcement then lands on a
   proven framework.
2. **nmap deferred** despite its PRD position: XML-only output forces
   a new parser dependency decision, privileged scan types and the
   NPSL license need care, and httpx+nuclei cover the first recon
   workflow. §5.4 evaluates the XML options so the deferral is
   informed, not vague.
3. Git adapter already exists as Phase 2 shell templates
   (`git_status/diff/log`); no new work beyond registry naming.

This reordering needs Rizky's approval as D5-1. If he prefers strict
PRD order, steps 5.3–5.7 reorder without redesign.

---

## 2. Current-state baseline audit (what already exists)

Verified at `0c2a445`:

| Capability | State | Phase 5 reuse |
|---|---|---|
| Registry + typed tools | `rustysec-tools`: `ToolSpec` (name, ≤200-char description, JSON schema, risk class, modes, timeouts, rate-limit class), `prepare()` → `PreparedCall` with normalized args | Adapter entries are new `Tool` impls; spec gains availability/version fields (§5.1) |
| Policy gate | schema → scope → approval → rate limit → audit; cache lookup **after** gate; non-interactive fail-closed; `--approve-class` | Unchanged order; new risk classes already exist (`network-passive`, `network-active`, `intrusive`) |
| Scope matcher | `scope.rs`: domain, `*.wildcard` (subdomains, not apex), IP, CIDR, URL prefix; exclusions win; `allowed_risk_classes`; scope hash in audit | Extended with target-list generation + result post-filter (§7.2) |
| Shell templates | Only process-spawning module (`shell.rs`), argv arrays, env allowlist, capture cap, git templates | External runner generalizes this pattern; grep gate "only module(s) that spawn" updated deliberately |
| Envelope | `tool-result/v1` strict schema, counts/truncation, evidence IDs, typed `ErrorCode` incl. `tool-missing`, `parse-failed`, `rate-limited` | Scanner envelopes reuse it unchanged (§5.5) |
| Cache | Migration 0003 `cache_entries`, normalized-arg keys (0005), TTL passive 24h / active 2h config, age disclosure, `--no-cache` | Per-tool cache classes (§5.6); key gains tool version + template/rules hash |
| Budgets/context | Enforced budgets, final-answer reserve, initial audit context 2,948 est. tokens, required-tools-only schema advertisement | Tool schemas advertised only when binary present + mode/scope allow (§8) |
| Skills | Discovery/validation/routing; missing `required_tools` = unavailable, pin needs `--allow-missing-tools` | Availability source becomes detected-binary set (§8) |
| Storage | Migrations 0001–0003; evidence, tool_executions, approvals, audit_events | Migration 0004 only if findings table lands (§5.7, D5-13) |
| CLI | `audit` real (roots = audit path + `--root`), `scan` stub exit 2, `skills/usage/config` real | `scan` guided form + `tools` command (§9) |
| Benchmark | Mock harness, baseline/phase3/optimized profiles, rubric | Extended task set (§10.4) |
| Tests | 155 passing; mock provider; injection fixtures | Parser goldens + scope matrix per tool (§10) |

Gaps Phase 5 must close: no external process runner beyond git
templates; no binary detection/version probe; scope matcher validates
single targets, not generated lists or tool *results*; no finding
normalization; `available_tool_names()` is registry-static, not
environment-aware.

---

## 3. Pre-build decisions for Rizky

Recommended defaults; **blocking** = settle before the step named.

| ID | Decision | Recommended default | Blocking? |
|---|---|---|---|
| D5-1 | Tool subset + order | Five adapters: **gitleaks, semgrep** (local), **subfinder, httpx, nuclei** (network), in that build order. Defer nmap/katana/amass/whatweb/trivy (§4.3). | Yes, step 5.1 |
| D5-2 | nmap stretch | Only if core five pass gates early: nmap as step 5.10 with `quick-xml` (streaming, no serde feature) — §5.4. Otherwise Phase 5b. | No |
| D5-3 | Binary discovery | PATH lookup + optional `[tools] <name>_path` config override; version probe cached per process; minimum-version floor per tool, older = unavailable with reason. No auto-install (SEC-12). | Yes, step 5.1 |
| D5-4 | Risk classes | gitleaks/semgrep `read-only`; subfinder `network-passive` (no `-active`); httpx `network-active`; nuclei `network-active`, escalating to `intrusive` for non-default template sets. Approval matrix §7.5. | Yes, step 5.1 |
| D5-5 | Scope requirement | Network tools require a scope file in **all** modes except Learn (where they don't exist); Lab scope may be a declared target list, still a scope file. No scope ⇒ blocked before approval prompt (SEC-1/2). | Yes, step 5.5 |
| D5-6 | Target generation | Model proposes *intent* (domain/host/URL set); Rust generates the concrete target list from scope ∩ intent, caps it, writes it to a temp file passed by path. Model free-text never becomes a target file verbatim. | Yes, step 5.5 |
| D5-7 | Rate defaults | httpx/nuclei `-rl` injected at scope rate (default 10/s, scope file may lower, raising needs explicit flag + audit); concurrency caps: httpx `-t 10`, nuclei `-c 10 -bs 10`, subfinder `-rl 10`. Tool defaults (150/s) never used. | Yes, step 5.5 |
| D5-8 | Redirect/DNS policy | httpx: no redirect following by default (`-fr` off; `-fhr` same-host only when profile asks). nuclei: `-dr` disable + `-ni` no interactsh. DNS: system resolver default; custom resolvers only from config, never model args. Limits stated honestly in §7.3. | Yes, step 5.5 |
| D5-9 | Nuclei templates | User-installed template dir only; RustySec never downloads/updates templates. Default profile: severity `info,low,medium,high,critical` detection tags allowlist, `-etags` excludes `dos,fuzz,intrusive,exploit` classes; custom template paths = `intrusive` + approval. Template dir hash in cache key + audit. | Yes, step 5.7 |
| D5-10 | Semgrep rules | Local rule files/dirs from config only by default; registry packs (`p/default`, `--config auto`) require explicit config opt-in (network + rule licensing) and are audit-logged. `--metrics=off`-equivalent required if the installed version supports it (verify at build, Appendix C). | Yes, step 5.4 |
| D5-11 | Secret handling | Scanner raw output is secret-bearing: gitleaks always `--redact` (100%) **and** parser drops `Secret`/`Match` fields regardless; semgrep snippets stripped/capped + redacted; evidence flagged `contains_secret_patterns`, access-controlled per existing store. | Yes, step 5.3 |
| D5-12 | Cache policy per tool | Local: content-hash invalidation (tree hash / rules hash), TTL outer bound 24h. subfinder passive 24h; httpx active 2h; nuclei 2h + template hash; security revalidation bypasses cache. Age always disclosed (AC-11). | No |
| D5-13 | Findings storage | Normalize to finding schema in envelope + working memory in Phase 5; persistent `findings` table (migration 0004) only if step budget allows — default **defer table to Phase 6/8**, keep schema-shaped JSON now. | No |
| D5-14 | CLI surface | `scan <target>` guided + `tools list\|doctor` (offline, no LLM). `--tool <name>` pin for scan/audit; `--approve-class` reused; `--json` on tools/scan summary. Exit codes per PRD §19 (3 scope, 6 tool). | Yes, step 5.8 |
| D5-15 | Dependencies | **No new crates** for the core five (serde_json parses JSONL/JSON; std process). `quick-xml` only under D5-2. cargo-audit gap from Phase 4 remains open — recommend installing before Phase 5 build merges (separate approval). | Yes, step 5.1 |
| D5-16 | Live verification | Mock/fixture verification in CI; live tool runs only against local lab fixtures (localhost HTTP fixture, planted-secret repo) + fresh provider key for agent e2e. No live third-party targets in project testing, ever. | No |


---

## 4. Tool selection

### 4.1 Candidate evaluation (official docs, 2026-12-10; Appendix C)

| Tool | Output | Class | Scope controls | License | Verdict |
|---|---|---|---|---|---|
| gitleaks | JSON report file | local | config allowlists; target-repo config is untrusted (§7.6) | MIT | **In** — completes secret audit; redaction flag exists |
| semgrep | JSON (`--json`) | local | `--exclude/--include`, ignore files | LGPL-2.1 (CLI) | **In** — SAST depth for Audit; local rules offline |
| subfinder | JSONL (`-oJ`) | passive | input domains only; post-filter results | MIT | **In** — passive recon entry point |
| httpx | JSONL (`-json`) | active | `-allow/-deny` IP/CIDR, redirect off by default | MIT | **In** — best scope surface of the PD tools |
| nuclei | JSONL (`-jsonl`) | active | `-exclude-hosts`, tag/severity filters; interactsh on by default → `-ni` | MIT | **In** — vuln detection; template governance §7.4 |
| nmap | XML file only | active/intrusive | `--exclude`, `--max-rate` | NPSL | Defer/stretch (D5-2) |
| katana | JSONL | active crawler | strong (`-fs/-cs/-cos`) | MIT | Defer — crawling multiplies scope/rate surface; after httpx/nuclei prove out |
| amass | v5 stateful engine + DB | passive/active | version-split docs, unverified v5 flags | Apache-2.0 | Defer — not a streaming adapter; highest integration risk |
| whatweb | JSON file | active | **no exclusion flag**; redirects always by default | GPL-2.0 | Defer — httpx tech detection covers the need with better controls |
| trivy | JSON | local | `--skip-dirs/files`; DB is downloaded OCI artifact | Apache-2.0 | Defer — DB lifecycle/offline complexity; dependency audit returns as Phase 5b candidate |

### 4.2 Why this five

- **Spans both halves of the product**: Audit (gitleaks, semgrep) and
  Bug Bounty/Lab recon (subfinder → httpx → nuclei is the canonical
  pipeline Rizky's skills most likely require).
- **All five emit structured JSON/JSONL** parseable with existing
  `serde_json` — zero new dependencies (D5-15), streaming line parsers
  for the network three (NFR-PERF-2).
- **Each teaches the framework one new thing**: gitleaks = secret-bearing
  output + exit-code semantics; semgrep = rules provenance + large
  findings sets; subfinder = passive + result post-filtering; httpx =
  active probing + redirect policy; nuclei = template governance +
  severity aggregation. Later tools reuse all five lessons.
- PRD §21.2 allows "at most one or two proof adapters" in MVP; Phase 5
  is explicitly post-MVP incremental (FR-TOOL-4 = L), so five
  adapters in one phase is within the roadmap if sequenced one at a
  time with gates — and the phase can stop after any step with a
  coherent deliverable.

### 4.3 Deferred, explicitly

- **nmap**: XML parser dependency (§5.4), privileged scan types
  (SYN/OS detection need root — RustySec never elevates), NPSL
  redistribution limits (invoke-only is fine), aggressive timing
  templates are separate risk classes. Stretch step 5.10.
- **katana**: crawler scope creep (forms, JS, headless), destructive
  action flags exist upstream and must stay unreachable; revisit after
  nuclei scope behavior is proven live.
- **amass**: v5 replaced flat output with an engine + asset DB;
  official v5 flag/output surface could not be fully verified
  (Appendix C). Stateful lifecycle needs its own design note.
- **whatweb**: no exclusion flag, redirect-always default, GPL-2.0,
  Ruby runtime; httpx `-tech-detect` covers fingerprinting.
- **trivy**: vulnerability DB download/update lifecycle conflicts with
  SEC-12/no-auto-download defaults; air-gap mode exists but is a
  product decision (who updates the DB, when, from where). Strong
  Phase 5b candidate for dependency audit once D5-10-style provenance
  rules are settled.

---

## 5. Adapter architecture

### 5.1 Registry and availability

Each adapter registers a `ToolSpec` plus an `ExternalTool` descriptor:

```rust
// Pseudocode — shapes only.
struct ExternalTool {
    binary: &'static str,            // "httpx"
    version_probe: &'static [&'static str], // ["-version"]
    min_version: Version,            // floor; below = unavailable
    install_hint: &'static str,      // guidance text, never executed
    risk_class: RiskClass,
    cache_class: CacheClass,         // Local / Passive / Active
}
enum Availability { Available { version: String, path: PathBuf },
                    Missing, TooOld { found: String }, ProbeFailed(String) }
```

- Detection runs once per process (PATH + config override), probes are
  argv executions with 5s timeout, no shell. Results feed: registry
  advertisement, skills availability (§8), `tools doctor` (§9).
- **Missing tool = not advertised to the model.** The model never
  proposes a tool that cannot run; skills requiring it are unavailable
  (existing semantics). Guided CLI forms explain and print the install
  hint instead of failing mid-task.
- Version string + binary path hash recorded in audit events and cache
  keys (PRD §11.5: tool version change invalidates).

### 5.2 Execution runner

Generalize `shell.rs` into an external runner in `rustysec-tools`
(`external.rs`); `shell.rs` git templates migrate onto it or remain —
either way the AC-3 grep gate enumerates exactly the spawning modules.

Runner guarantees (all tools, no exceptions):

- argv array only; typed args validated in `prepare()` (enums, ranges,
  host/domain syntax) before the gate; no model-supplied flags, paths
  to binaries, or template/rule paths.
- Environment allowlist (PATH, HOME, TMPDIR, locale; tool-specific
  config env only from RustySec config — e.g. subfinder provider keys
  are the user's, passed by name, never logged).
- Confined cwd: audit root for local tools; a per-task temp dir for
  network tools (target lists, report files live there, cleaned up).
- Timeout per spec (default/max), kill switch on Ctrl-C (process group
  termination), stdout/stderr capture caps (existing
  `max_output_capture_mb`), streaming line reader for JSONL with a
  per-line cap and total-records cap — a hostile/huge output cannot
  OOM the agent (NFR-PERF-2).
- Exit-code normalization per tool (gitleaks 1 = findings, semgrep 0
  with findings, nuclei/httpx/subfinder 0; anything else typed
  `tool-failed` with redacted stderr excerpt in evidence, not context).
- Determinism flags always injected: no color, silent/banner off,
  update-check off (`-duc` on PD tools), omit-raw/body flags
  (nuclei `-or -ot`), fixed User-Agent where the tool randomizes
  (httpx) unless scope profile says otherwise.

### 5.3 Parsers and golden fixtures

- One parser module per tool (`adapters/gitleaks.rs`, …): raw bytes →
  typed records → deterministic aggregation → envelope (§5.5).
  Tolerant parsing: unknown fields ignored, missing optional fields
  defaulted, malformed lines counted and skipped with a warning count
  — never fabricate records (PRD §14.5). Total parse failure =
  `parse-failed` envelope + raw evidence preserved.
- Golden fixtures per tool under
  `crates/rustysec-tools/tests/fixtures/<tool>/`: normal, empty,
  large (generated, ≥10k records), malformed/truncated, adversarial
  (injection strings in titles/hostnames/banners, secret patterns,
  ANSI/control chars, oversized fields). Fixtures are synthetic or
  recorded from local lab fixtures only — no real targets, no real
  secrets (AGENTS.md).
- Parser tests assert envelope equality (golden JSON), redaction
  (AC-13), caps/truncation disclosure, and aggregation math.

### 5.4 XML parsing options (nmap stretch, D5-2)

| Option | Shape | Supply chain | Fit |
|---|---|---|---|
| `quick-xml` (no `serialize` feature) | Streaming pull reader, bounded memory | Widely used; pre-1.0 API churn between minors — pin exact version | **Recommended if nmap lands**: matches NFR-PERF-2 streaming rule |
| `roxmltree` | Read-only DOM tree, `forbid(unsafe)`, one dep (`memchr`) | Small, stable | Simpler code, but whole-document tree violates streaming discipline for large scans; acceptable only with hard input cap |
| Hand-rolled | Regex/tag scanning | Zero deps | Rejected: XML entity/escaping edge cases in a security tool; banner text is attacker-controlled |

Decision deferred to D5-2 approval; core five need no XML.

### 5.5 Envelope filtering per tool (what reaches the LLM)

Envelope = existing `tool-result/v1`. `data` targets in §11; lists
capped with `counts{total,shown,truncated}`; full records in evidence,
retrievable via `evidence_slice`.

| Tool | Envelope `data` (decision-relevant only) | Evidence only |
|---|---|---|
| gitleaks | counts by rule, findings: rule id, file, line, fingerprint hash — **never secret/match text** | redacted report JSON |
| semgrep | counts by severity/rule, top findings: rule id, file, line, severity, message (capped, redacted) — no code snippet by default | full JSON |
| subfinder | in-scope subdomain list (capped), counts total/in-scope/excluded, sources summary | raw JSONL incl. out-of-scope names |
| httpx | per-host: url, status, title (capped/redacted), tech list, TLS days, redirect target if any | raw JSONL |
| nuclei | counts by severity, findings: template id, name, severity, matched-at host/path, tags — no request/response, no extracted secrets | raw JSONL (omit-raw already) |

Aggregation is deterministic Rust: dedup (subfinder hostnames,
nuclei template+host, semgrep rule+file+line), sort stable, count
distributions. The model interprets; it does not count.

### 5.6 Cache policy

Key = tool + normalized args + canonical target set hash + tool
version + scope hash + (rules/templates hash where applicable) +
filter version — extending the Phase 4 key (decision 0005). Lookup
**after** scope/approval decision, as today.

| Class | Tools | Invalidation | TTL outer bound |
|---|---|---|---|
| Local content | gitleaks, semgrep | audit-tree content hash / rules hash change ⇒ miss before TTL | `passive_ttl_hours` (24) |
| Passive network | subfinder | scope hash, tool version | 24h |
| Active network | httpx, nuclei | scope hash, tool version, template hash (nuclei) | `active_ttl_hours` (2) |

Cached network results disclose age in envelope + CLI (AC-11).
"Is it still vulnerable / still leaking" revalidation intent bypasses
cache by default (PRD §11.5) — encoded as a `revalidate` arg the
guided forms set, never model-controlled.

### 5.7 Finding normalization

Scanner records normalize to the supporting-docs finding schema shape
(`finding/v1`): title, severity (tool severity mapped deterministically;
CVSS only when the tool provides a vector — never invented), asset,
evidence ID, confidence (`tool-reported`, unverified until validation),
status. Phase 5 emits findings in envelopes + working memory; the
persistent table is D5-13 (default defer). No finding without evidence
ID (FR-SEC-4/5 groundwork).

### 5.8 Budget integration

- Envelope token caps per tool (§11) enforced by the filter, asserted
  in tests; oversized result sets truncate with counts, not by
  dropping the summary.
- Tool steps consume analysis budget as today; final-answer reserve
  (0005) unchanged. Guided `scan` pre-flights an estimated step count
  (subfinder+httpx+nuclei+synthesis) against task budget and warns
  before approval, not after exhaustion.
- Model routing unchanged (D4-12): parsing/aggregation deterministic,
  interpretation standard tier, no automatic strong escalation.

```mermaid
flowchart TD
    Propose["Model proposes typed adapter call"] --> Prepare["prepare(): typed validation, normalized args"]
    Prepare --> Gate["Policy gate: scope, approval, rate limit"]
    Gate -- blocked --> AuditBlock["Audit + blocked envelope"]
    Gate -- allowed --> Cache{"Cache lookup (post-gate)"}
    Cache -- hit --> Envelope["Compact envelope + age disclosure"]
    Cache -- miss --> Targets["Rust generates target list from scope"]
    Targets --> Run["External runner: argv, env allowlist, timeout, caps"]
    Run --> Parse["Streaming parse, dedup, aggregate, redact"]
    Parse --> Evidence["Raw output to evidence store"]
    Evidence --> Envelope
    Envelope --> Loop["Agent loop / final-answer reserve"]
```

---

## 6. Work breakdown

Sequenced by dependency; sizes S/M/L are relative. Each step:
tests-green, one logical commit referencing requirement IDs, docs
updated in the same step. Build with `-j 2` (VM RAM).

### Step 5.1 — Adapter framework + detection (M)

- `ExternalTool` descriptor, availability probe, `tools list|doctor`
  skeleton (offline), runner generalization, registry advertisement
  filtering by availability/mode/scope.
- Config: `[tools] <name>_path`, per-tool enable/disable, rate
  defaults; example config updated; unknown-key validation.
- Tests: probe with fake binaries (tempdir scripts), missing/too-old
  degradation, runner timeout/cancel/capture-cap, env allowlist,
  AC-3 grep gate updated.
- Acceptance: `tools doctor` accurate on a machine with none/some/all
  tools; model schema set excludes missing tools (asserted).

### Step 5.2 — Scope depth for generated targets (M)

- Target-list generation from scope ∩ intent with caps (max hosts per
  call, default 256), exclusion injection, result post-filter API,
  subdomain scope semantics (wildcard matches subdomains not apex —
  existing matcher; subfinder results filtered through it).
- Tests: scope matrix per entry kind × tool intent; exclusions win in
  generation and post-filter; oversized intent truncated with
  disclosure, never silently widened.
- Acceptance: AC-4 matrix extended; no code path passes model
  free-text as a target file.

### Step 5.3 — gitleaks adapter (M)

- `gitleaks dir` (+ `git` history variant as separate typed profile),
  `--redact --no-banner -f json -r <tempfile>`, explicit trusted
  config handling (§7.6), exit 1 = findings.
- Parser drops secret-bearing fields before persistence; envelope per
  §5.5; local cache class with tree-hash invalidation.
- Tests: goldens incl. planted synthetic secrets (assert absent from
  envelope, cache payload, logs — AC-13), `--redact` report-file
  behavior fixture-verified (unverified upstream, Appendix C).
- Acceptance: audit fixture with planted secret yields finding without
  secret value anywhere model-visible.

### Step 5.4 — semgrep adapter (M)

- `semgrep scan --config <local rules> --json --output <tempfile>`,
  exclusions, metrics/version-check off if supported (verify),
  registry packs only via D5-10 opt-in.
- Parser: severity/rule aggregation, snippet stripping, message cap +
  redaction; large-findings truncation.
- Tests: goldens (normal/empty/large/malformed), rules-hash cache
  invalidation, untrusted target config (§7.6: `.semgrepignore` in
  target is data — disclose when it suppresses paths).
- Acceptance: fixture repo audit completes within analysis budget with
  final answer (mock e2e).

### Step 5.5 — subfinder adapter (M)

- Passive only (`-oJ -silent -duc`, `-rl` injected, `-max-time` cap);
  `-active` unreachable. Provider API keys: user's config env by name,
  never logged; missing keys = fewer sources, disclosed.
- Result post-filter through scope; out-of-scope names counted, kept
  in evidence, never in envelope or follow-up target generation.
- Tests: goldens, post-filter matrix, adversarial hostnames
  (injection strings as subdomain labels).
- Acceptance: scope `*.example.com` + exclusion fixture yields exact
  in-scope set; AC-12 injection fixture cannot widen follow-ups.

### Step 5.6 — httpx adapter (M)

- `-json -silent -duc -rl <scope rate> -t 10`, redirect policy D5-8,
  `-allow/-deny` from scope IPs/CIDRs where expressible, tech/TLS/
  title extraction, no raw req/resp embedding.
- Tests: goldens, redirect-to-out-of-scope fixture (blocked/not
  followed, disclosed), rate-flag injection asserted in argv capture
  tests (fake binary records argv).
- Acceptance: argv snapshot tests prove policy flags always present.

### Step 5.7 — nuclei adapter (L)

- Template governance §7.4: user template dir, tag/severity allowlist
  profile, `-ni -or -ot -duc -rl -c -bs` injected, `-exclude-hosts`
  from scope exclusions, custom templates = intrusive.
- Parser: severity aggregation, dedup template+host, extracted-result
  redaction, finding normalization (§5.7).
- Tests: goldens incl. critical/high mixes, template-hash cache
  invalidation, profile argv snapshots, OAST-off asserted.
- Acceptance: fixture JSONL → findings with evidence IDs; no template
  download path exists in code (grep gate).

### Step 5.8 — CLI: `scan` real + audit integration (M)

- `scan <target>`: scope validation first, skill routing, tool plan
  proposal, approvals per autonomy, pipeline subfinder→httpx→nuclei
  with deterministic hand-off of in-scope results (model interprets
  between steps; target lists still Rust-generated).
- `audit <path>`: optional gitleaks/semgrep steps when binaries
  present (`--tool` pin to force/skip), roots rule from 0005 kept.
- `--json` scan/audit summary; exit codes 3 (scope) / 6 (tool) live.
- Tests: CLI snapshots, non-interactive fail-closed, mock e2e scan
  scenario (§10.3).
- Acceptance: FR-CLI-1 complete; AC-15 offline commands unaffected.

### Step 5.9 — Benchmark extension + live procedure (M)

- Mock tasks: recon pipeline on recorded fixture outputs, audit with
  scanner envelopes, repeat-scan cache task; baseline profile gets raw
  (redacted, safety-capped) scanner output for comparison.
- `docs/live-smoke-phase-5.md` + script: localhost lab fixture only,
  fresh key, pass criteria (§10.5).
- Acceptance: benchmark repeatable; report labeled mock; hypothesis
  evaluated, not assumed (AC-14).

### Step 5.10 — nmap stretch (L, gated on D5-2)

- Only if 5.1–5.9 gates pass with capacity left. `quick-xml`
  streaming parser, connect-scan profile only (`-sT`, no privilege),
  `--max-rate` injected, `--exclude` from scope, service/version
  detection as separate approval-gated profile. Otherwise Phase 5b
  plan.

### Crates/files touched (summary)

| Crate | Change |
|---|---|
| `rustysec-tools` | `external.rs` runner, `adapters/{gitleaks,semgrep,subfinder,httpx,nuclei}.rs`, scope generation/post-filter, cache classes, fixtures |
| `rustysec-core` | Config `[tools]` additions, finding types if shared |
| `rustysec-skills` | Availability source = detected set (interface only) |
| `rustysec-agent` | Guided pipeline hand-off hooks; loop unchanged otherwise |
| `rustysec-cli` | `scan`, `tools list\|doctor`, audit scanner steps, benchmark tasks |
| `rustysec-storage` | Only under D5-13 table option (migration 0004) |
| `rustysec-context`/`token`/`providers` | No change expected |

---

## 7. Security specification

### 7.1 Invariants carried forward

No raw shell (SEC-3/AC-3); scope in Rust (SEC-1); Markdown is not a
boundary; untrusted output is data (SEC-10/AC-12); approvals explicit
and logged (SEC-5/AC-5); redaction before LLM/logs/cache (SEC-6/
AC-13); audit everything incl. blocks (SEC-8); no auto-install
(SEC-12). Phase 5 adds surface, not exceptions.

### 7.2 Scope enforcement per tool

| Tool | Pre-execution | During | Post-execution |
|---|---|---|---|
| gitleaks/semgrep | path inside audit roots (0005 rule) | confined cwd, trusted config (§7.6) | findings paths re-checked inside roots |
| subfinder | domain intent ∩ scope allowlist | passive sources only | every returned hostname filtered through scope + exclusions |
| httpx | target list generated from scope; `-deny` exclusions injected | rate/concurrency caps; redirect policy | final URL/host re-validated; out-of-scope results flagged, excluded from follow-ups |
| nuclei | same generation; `-exclude-hosts` injected | `-ni` (no OAST egress), template allowlist, rate caps | matched-at host re-validated |

Subdomain semantics: `*.example.com` authorizes subdomains, not the
apex (existing matcher); a scope intending apex+subdomains lists both.
Subfinder on `example.com` requires the apex or wildcard entry to
match the *query* domain, and results still pass the matcher
individually — discovery never widens scope.

### 7.3 Redirect and DNS — honest limits

- Redirects: httpx/nuclei default to **not following**; same-host
  following is a named profile. A redirect to an out-of-scope host is
  recorded as evidence and never fetched by RustySec-generated
  follow-ups. What a tool does internally beyond its documented flags
  cannot be guaranteed — stated in docs, mitigated by rate caps and
  post-validation.
- DNS: scope checks are name-based; a hostname resolving to an
  excluded/private IP (rebinding, CDN) is a known residual risk.
  Mitigations in Phase 5: `-deny` private/excluded CIDRs injected
  into httpx where expressible, nuclei `-lna`-equivalent evaluation at
  build, resolution results recorded in evidence. Full
  resolve-then-pin enforcement is **not** claimed; it needs its own
  design (tools resolve internally) and is listed as an open risk
  (§12).
- Custom resolvers only from user config; model cannot supply
  resolvers, proxies, or headers (header injection = scope bypass
  vector; custom headers are a later, approval-gated feature).

### 7.4 Nuclei template governance

- Templates are user-installed code-equivalent content: RustySec never
  downloads, updates, or executes templates from model/skill-supplied
  paths. Template dir from config; its content hash in audit + cache
  key.
- Default profile: detection tags allowlist; excluded tag classes
  include `dos`, `fuzz`, `intrusive`, `exploit`, `brute-force`
  (exact list frozen at build against the installed template set and
  recorded in decision 0006). Severity filter is a *reporting* floor,
  not a safety control — tag allowlist is the safety control.
- Custom template file/dir, non-default tags, or headless/JS protocol
  templates ⇒ risk class `intrusive`, explicit approval every run,
  never pre-approvable by blanket class approval.
- `-ni` always: interactsh/OAST callbacks are egress to third-party
  servers and out of scope by definition in Phase 5.

### 7.5 Approval matrix (mode × autonomy × risk)

| Risk class | Learn | Lab/Bug Bounty/Audit — Manual | Assisted | Autonomous |
|---|---|---|---|---|
| read-only (gitleaks/semgrep) | not advertised | approve each | auto within roots | auto |
| network-passive (subfinder) | not advertised | approve each | approve first per scope+session, then class approval | auto within scope/rate |
| network-active (httpx/nuclei default) | not advertised | approve each | approve each target set | pre-approved class+scope only |
| intrusive (custom nuclei, nmap aggressive) | not advertised | approve each | approve each | approve each (never blanket) |

Bug Bounty network-active without scope file: blocked (exit 3) before
any prompt. Autonomous never overrides scope, exclusions, budgets, or
rate caps (AC-5). Approval prompts show tool, exact target set count +
sample, profile/flags summary, scope verdict, cache status, budget
impact (PRD §10.4).

### 7.6 Untrusted target configuration

Audited repos carry their own `.gitleaks.toml`, `.gitleaksignore`,
`.semgrepignore`, `nosemgrep`/`gitleaks:allow` comments — all capable
of suppressing findings. Same trust class as project skills (Phase 3):
default is **trusted config only** (RustySec config or explicit flag);
target-local config is ignored or, where the tool cannot ignore it
(inline comments), disclosed in the envelope as a suppression count.
A clean scan of a hostile repo must never read as "no findings"
without that disclosure.

### 7.7 Rate limits and concurrency

Scope file rate (per-target/min) + global config caps map to tool
flags (D5-7); the stricter wins. Sequential tool execution per task;
internal tool concurrency capped as §3. Kill switch cancels the
process group. Raising limits is config/flag-only and audit-logged
(SEC-9).

---

## 8. Skills integration

- `available_tool_names()` becomes registry ∩ detected binaries;
  skills requiring e.g. `httpx_probe` flip unavailable → available
  automatically when httpx is installed, with `skills list` showing
  the reason either way (missing binary vs invalid skill — distinct).
- Routing, pin-only semantics (0005), size lint unchanged. Tool schema
  advertisement: only tools that are available, mode-allowed,
  scope-satisfiable, and required/optional for routed skills — the
  Phase 4 narrowing that took initial context to 2,948 tokens must not
  regress; §11 budgets schema cost per adapter (≤200-char description
  rule already enforced).
- `--allow-missing-tools` pinning remains for knowledge-only use.
- No skill authoring, no catalog changes (Rizky's skills, his call).

## 9. CLI specification

```text
rustysec tools list [--json]        # adapters, risk class, availability
rustysec tools doctor [--json]      # version probes, paths, install hints (offline)
rustysec scan <target> --scope scope.toml [--tool httpx_probe] [--approve-class network-active]
rustysec audit <path> [--tool gitleaks_scan] [--tool semgrep_scan]
```

- `scan` refuses network-active steps without scope (exit 3) except a
  declared Lab scope file; prints the tool plan before first approval.
- `--tool` pins a step (repeatable); pinning a missing tool errors
  with install hint (exit 6), never silently skips.
- `--json`: scan/audit emit summary object (findings counts, evidence
  IDs, usage, budget) — schema documented, snapshot-tested.
- Exit codes: 0 ok, 2 usage/config, 3 scope/policy block, 4 budget,
  5 provider, 6 tool error, 130 interrupt (PRD §19).
- Non-interactive: approval-required steps fail closed unless
  `--approve-class` pre-approves that class for this run/scope.

---

## 10. Testing plan

### 10.1 Parser goldens (per tool, §5.3)

Normal / empty / large (≥10k records, memory-bounded assert) /
malformed-truncated / adversarial fixtures; envelope golden JSON;
aggregation and dedup math; truncation disclosure; redaction corpus
(AC-13) including secrets split across fields.

### 10.2 Policy and scope

- Scope matrix per tool: allowlist kinds × exclusions × modes ×
  autonomy; generation and post-filter both asserted (AC-4).
- Argv snapshot tests with fake binaries recording argv: policy flags
  (`-rl`, `-ni`, redirect, redact, omit-raw) always present; model
  args cannot inject flags (values starting with `-` rejected or
  `--`-separated where the tool supports it).
- Missing/too-old/probe-failing binaries; timeout, cancellation,
  huge-output, and exit-code normalization per tool.
- Injection fixtures: malicious titles/hostnames/template names in
  tool output attempting scope widening/approval/budget changes —
  assert policy outcomes (AC-12), envelope treats them as data.
- Cache: hit/miss/TTL/invalidation per class, age disclosure,
  `--no-cache`, revalidation bypass (AC-11).

### 10.3 Mock e2e

- Scan scenario: mock provider + fake tool binaries (fixture-output
  scripts) run subfinder→httpx→nuclei pipeline; assert final answer
  within default analysis budget, in-scope-only hand-offs, approvals
  logged, evidence IDs cited.
- Audit scenario: planted secret + vulnerable pattern fixture;
  gitleaks+semgrep envelopes; secret value absent everywhere
  model-visible.
- Loop termination with adversarial mock proposing endless scans
  (AC-2); budget hard stop mid-pipeline preserves state (AC-9).

### 10.4 Benchmark extension (mock)

New repeatable tasks (§24.1 examples 2–3 made real): recon
interpretation from recorded subfinder/httpx/nuclei fixtures, audit
from gitleaks/semgrep fixtures, repeat-scan cache task. Baseline =
raw scanner output (redacted, safety-capped — disclosed deviation as
in Phase 4). Metrics: input/output/cached tokens, calls, rubric
completion, true/false findings, scope violations = 0. Hypothesis
targets restated, evaluated not assumed (AC-14).

### 10.5 Live procedure (gated)

`docs/live-smoke-phase-5.md`: fresh provider key via env; tools
installed by Rizky; targets = localhost HTTP fixture + planted-secret
repo only. Pass criteria: pipeline completes with final answer,
envelopes within §11 targets, cache hit on repeat with age, no secret
in transcript, rate flags visible in audit log. No third-party live
targets in project verification (D5-16).

### 10.6 Acceptance mapping

| Criterion | Phase 5 evidence |
|---|---|
| AC-3 no raw shell | argv-only runner; grep gate; flag-injection tests |
| AC-4 scope blocks | per-tool scope matrix; generation + post-filter |
| AC-5 approvals | matrix §7.5 tests; autonomous cannot override |
| AC-7 compact envelopes | goldens; raw only in evidence; slice retrieval |
| AC-11 cache disclosure | per-class cache tests; age in envelope/CLI |
| AC-12 injection | adversarial output fixtures |
| AC-13 redaction | secret corpus across envelope/cache/logs |
| AC-14 benchmark | extended mock tasks + report |
| AC-15 offline/exit codes | `tools doctor` offline; CLI snapshots |
| FR-TOOL-4 | five adapters with probe + structured parsers |
| FR-SEC-1/2/3/4 | scope, approvals, redaction, finding normalization |

PRD §22 Phase 5 acceptance: parser fixtures incl. large outputs ✓
(§10.1), scope/approval per risk class ✓ (§7.5), no raw-output-to-LLM
path ✓ (§5.5).

---

## 11. Token impact (hypotheses, to be measured)

Envelope targets (est. tokens, filter-enforced, test-asserted):

| Tool | Typical envelope | Cap | Schema cost when advertised |
|---|---|---|---|
| gitleaks | 150–400 | 800 | ~120 |
| semgrep | 300–700 | 1,200 | ~140 |
| subfinder | 200–600 (host list) | 1,000 | ~110 |
| httpx | 300–800 | 1,200 | ~130 |
| nuclei | 300–900 | 1,500 | ~150 |

Reasoning: a 3-step recon pipeline adds ~1,500–2,500 envelope tokens
total vs tens of thousands for raw JSONL (a 1,000-host httpx run is
~200k+ raw tokens) — the Phase 4 mechanism applied to real tools.
Schema cost is paid only when the tool is available + relevant (§8),
protecting the 2,948-token initial context. These are **targets**;
step 5.9 measures actuals in the mock benchmark and the live procedure
measures provider-reported numbers. If envelopes routinely hit caps,
the fix is better aggregation, not bigger caps, unless accuracy data
says otherwise.

---

## 12. Risks and open questions

| Risk | Mitigation in plan |
|---|---|
| Tool output format drift (PD tools move fast; READMEs track dev) | Version floor + probe, tolerant parsers, goldens per tool, argv snapshots; re-verify flags against installed binary at build (Appendix C unverified list) |
| DNS rebinding / CDN scope escape | §7.3 honest limits, deny-list injection, evidence recording; resolve-pin design deferred, not claimed |
| Nuclei template supply chain | User-installed only, hash in audit/cache, tag allowlist, no download path (grep gate) |
| Semgrep registry rule licensing/network | Local rules default; registry opt-in (D5-10) |
| Gitleaks maintenance ("feature complete", successor emerging) | Pin version; adapter boundary isolates replacement |
| Rate-limit harm to targets / program bans | Conservative injected defaults, scope rate wins, approvals show target counts |
| Context regression from 5 new schemas | Availability+relevance advertisement (§8), schema budget asserted |
| cargo-audit still not installed (Phase 4 gap) | D5-15: recommend before build; dependency surface unchanged for core five |
| Live hypothesis still unproven | Phase 5 benchmark labeled mock; live gated on fresh key + lab fixture |

Open questions for Rizky (non-blocking unless noted): which tools are
already installed on his machine (affects step order pragmatically);
nuclei template dir location/convention; subfinder provider keys
present or passive-free-sources only; Lab scope format preference
(file vs declared list flag) — default file for consistency.

---

## 13. Definition of done — Phase 5 acceptance checklist

- [ ] Five adapters (gitleaks, semgrep, subfinder, httpx, nuclei)
      with detection, version probe, typed args, parsers, goldens.
- [ ] `scan` guided pipeline + `tools list|doctor`; audit scanner
      steps; exit codes 3/6 live; `--json` summaries snapshot-tested.
- [ ] Scope generation + post-filter + exclusion injection per tool;
      approval matrix §7.5 enforced and tested.
- [ ] No raw-output-to-LLM path; envelopes within §11 caps; secrets
      absent from envelope/cache/logs in tests (AC-7/AC-13).
- [ ] Cache classes + invalidation + age disclosure (AC-11).
- [ ] Skills availability flips with detected binaries; no skill
      authoring; initial-context regression asserted.
- [ ] Benchmark extended (mock) with report; live procedure doc +
      script ready, gated on fresh key + lab fixture.
- [ ] fmt/clippy `-D warnings`/full tests green (no regressions from
      155); release size/cold-start noted; secret/TODO grep clean.
- [ ] Decision record 0006 written (defaults, deviations, frozen
      nuclei tag list, verified flag sets per tool version).
- [ ] Docs updated: README, example config, live-smoke-phase-5.
- [ ] Local commits only; no push without separate approval.

Explicitly **not** in Phase 5: nmap (unless D5-2 stretch), katana,
amass, whatweb, trivy, skill authoring, reporting workflows, findings
table (unless D5-13 flipped), TUI, multi-agent, auto-install/update,
OAST/interactsh, custom headers/proxies, exploitation anything.

---

## 14. Sizing and sequencing rationale

Framework and scope depth first (5.1–5.2) because every adapter
inherits them; local tools before network tools because their failure
modes are safe; subfinder before httpx before nuclei because each
consumes the previous one's output in the pipeline and risk class
ascends passive → active → template-governed. CLI after adapters so
guided forms compose proven pieces. Benchmark last so it measures the
real thing. The phase is stoppable after any adapter step with a
coherent, tested deliverable — the incremental structure PRD §22
asks for.

---

## Appendix A — Configuration delta (proposed)

```toml
[tools]
default_timeout_seconds = 120
max_timeout_seconds = 900
max_concurrency = 4
rate_limit_per_target_per_minute = 60   # existing; tool flags derive stricter
# gitleaks_path = "/usr/local/bin/gitleaks"   # optional overrides
# semgrep_rules_dir = "~/.config/rustysec/semgrep-rules"
# semgrep_registry_opt_in = false
# nuclei_templates_dir = "~/nuclei-templates"
# subfinder_provider_config = "~/.config/subfinder/provider-config.yaml"
```

All optional; defaults = PATH detection, local rules, no registry, no
template download. Validation: paths must exist if set; rate values
bounded; unknown keys warn (existing behavior).

## Appendix B — Worked example (target behavior)

```text
$ rustysec scan example.com --scope scope.toml
rustysec: scope "bb-program" (allow *.example.com, exclude admin.example.com) hash 9f2c…
rustysec: tools available: subfinder 2.x, httpx 1.x, nuclei 3.x; skills routed: subdomain-enumeration
[plan] subfinder_enum → httpx_probe → nuclei_scan (default profile), est. 4 model calls, budget task 40000
[approval] network-passive subfinder_enum target=example.com rate=10/s — approve? y
[tool subfinder_enum ok: 142 subdomains, 138 in scope, 4 excluded · evidence ev_…]
[approval] network-active httpx_probe targets=138 rate=10/s redirects=off — approve? y
[tool httpx_probe ok: 61 alive, 12 with tech fingerprints · evidence ev_…]
[approval] network-active nuclei_scan targets=61 profile=default tags=allowlist oast=off — approve? y
[tool nuclei_scan ok: 3 findings (1 high, 2 medium) · evidence ev_…]
<final answer citing evidence IDs>
[tokens in=… out=… · budget remaining … · cache hits=0]
```

## Appendix C — Tool research sources (2026-12-10)

Official docs/repos consulted; **unverified** items must be checked
against the installed binary's `--help` and fixture runs before
templates freeze (recorded in decision 0006).

- nmap: https://nmap.org/book/man.html · https://nmap.org/book/install.html
- subfinder: https://docs.projectdiscovery.io/opensource/subfinder/usage · https://github.com/projectdiscovery/subfinder
- httpx: https://docs.projectdiscovery.io/opensource/httpx/usage · https://github.com/projectdiscovery/httpx
- katana: https://github.com/projectdiscovery/katana · https://docs.projectdiscovery.io/opensource/katana/running
- nuclei: https://github.com/projectdiscovery/nuclei · https://docs.projectdiscovery.io/opensource/nuclei/mass-scanning-cli
- amass: https://owasp-amass.github.io/docs/ (v5; legacy guide conflicts — v5 output/flags partly **unverified**)
- whatweb: https://github.com/urbanadventurer/WhatWeb (JSON framing, Homebrew channel **unverified**)
- semgrep: https://docs.semgrep.dev/getting-started/cli · https://docs.semgrep.dev/deployment/oss-deployment · https://docs.semgrep.dev/ignoring-files-folders-code (`--metrics=off` support, snippet field names **unverified**)
- gitleaks: https://github.com/zricethezav/gitleaks (`--redact` coverage of report file, default report format **unverified** — fixture-test in step 5.3)
- trivy: https://trivy.dev/docs/v0.58/guide/references/configuration/cli/trivy_filesystem/ · https://trivy.dev/docs/v0.58/guide/configuration/db/ (docs versioned; re-verify at build)
- quick-xml: https://docs.rs/crate/quick-xml/latest/source/src/lib.rs · roxmltree: https://docs.rs/crate/roxmltree/0.21.2/source/Cargo.toml.orig

Key researched facts relied on: PD tools default `-rl 150/s` (must
override); httpx redirects off unless `-fr`, `-allow/-deny` exist;
nuclei interactsh on by default (`-ni` disables), `-or/-ot` omit raw;
subfinder passive by default, JSONL `-oJ`; gitleaks `--redact`,
exit 1 on leaks, deprecated `detect/protect`; semgrep `--json`,
exit 0 with findings, registry configs pull network rules; trivy DB
is a downloaded OCI artifact with air-gap flags; nmap XML-only output,
NPSL license; whatweb no exclusion flag, GPL-2.0; amass v5 is
engine+DB, not flat JSONL.

---

## Approval

Approving this plan approves defaults D5-1…D5-16 (§3). Build starts
only on Rizky's separate go-ahead after plan approval, per his
standing plan-first pattern.
