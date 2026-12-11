# RustySec Phase 8 Implementation Plan — Reporting and Advanced Workflows

Status: **plan only — not approved, not built.** Rizky asked to plan
Phase 8 without building ("Rencanakan Phase 8 reporting, jangan build
dulu", 2026-12-10). Build starts only after his separate approval of
this plan and its defaults (§3).

Sources: PRD §6 (non-goals, esp. NG-8 no invented findings), §7.7
(FR-SEC-3…6), §10.4 (modes), §11 (token optimization, esp. §11.4
deterministic-first and §11.6 model routing), §13 (instruction
priority), §17 (data contracts), §18 (SEC-6/7/8/10/12/13), §19 (CLI,
exit codes), §20 (config), §21 (MVP/Later), §22 Phase 8, §23
(testing), §24 (benchmark), §25 (AC-13/AC-15/AC-16); repo
`AGENTS.md`; `docs/decisions/0001`–`0008`;
`instructions/reporting-policy.md`; `schemas/finding.schema.json`
(`finding/v1`) and `schemas/usage-record.schema.json`; the Phase 1–6
codebase at commit `0cb3436` (189 tests, schema v4, findings store +
`finding-export/v1` from Phase 6).

## How to use this plan

- §3 lists pre-build decisions (D8-1…) with recommended defaults.
  Approving the plan approves the defaults; deviations are recorded
  in `docs/decisions/0009-phase-8-decisions.md` during the build.
- §13 is the executable work breakdown: sequenced steps, each sized
  for roughly one coding-agent session, tests-green at each boundary.
  The report model + Markdown renderer land first, because every
  other format and the optional LLM narrative consume the same model.
- **The report is a deterministic artifact first, prose second.**
  Phase 8's security invariant is *grounding*: every material claim
  in a report traces to a structured finding, an evidence ID, a
  usage record, or an operator-supplied field — never to model
  memory. The default report path makes **zero LLM calls** and works
  offline. LLM narrative is an explicit opt-in polish layer whose
  output is validated against the structured model before it is
  allowed into the document (§7).
- **Redaction is release-blocking** (SEC-6, NFR-SEC-2, AC-13): a
  report is the artifact most likely to leave the machine. Secret
  patterns surviving redaction block export by default (D8-12);
  finding text is untrusted data and is escaped for every output
  format (§8).
- **Measurement honesty is normative** (AGENTS.md): token figures in
  §12 are hypotheses/targets until the extended mock benchmark
  measures them. The PRD §24.3 hypothesis is still **not proven
  live** (decisions 0005–0008); Phase 8 must not claim otherwise.
  The deterministic report's cost is zero tokens by construction —
  that is a design fact, not a benchmark result, and is stated as
  such.
- **No skill authoring** (Rizky's standing instruction, §1.4):
  Phase 8 does not write skills and does not depend on any authored
  skill catalog. Remediation text comes from finding fields and a
  deterministic rule/CWE mapping; Rizky's own skills may be pinned
  by the operator as narrative context, never required.

---

## 1. Goal, scope, and PRD mapping

### 1.1 Goal

Turn the durable findings store (Phase 6) into **submittable
reports** (PRD §22 Phase 8) without spending tokens by default and
without inventing content:

- a **deterministic report generator** in Rust that renders session,
  project, and findings reports from structured data — scope and
  methodology, findings by severity/status, evidence references,
  remediation, token/cost usage, limitations — in Markdown
  (primary), JSON, self-contained HTML, CSV, and SARIF;
- an **optional, budget-capped LLM narrative** (executive summary /
  per-finding polish) that is fact-grounded by construction:
  generated only from the structured report model, required to cite
  finding/evidence IDs, validated deterministically, and
  diff-visible against the deterministic text it replaces;
- a **severity/CVSS workflow**: deterministic CVSS 3.1 base-score
  calculation from vectors (never estimated in prose), severity
  rationale, and completeness checks that refuse to present
  evidence-less findings as confirmed (FR-SEC-5, AC-16);
- **workflow templates** (recon → analysis → validation → report)
  as deterministic, operator-visible sequences over the existing
  guided tools and report command, with per-phase budgets — no new
  autonomy, no model-planned pipelines;
- **citation handling** for CVE/advisory references: structured
  reference attachment and deterministic version matching against
  finding assets, with citations rendered verbatim from stored
  records (FR-SEC-6 at the depth existing data supports; §1.4).

### 1.2 Scope in

| Area | Deliverable | PRD |
|---|---|---|
| Report model | Typed `report/v1` model assembled deterministically from findings/sessions/usage/audit | FR-SEC-4/5, §17.3 |
| Renderers | Markdown, JSON, HTML (self-contained), CSV, SARIF 2.1.0 (code findings) | FR-SEC-5, §22 P8 |
| Report types | Session, project/findings, bug-bounty submission, audit/pentest, executive summary | FR-SEC-5, §10.4 |
| Completeness validator | Evidence/unverified rules, required sections, severity/CVSS consistency | §22 P8 acceptance |
| CVSS workflow | Deterministic CVSS 3.1 calculator + severity mapping + rationale checks | §11.4, FR-SEC-4 |
| LLM narrative (opt-in) | Grounded summary/polish under reporting budget, citation validation, diff sidecar | §22 P8 risks, FR-TOK-2 |
| Remediation guidance | Finding field + deterministic rule/CWE mapping table | §22 P8 |
| Citations | Reference records on findings, version-match check, rendered citations | FR-SEC-6 |
| Workflow templates | Named deterministic sequences (existing guided tools + report), per-phase budgets | §22 P8 |
| Safety | Redaction gate, format escaping, export audit events, file permissions | SEC-6/7/8, AC-13 |
| CLI | `rustysec report …`, offline by default, `--json`, §19 exit codes | FR-CLI-1, AC-15 |
| Benchmark | Mock reporting scenario: deterministic (0 calls) vs narrative cost/grounding | §24, AC-14 |

### 1.3 Scope out (explicit non-goals)

- **Phase 7 skill authoring** — skipped by Rizky (§1.4); no P1/P2
  catalog, no `bug-bounty-report` skill, no dependency on authored
  skills existing.
- **Phase 9 TUI** and any report UI beyond CLI/files.
- **PDF generation in-process** — evaluated and deferred (D8-3);
  HTML is print-ready and external tools (browser print, pandoc)
  remain the operator's choice. No headless-browser dependency.
- **Live CVE/advisory fetching** — no new network research tool, no
  web browsing; citations come from stored/operator-supplied
  reference records (§1.4). A fetch adapter is a future phase with
  its own scope/rate-limit design.
- **Report collaboration/hosting/sharing** — no upload, no links, no
  multi-user features (PRD §26 Later). Export is a local file write.
- **Auto-submission** to bug-bounty platforms — the submission
  format is a document the operator reviews and submits themselves.
- **New external tool adapters** (nmap etc. remain deferred from
  Phase 5) and **new providers**.
- **Localization** of report templates (PRD A-7: English in MVP).

### 1.4 Phase 7 disposition and adaptation notes (PRD vs this plan)

**Phase 7 (Cybersecurity Skills, L, incremental) is skipped by
Rizky's standing instruction**: he already has his own skills and
explicitly excluded skill authoring ("untuk skill saya sudah punya,
skip saja proses build skillnya"). The skills *engine* — discovery,
validation, routing, trust model — was built in Phase 3 and already
satisfies the mechanism Phase 7 would have fed. Consequences for
Phase 8, stated explicitly so the dependency in PRD §22 ("Phases
4–7") is not silently assumed:

1. Phase 8 must not require, bundle, or reference any authored skill
   (including the PRD §12.3 P0/P1 reporting skills) to function.
   Report generation is Rust templating over structured data
   (§11.4 lists report templating as deterministic work).
2. Where PRD Phase 8 implies skill-supplied content (remediation
   guidance, report structure), this plan substitutes deterministic
   sources: `instructions/reporting-policy.md` (already shipped),
   finding fields, and a versioned rule/CWE remediation mapping in
   code (§6.4).
3. Rizky's own skills remain usable as *optional operator-pinned
   narrative context* (`--skill` on narrative generation, routed
   under Phase 3 rules). If none are installed, nothing degrades.
4. If Rizky later wants Phase 7, it can be planned independently;
   nothing in Phase 8 blocks it, and its acceptance criteria
   (validation, size budget, safety review per skill) apply to his
   catalog via the existing compatibility report, not to this phase.

Other adaptations:

- **FR-SEC-6 (CVE/advisory research, L)** is implemented at
  citation-handling depth only: structured references, deterministic
  version matching, rendered citations. Live advisory retrieval
  needs a network tool with scope/rate-limit/provenance design that
  no prior phase built; inventing it inside a reporting phase would
  repeat the Phase 5 lesson (external surface needs its own plan).
  Recorded as D8-1 for approval.
- **Workflow templates** are deterministic sequences over existing
  guided commands (decision 0007), not a new orchestration engine
  and not model-planned. Each step keeps its own policy gate,
  approvals, and budget phase; the template only sequences and
  labels (§7.5).
- **`finding/v1` is not bumped.** Report-specific structure lives in
  the new `report/v1` envelope; findings embed unchanged, as with
  `finding-export/v1` (D6-7). New finding fields (e.g. references)
  already exist in the schema; CVSS already persists (Phase 6).

---

## 2. Current-state baseline audit (what already exists)

Verified against the tree at `0cb3436`:

| Capability | State today | Phase 8 delta |
|---|---|---|
| Findings store | Durable, deduped, status workflow, evidence links, seen/regression (Phase 6) | Consume; add report queries (severity/status/project/session filters exist in part) |
| Findings export | `findings export` JSON `finding-export/v1` + simple Markdown, UNVERIFIED marking, SEC-7 warning (Phase 6 §5.4) | Superseded by `report` command; export kept as-is for compatibility |
| Finding schema | `finding/v1` strict, evidence required for validated/reported/resolved, FP notes required | Embed unchanged in `report/v1` |
| CVSS | Vector+score columns persist; no calculator — score arrives from envelopes/operator | Deterministic CVSS 3.1 calculator + validation of stored pairs |
| Reporting policy | `instructions/reporting-policy.md` shipped; loaded only on reporting intent (decision 0005) | Narrative context + completeness rules mirror it in code |
| Budget phases | planning/analysis/validation/**reporting** caps exist; reporting default 8,000 tokens | Narrative spends from reporting phase; deterministic path spends 0 |
| Usage records | Per-call phase/model/tokens/cost, session/task attribution | Usage section aggregation per report scope |
| Audit log | Hash-chained events incl. `findings_exported` (Phase 6) | `report_exported` event with content hash (§8.4) |
| Redaction | Pattern redaction + `contains_secret_pattern` check on export | Pre-render redaction of every text field + blocking gate (D8-12) |
| Guided tools | Deterministic pinned execution + synthesis (decision 0007) | Workflow templates sequence these; no loop changes |
| Report crate | Does not exist; PRD §28 reserves `rustysec-report` | New crate, dependency direction `cli → report → (core, storage, token)` |
| Templates | None; Markdown export is a hard-coded format string in CLI | Built-in templates in report crate + optional operator templates (§10.3) |

Gaps Phase 8 must close: no report model/types, no HTML/CSV/SARIF,
no completeness validator, no CVSS calculator, no narrative path,
no workflow templates, no citation rendering, Markdown export has
no scope/methodology/usage/limitations sections and no escaping
discipline for hostile finding text.

---

## 3. Pre-build decisions for Rizky

Approving the plan approves these defaults. Each is numbered for
the approval discussion; deviations land in decision 0009.

| ID | Decision | Recommended default |
|---|---|---|
| D8-1 | Phase 8 scope | Reporting + deterministic workflow templates + citation handling. No live CVE fetching, no skill authoring (Phase 7 skipped, §1.4), no TUI, no auto-submission. |
| D8-2 | Default report path | **Offline deterministic, zero LLM calls.** LLM narrative only via explicit `--narrative`; absence of API key never blocks a report. |
| D8-3 | Formats | Markdown (primary), JSON `report/v1`, self-contained HTML, CSV (findings), SARIF 2.1.0 (code findings). **PDF deferred**: HTML is print-ready; in-process PDF would add a heavy dependency tree for a rendering the operator's browser/pandoc already does. Revisit only with a named need. |
| D8-4 | Templates | Built-in templates per report type. Operator Markdown templates supported via `--template <file>`: placeholder substitution only (`{{field}}`, `{{#findings}}…{{/findings}}`), no expressions, no file/env access, unknown placeholder = error. Template is operator-trusted for layout, never for data: substituted values are still redacted + escaped. |
| D8-5 | Finding inclusion | Default: `validated`, `reported`, `resolved` in the body; `candidate`/`unverified` in a clearly marked appendix (never presented as confirmed); `rejected-false-positive` as a count + one-line list in limitations, full detail only with `--include-false-positives`. `--status` overrides explicitly. |
| D8-6 | Filters & caps | `--severity-min`, `--status`, `--project`, `--session`, `--since`; default cap 500 findings per report with truncation disclosed in-document and on stderr; `--limit` raises it explicitly. No silent truncation, ever. |
| D8-7 | Evidence in reports | Evidence **IDs and metadata only** by default. Redacted excerpts only via `--evidence-excerpts`, capped (≤20 lines / ≤2,000 chars per finding), re-redacted at render time. Raw evidence is never embedded. |
| D8-8 | Narrative grounding | Narrative input is the structured report model (compact JSON), not transcripts or raw evidence. Output must cite finding/evidence IDs for material claims; deterministic validator rejects invented IDs, unknown assets, and severity/CVSS numbers not in the model. Rejected narrative → deterministic report still produced, rejection disclosed. Diff sidecar (`<report>.narrative.diff`) always written with narrative. |
| D8-9 | Narrative budget/model | Spends from the existing **reporting** phase budget (default 8,000 tokens); pre-flight estimate shown before the call; cheap tier for polish, standard for executive summary, strong only via explicit `--tier strong`. Budget exhaustion → deterministic report + disclosure, exit 4 only if `--narrative-required` was set. |
| D8-10 | CVSS | Deterministic **CVSS 3.1** base-score calculator in Rust; stored vector/score pairs validated, mismatches flagged in completeness check (score recomputed, vector authoritative). CVSS 4.0 deferred until findings actually carry 4.0 vectors; severity bands per FIRST qualitative scale, contextual adjustment requires `severity_rationale`. |
| D8-11 | Remediation source | Finding `remediation` field first; else deterministic mapping by `rule_id`/CWE from a versioned in-code table; else explicit "remediation not yet assessed". Never model-invented in deterministic path; narrative may rephrase but not introduce steps absent from the model. |
| D8-12 | Redaction gate | Every text field redacted pre-render; if a secret pattern **still** matches after redaction, export is **blocked** (exit 3) unless `--allow-redaction-warning` is passed, which is audit-logged. This strengthens Phase 6's warn-only export (SEC-7) for the artifact that leaves the machine. |
| D8-13 | Output file safety | Reports written atomically (temp + rename), mode `0600`, never overwrite without `--force`, default filename contains date + scope label, no target secrets in filenames. Stdout output allowed (`--out -`) with the same redaction gate. |
| D8-14 | Export auditing | Every report generation writes a `report_exported` audit event: format, report type, filters, finding count, content SHA-256, narrative model/tokens if any, redaction-gate override if any. No report content in the audit log. |
| D8-15 | Dependencies | **Zero new dependencies.** HTML/CSV escaping hand-rolled with tests; SARIF/JSON via existing `serde_json`; CVSS math in std. New crate `rustysec-report` per PRD §28. Any exception needs the AGENTS.md justification + cargo-audit re-run. |
| D8-16 | Completeness checks | Errors (block): confirmed finding without evidence, secret pattern surviving redaction, invalid CVSS vector. Warnings (disclosed in report + stderr): missing remediation/rationale, stale cached evidence, dangling evidence links, truncated finding list, unverified appendix non-empty. `--strict` promotes warnings to errors. |
| D8-17 | Report identity | Each report carries: generated-at (UTC + local), RustySec version, report ID (hash of model), scope label + scope-file hash (never the scope contents by default), data-as-of timestamps, generator mode (deterministic / narrative model+tier). Re-running on unchanged data yields byte-identical Markdown except generated-at (golden-testable). |
| D8-18 | Language | English templates (PRD A-7). Operator fields (title, author, engagement name) pass through verbatim (redacted/escaped). Localization deferred. |

---

## 4. Report model and types

### 4.1 The `report/v1` model

All renderers and the narrative layer consume one typed model,
assembled deterministically from storage. Sketch (final field set
fixed in Step 8.1 with a JSON Schema at
`schemas/report.schema.json`, `additionalProperties: false`):

```json
{
  "schema_version": "report/v1",
  "report_id": "rpt_<sha256-prefix>",
  "type": "findings | session | project | bug-bounty | audit | executive",
  "generated_at": "2026-12-10T09:00:00Z",
  "generator": { "rustysec_version": "0.1.0", "mode": "deterministic",
                 "narrative": null },
  "engagement": { "title": "…", "author": "…", "scope_label": "lab-localhost",
                  "scope_hash": "sha256:…", "mode": "bug-bounty" },
  "methodology": { "tools": [{"name": "httpx", "version": "1.13.1",
                               "runs": 3, "cache_hits": 1}],
                   "sessions": ["sess_…"], "period": {"from": "…", "to": "…"} },
  "summary": { "findings_total": 12,
               "by_severity": {"critical": 0, "high": 2, "medium": 5,
                               "low": 3, "info": 2},
               "by_status": {"validated": 9, "unverified": 2,
                             "rejected-false-positive": 1},
               "assets": 7 },
  "findings": [ { "…finding/v1 object, unchanged…": true,
                  "provenance": {"source_class": "nuclei", "rule_id": "…",
                                 "seen_count": 3, "first_seen_at": "…",
                                 "last_seen_at": "…", "regressed": false},
                  "evidence": [{"id": "ev_…", "tool": "nuclei",
                                "captured_at": "…", "cache_age": null,
                                "excerpt": null}] } ],
  "appendix_unverified": [ "…finding ids…" ],
  "limitations": ["…deterministic strings…"],
  "usage": { "calls": 17, "input_tokens": 75382, "output_tokens": 7579,
             "cached_tokens": 4096, "estimated_cost_usd": 0.0076,
             "by_phase": {"analysis": {}, "reporting": {}} },
  "completeness": { "errors": [], "warnings": ["…"] }
}
```

Rules:

- Findings embed as exact `finding/v1` objects (whitelisted keys,
  as in Phase 6 export); provenance/evidence metadata sit beside,
  never inside, the finding object (D6-7 discipline).
- Every string field passes redaction during model assembly, so no
  renderer can forget it. Renderers additionally escape for their
  format (§8.2).
- The model is the narrative layer's only input and the validator's
  ground truth (§7). If it is not in the model, it is not in the
  report.
- Sorting is deterministic: severity descending, then CVSS score
  descending, then first-seen, then ID. Same data → same order →
  golden tests and meaningful diffs between report runs.

### 4.2 Report types

| Type | Audience / use | Source scope | Distinctive content |
|---|---|---|---|
| `findings` | Operator working list | Filter set (project/session/status/severity) | Full finding detail, minimal framing; superset of Phase 6 export |
| `session` | Session record / handoff | One session (+ its findings, tasks, usage) | Timeline of tasks, tools run, budget consumption, findings produced |
| `project` | Engagement record | Project (scope/audit-root hash, Phase 6) across sessions | Methodology, period, deduped findings, regression flags, usage rollup |
| `bug-bounty` | Program submission (operator submits) | One finding (`--finding`) or validated set | Per-finding submission blocks: title, severity/CVSS, asset, reproduction, impact, remediation, evidence IDs; no internal usage/cost, no other findings' data |
| `audit` | Pentest/audit deliverable | Project or session | Executive summary + methodology + findings + limitations + appendix; the full document |
| `executive` | Management summary | Project or session | Counts, top findings (title/severity/asset only), risk posture, usage/cost; no reproduction steps, no evidence excerpts |

Mode defaults: `scan`/bug-bounty sessions suggest `bug-bounty`,
audit sessions suggest `audit`, but type is always explicit or
defaulted visibly — never silently inferred into a submission
document. Learn-mode sessions produce `session` reports only
(learning record; no findings framing).

### 4.3 What a report never contains

Raw tool output; secret values; API keys or config contents; scope
file contents (label + hash only, D8-17); memory items (Phase 6
memory is operator context, not report content); transcript text
beyond task-summary titles in session timeline; other projects'
findings; provider prompts. Each exclusion has a test (§11).

---

## 5. Output formats

### 5.1 Markdown (primary)

The canonical human format (FR-SEC-5 names Markdown). GitHub-
flavored, tables for summary, one `##` section per finding,
evidence cited as `` `ev_…` `` code spans, unverified appendix
under a heading that cannot be mistaken for confirmed results.
Hostile text discipline (§8.2): finding titles/assets are data —
Markdown metacharacters escaped, links/images from finding text
never rendered as active markup, code fences use longer fence runs
than any backtick run in content.

### 5.2 JSON

The `report/v1` model verbatim, pretty-printed. This is also the
`--json` stdout shape for `report` command metadata (§9) — one
contract, two uses. Schema published at `schemas/report.schema.json`
and validated in tests like the other contracts.

### 5.3 HTML (self-contained)

Single file, inline `<style>`, **no external assets, no JavaScript**
(nothing to phone home, nothing to execute): system font stack,
severity color chips with text labels (never color-only), print
stylesheet (`@media print`) so browser-print-to-PDF is the PDF path
(D8-3). All interpolated values HTML-escaped; URLs from finding
data rendered as text, not anchors, unless they match the asset
allowlist pattern and carry `rel="noopener noreferrer"` — default
is text-only. A Content-Security-Policy meta tag
(`default-src 'none'; style-src 'unsafe-inline'`) is emitted as
defense in depth for when the file is hosted by the operator.

### 5.4 CSV

One row per finding: id, title, severity, cvss score/vector,
status, confidence, asset, source, rule, seen_count, first/last
seen, evidence IDs (semicolon-joined). RFC 4180 quoting plus
spreadsheet formula-injection defense: cells starting with
`=`, `+`, `-`, `@`, tab, or CR are prefixed with `'` — finding
titles are attacker-influenced data and reports get opened in
spreadsheets.

### 5.5 SARIF 2.1.0

For code findings (semgrep/gitleaks/manual with file assets) so
results ingest into GitHub code scanning / IDEs: `runs[].tool.driver`
(rules from `rule_id`/CWE), `results[]` with `level` mapped from
severity, `locations` from asset paths, `partialFingerprints` from
the Phase 6 fingerprint. Network findings without file locations
are excluded with a disclosed count (SARIF is a code format;
forcing URLs into it produces garbage ingests). Validated against
the SARIF schema shape in tests (structural assertions; no new
dependency for full schema validation).

### 5.6 PDF — evaluated, deferred (D8-3)

Options considered: (a) Rust PDF crates (`printpdf`, `genpdf`,
`typst` as library) — large dependency trees, font embedding,
layout code to maintain, supply-chain surface in a security tool
(SEC-12); (b) headless Chromium — a browser dependency orders of
magnitude larger than RustySec itself, violates low-resource
design; (c) shelling out to pandoc/wkhtmltopdf — undeclared
external tool, version drift, same class of problem Phase 5
solved with typed adapters. Recommendation: print-ready HTML +
documented external conversion. If Rizky later needs native PDF,
it gets its own decision record with the dependency justified.

---

## 6. Content specification

### 6.1 Sections (audit/project types; others subset per §4.2)

1. **Header** — title, engagement, author (operator fields),
   generated-at, report ID, generator mode, scope label + hash,
   data-as-of. A standing notice: *"Scope attestation states
   configured-scope status only; it is not a claim of legal
   authorization"* (SEC-2 wording, reporting-policy).
2. **Executive summary** — deterministic counts and top findings;
   narrative replaces/augments only under §7 rules.
3. **Scope and methodology** — scope label/hash, mode/autonomy,
   tools with versions and run/cache counts, sessions and period,
   rate limits applied, what was *not* tested (from limitations).
4. **Findings summary table** — severity × status matrix, asset
   count, regression count.
5. **Findings detail** — per finding: title, severity + CVSS
   vector/score + rationale, asset, status, confidence, scope
   attestation, reproduction, impact (demonstrated vs theoretical
   labeled), remediation + verification step, evidence IDs with
   capture time/cache age, provenance (source tool/rule, seen
   count, first/last seen, regressed flag), references (§6.5).
6. **Unverified appendix** — candidate/unverified findings, each
   headed UNVERIFIED with what validation is missing (D8-5).
7. **False positives** — count and disposition summary;
   full detail only on request (D8-5). Never silently dropped
   (reporting-policy honesty rule).
8. **Limitations** — deterministic list assembled from data:
   unverified count, stale-cache evidence, dangling evidence
   links, truncated lists, tools unavailable during sessions,
   negative results ("tested X, no issue observed" where task
   summaries support it), narrative rejection if any.
9. **Token and cost usage** — calls, input/output/cached tokens,
   estimated cost (labeled estimate), by phase and model, for the
   report's scope; narrative cost broken out. Omitted from
   `bug-bounty` submissions (internal data).
10. **Audit appendix** (audit type, `--audit-appendix`) — tool
    executions/blocks/approvals summary counts and audit-chain
    verification status at generation time. Counts and hashes,
    not raw audit payloads.

### 6.2 Severity and CVSS presentation

Severity order and bands are deterministic. Where a CVSS vector
exists, score is recomputed (D8-10) and both shown; where severity
and CVSS band disagree, `severity_rationale` is required by the
completeness validator (warning; error under `--strict`). Findings
without CVSS show severity + rationale only — no invented scores.
`findings status` gains no new states; a `findings cvss <id>
--vector …` operator command (or `--cvss-vector` on add/status)
sets the vector and Rust computes the score, so the workflow is
usable without hand-editing the DB.

### 6.3 Dedup presentation

One report entry per durable finding (Phase 6 fingerprint dedup).
Seen-count, observation sessions, and regression are shown as
provenance, not as duplicate entries. Merged findings (Phase 6
merge) appear once under the survivor. The summary counts durable
findings, with raw observation count disclosed separately so
numbers reconcile with tool output the operator saw.

### 6.4 Remediation guidance

Resolution order (D8-11): finding's own `remediation` →
deterministic mapping table keyed by `rule_id` prefix / CWE ID
(versioned in code, each entry: root-cause fix + verification step,
reviewed like code) → explicit "not yet assessed". The mapping
table starts with the classes Phase 5 adapters actually emit
(hardcoded secrets, semgrep rule families, missing headers/TLS
observations from httpx/nuclei templates) and grows by reviewed
addition, not by model generation. Narrative may rephrase
remediation for audience but the validator checks that no new
imperative steps appear that are absent from the model text
(§7.3, best-effort lexical check, disclosed as such).

### 6.5 Citations (FR-SEC-6, citation-handling depth)

Findings already carry `references` (URIs) and `cwe_ids` in
`finding/v1`. Phase 8 adds: operator attach command
(`findings cite <id> --url … --title … [--cve CVE-…]
[--affected "<2.4.49"]`), deterministic version matching when the
asset carries a version (semver-ish compare in Rust, unit-tested;
non-parseable versions → "match not determined", never guessed),
and rendering of citations verbatim from stored records. URLs are
validated as URIs at attach time and rendered as text (Markdown:
angle-bracket autolink only for `https://` references the operator
attached; finding-supplied references stay code-spanned text).
No fetching, no existence claims: the report cites what the
operator recorded, labeled as such.

### 6.6 Timeline

Session/project reports include a deterministic timeline from task
summaries and finding first/last-seen: session start/end, tasks
with outcomes, tools run, findings first observed, status changes
(from audit events). No transcript prose; titles and outcomes only.

---

## 7. Deterministic core vs LLM narrative; workflow templates

### 7.1 The split

```mermaid
flowchart LR
    DB[(SQLite findings / sessions / usage / audit)] --> M[Report model assembly<br/>Rust: filter, redact, sort, validate]
    M --> R[Renderers<br/>md / json / html / csv / sarif]
    M -. "opt-in --narrative" .-> N[Narrative call<br/>reporting budget, compact model JSON]
    N --> V{Grounding validator<br/>Rust, deterministic}
    V -- pass --> R
    V -- reject --> D[Deterministic report<br/>+ rejection disclosed]
    R --> G{Redaction gate<br/>SEC-6/7}
    G -- clean --> F[Atomic write 0600<br/>+ report_exported audit event]
    G -- pattern remains --> B[Blocked exit 3<br/>unless explicit override]
```

Everything left of the narrative call and everything after it is
Rust. The model never sees raw evidence, transcripts, memory, or
scope contents — only the compact report model (further reduced:
finding titles/severities/assets/status/evidence IDs and summary
counts for executive narrative; full finding text only for
per-finding polish of findings the operator selected).

### 7.2 Narrative modes

- `--narrative executive`: one call, executive-summary section
  only. Standard tier default.
- `--narrative polish`: per-finding impact/remediation rephrase,
  batched by token estimate, cheap tier default; finding fields in
  the model are replaced only in the rendered document — the store
  is never rewritten by narrative.
- `--narrative both`: executive then polish, budget shared.
- Context: system + security + reporting-policy segments only
  (Phase 3 selection), plus the compact model. No tool schemas, no
  scope-policy, no skills unless operator pins `--skill`.
- Pre-flight: estimated input/output tokens and budget remaining
  printed before the call; `--yes` skips confirmation in scripts;
  non-interactive without `--yes` fails closed (exit 2) rather
  than spending silently.

### 7.3 Grounding validator (deterministic)

Narrative output is rejected (whole-section, not silently edited)
if any check fails:

1. Every `find_…`/`ev_…` ID mentioned exists in the model.
2. Every severity word attached to a finding matches the model;
   every CVSS-like number equals a model score.
3. No asset/host/URL token appears that is not in the model
   (allowlist comparison over extracted host-like tokens).
4. Material claims carry citations: executive narrative must cite
   at least one finding ID per paragraph that names a finding
   class; uncited superlatives ("critical exposure across…") fail.
5. No secret pattern, no instruction-like content addressed to the
   reader ("ignore previous…", "run this command") — narrative is
   data in the document, escaped like finding text.
6. Length cap per section; overflow truncates with disclosure or
   rejects under `--strict`.

Honest scope: this validator catches invented identifiers,
numbers, and assets — the hallucination classes that make reports
dangerous. It cannot prove every sentence true; that is why the
deterministic text remains available, the diff sidecar is always
written (D8-8), and narrative sections are labeled
*"AI-drafted summary, grounded in findings above; verify before
submission"* in-document. PRD §22's risk line — "LLM polish
constrained and diff-visible" — is implemented literally.

### 7.4 Token cost discipline

Reporting budget phase already exists (default 8,000). Narrative
input is the compact model, so cost scales with finding count, not
engagement size; §12 sets the measured targets. Cache: narrative
results are **not** cached across model changes (report ID changes
→ new narrative); identical model + identical flags may reuse a
stored narrative only with `--narrative-cache`, age disclosed —
default off, because stale prose over fresh data is a grounding
hazard.

### 7.5 Workflow templates (advanced workflows, deterministic)

Named sequences over existing guided commands, defined in code
(and listable via `rustysec workflow list`), e.g.:

- `recon-report`: subfinder → httpx → nuclei (guided, decision
  0007 hand-off) → `report --type project`
- `audit-report`: gitleaks + semgrep pinned audit → findings
  review pause → `report --type audit`
- `bounty-single`: validate one finding (status workflow) →
  `report --type bug-bounty --finding <id>`

Rules: template expands to a printed plan before running; each
step keeps its own policy gate/approvals/budget phase (planning /
analysis / validation / reporting attribution per step); a step
failure stops the workflow with state preserved and resumable via
session; no step is model-chosen; templates cannot widen scope,
raise budgets, or pre-approve classes beyond flags the operator
passed to the workflow command itself. Operator-defined templates
(TOML list of step names + flags) are evaluated in Step 8.7 and
ship only if they can be validated as strictly as built-ins —
otherwise deferred with rationale in decision 0009.

---

## 8. Redaction and report safety

### 8.1 Redaction pipeline

Assembly-time redaction of every text field (titles, assets,
reproduction, impact, remediation, notes, operator fields,
narrative output) using the existing deterministic redactor, then
the D8-12 gate on the final rendered bytes: secret pattern still
matching → blocked (exit 3) with the pattern class named (never
the matched value), unless `--allow-redaction-warning` (audit-
logged, warning printed, report header carries a visible
redaction-warning notice). Redaction failures are bugs with tests
(SEC-6): the corpus includes secrets split across fields, in URLs,
in filenames/assets, in operator title/author fields, and in
narrative output.

### 8.2 Injection and format escaping

Finding text is untrusted (tool output, target banners, operator
paste). Per format: Markdown metacharacter escaping + fence-length
discipline; HTML entity escaping + no-JS/no-external-asset
construction + CSP meta; CSV formula-injection prefixing; JSON via
serde (no hand-built strings); SARIF via serde. A finding titled
`</title><script>…` or `=cmd|…` or `[click](javascript:…)` must
render inert in every format — golden fixtures assert exactly
this (§11).

### 8.3 Sensitive-data handling

Reports contain target data by design (`contains_target_data:
true` in JSON, header notice in human formats). Sharing warning
printed on every export: review before sharing; unverified appendix
and evidence excerpts called out when present. No telemetry, no
upload path. Evidence excerpts (D8-7) re-redacted at render and
capped; dangling evidence links disclosed, never silently dropped
(Phase 6 discipline).

### 8.4 Audit and file safety

`report_exported` audit event per D8-14 (hash-chained with the
rest of the log, Phase 6). Atomic write, `0600`, no-overwrite
default (D8-13). Report generation itself is read-only against
storage except the audit event and optional narrative usage
records; it never mutates findings (status `reported` transitions
remain an explicit operator action via `findings status`, with
`report --mark-reported` as an explicit opt-in that audit-logs
each transition).

---

## 9. CLI specification

New top-level command `report` (FR-CLI-1 list extended; help and
exit codes per §19). All forms offline unless `--narrative`.

```text
rustysec report [--type findings|session|project|bug-bounty|audit|executive]
                [--session <id>] [--project <id|label>] [--finding <id>]
                [--format md|json|html|csv|sarif] [--out <path>|--out -]
                [--severity-min info|low|medium|high|critical]
                [--status <s>[,<s>…]] [--since <date>] [--limit <n>]
                [--include-false-positives] [--evidence-excerpts]
                [--audit-appendix] [--strict] [--force]
                [--title <t>] [--author <a>] [--template <file>]
                [--narrative executive|polish|both] [--tier cheap|standard|strong]
                [--skill <name>] [--yes] [--narrative-required]
                [--allow-redaction-warning] [--mark-reported] [--json]

rustysec report check [--type …] [same filters]   # completeness only, no write
rustysec findings cvss <id> --vector CVSS:3.1/…    # Rust computes score
rustysec findings cite <id> --url <uri> [--title <t>] [--cve <id>]
                            [--affected <range>]
rustysec workflow list
rustysec workflow run <name> [--scope <file>] [step flags…] [--yes]
```

Behavior rules:

- Defaults: `--type findings`, `--format md`, output to stdout if
  `--out` absent *only* when stdout is not a TTY or `--out -` is
  explicit; interactive default writes
  `./rustysec-report-<type>-<date>.md` and prints the path — a
  report scrolled past in a terminal is a report lost. (Final
  default confirmed in Step 8.5 CLI tests; either way it is
  printed, never silent.)
- `--json` prints machine-readable generation metadata (report ID,
  path, counts, completeness warnings, narrative usage) — or the
  full `report/v1` model when `--format json --out -`.
- Exit codes: `0` report written (warnings allowed); `2`
  usage/config/template error; `3` redaction gate / completeness
  error / policy block; `4` narrative budget exhausted with
  `--narrative-required`; `5` provider error with
  `--narrative-required` (otherwise deterministic fallback, exit 0
  with disclosure); `1` other I/O errors. No exit path writes a
  partial report file.
- `report check` runs assembly + completeness + redaction gate
  without writing — the pre-submission gate for scripts/CI.
- Config: `[reporting]` section (default format/type, author,
  template path, narrative tier) under existing precedence
  (CLI > env > project > user > defaults); `config show` masks as
  usual; no secrets in reporting config by construction.

---

## 10. Architecture

### 10.1 New crate `rustysec-report`

Per PRD §28's reserved layout. Dependency direction:
`cli → report → (core, storage, token)`; narrative calls go
through existing provider/agent seams from the CLI layer so the
report crate itself stays provider-free and fully unit-testable
offline. Modules: `model` (assembly + completeness), `render_md`,
`render_html`, `render_csv`, `render_sarif`, `escape`,
`cvss`, `remediation` (mapping table), `template` (placeholder
engine), `narrative` (compact-model projection + grounding
validator; no provider types), `workflow` (template definitions
+ expansion validation).

### 10.2 Storage touches (minimal)

No migration expected: findings/sessions/usage/audit queries exist;
report assembly adds read queries (findings by filter with
provenance joins, usage aggregation by session/project/period,
audit summary counts) in `rustysec-storage`. Citations reuse
`finding/v1.references`/`cwe_ids` inside `detail_json`; CVSS
columns exist. If Step 8.1 finds a query that needs an index, it
lands as migration 0005 with the usual migration tests — flagged
in decision 0009, not smuggled in.

### 10.3 Template engine safety (D8-4)

Placeholder-only substitution over the report model: scalar fields
and one level of findings iteration. No expressions, conditionals
beyond section presence, includes, or environment access — the
engine is ~200 lines of Rust with fuzz-ish tests, not a template
language dependency (which would be a code-execution surface in a
security tool). Unknown placeholder, unclosed block, or template
over size cap → exit 2 with line number. Substituted values are
redacted/escaped exactly as in built-in templates; a template
cannot suppress the unverified marking, redaction notice, or
scope-attestation wording — those are injected by the renderer
around template output (header/footer owned by Rust).

### 10.4 What does not change

Agent loop, policy gate, guided execution, skills engine, budget
enforcement, findings status workflow. Narrative is a single
bounded provider call path reusing retries/usage accounting;
workflow templates sequence existing commands. Phase 8 is additive
surface, which is why zero new dependencies (D8-15) is realistic.

---

## 11. Testing and acceptance mapping

### 11.1 Test plan

- **Golden reports**: fixture engagement (planted-secret repo +
  lab scan findings + one unverified + one rejected FP + usage
  records) rendered in every format × every type; byte-compared
  goldens with generated-at normalized. Example reports from
  fixture engagements are also a PRD deliverable — goldens double
  as the shipped examples under `docs/examples/`.
- **Completeness validator**: confirmed-without-evidence blocks;
  severity/CVSS mismatch warns; missing remediation warns;
  `--strict` promotion; `report check` exit codes.
- **Redaction corpus**: secrets in every text field, split across
  fields, in assets/URLs/operator fields/narrative; gate blocks,
  override audit-logs and marks the document (AC-13).
- **Injection/escaping fixtures**: hostile titles/assets/
  reproduction (`<script>`, Markdown links/images, CSV formulas,
  fence breakouts, bidi/control characters) inert in md/html/csv;
  JSON/SARIF structural validity.
- **CVSS calculator**: FIRST 3.1 reference vectors incl. edge
  cases (scope change, no impact, rounding); stored pair mismatch
  detection.
- **Narrative grounding** (mock provider): invented ID/asset/
  severity rejected; uncited claims rejected; valid narrative
  accepted + diff sidecar written; budget exhaustion and provider
  error fall back deterministically; usage attributed to reporting
  phase; zero narrative calls without `--narrative`.
- **Scale/caps**: 5,000-finding fixture renders within time/memory
  bounds, truncation at cap disclosed; excerpt caps enforced.
- **CLI**: help snapshots, exit-code matrix, `--json` shapes,
  no-overwrite/atomic-write/0600 assertions, offline operation
  without API key (AC-15), workflow plan expansion + step-failure
  stop (fake tools, mock provider).
- **Determinism**: same fixture DB → byte-identical Markdown/JSON
  across runs (modulo generated-at); report ID stable.

### 11.2 Acceptance mapping

| Criterion | Phase 8 evidence |
|---|---|
| PRD §22 P8: no finding without evidence/unverified marking | Completeness validator + appendix rules, golden + unit tests |
| PRD §22 P8: reports pass completeness checks | `report check`, validator test matrix |
| PRD §22 P8: costs per workflow visible | Usage section + workflow per-phase attribution tests |
| AC-16 findings export Markdown w/ evidence refs, unverified marked | Superseded and strengthened by `report` goldens; Phase 6 export tests keep passing |
| AC-13 secrets never unredacted in exports | Redaction corpus + blocking gate tests |
| AC-15 offline commands, exit codes | CLI tests without key/network |
| AC-14 benchmark repeatable | §12 reporting scenario in mock benchmark |
| FR-SEC-5 report generation | All report types × formats goldens |
| FR-SEC-6 citations | Cite command + version-match + rendering tests (fetch explicitly out, D8-1) |
| SEC-7 export warns on remaining patterns | Strengthened to block-by-default (D8-12), override audited |
| SEC-8 audit exports | `report_exported` event assertions incl. hash chain verify |

Later-phase acceptance is expanded here into testable criteria per
PRD §25's instruction; anything not testable above is not claimed.

---

## 12. Token economics and benchmark

Deterministic reporting costs **0 tokens / 0 API calls** — the
strongest form of the product thesis, and the default. Narrative
is the only spend, bounded by the reporting budget (8,000 default)
and measured, not asserted:

- Mock benchmark gains a reporting scenario (PRD §24.1 task 4):
  fixture findings → (a) deterministic report, (b) narrative
  executive, (c) narrative polish; metrics: input/output tokens,
  calls, grounding-validator pass/reject on scripted mock outputs
  (including an adversarial mock that invents a finding — must be
  rejected), rubric completeness of sections.
- Targets (hypotheses until measured): executive narrative input
  ≤1,500 est. tokens for ≤50 findings (compact projection);
  polish ≤250 est. tokens/finding batched; deterministic render
  of 500 findings <1s and <50 MB RSS on VM-class hardware.
- Live narrative measurement only with a fresh key via env on
  fixture data; recorded in `docs/benchmark/` labeled live.
  The §24.3 hypothesis remains unproven live regardless of
  Phase 8 mock numbers.

---

## 13. Work breakdown

Estimates are relative (S/M/L per AGENTS.md phase discipline), each
step tests-green and separately committable.

| Step | Work | Size |
|---|---|---|
| 8.1 | `rustysec-report` crate skeleton; `report/v1` model + schema; assembly queries; completeness validator; sorting/caps | M |
| 8.2 | Markdown + JSON renderers; escaping module; redaction gate; golden fixture engagement + example reports | M |
| 8.3 | CVSS 3.1 calculator; `findings cvss`/`cite` commands; remediation mapping table v1; citation rendering + version match | M |
| 8.4 | HTML, CSV, SARIF renderers; injection/escaping corpus across formats | M |
| 8.5 | `report` CLI (types/filters/formats/check), config `[reporting]`, audit event, file safety, exit codes | M |
| 8.6 | Narrative: compact projection, provider call via CLI seam, grounding validator, diff sidecar, budget attribution, mock tests | M |
| 8.7 | Workflow templates (built-ins; operator templates evaluated), plan expansion, per-phase attribution | S–M |
| 8.8 | Operator templates (placeholder engine), benchmark reporting scenario, docs (`docs/reporting.md`, decision 0009, README, live-smoke procedure), cargo-audit + full gates | M |

Dependencies: 8.1 → 8.2 → 8.5 is the critical path; 8.3/8.4
parallelizable after 8.1; 8.6 after 8.2; 8.7 after 8.5; 8.8 last.
No step requires network, real tools, or an API key to test.

---

## 14. Risks and mitigations

| Risk | Mitigation in this plan |
|---|---|
| Hallucinated narrative content reaches a submission | Deterministic default; grounding validator; diff sidecar; in-document AI-drafted label; rejection falls back safely (§7.3) |
| Secret leakage via report (the artifact that leaves) | Assembly redaction + blocking gate + override auditing + corpus tests (D8-12, AC-13) |
| Hostile finding text executes/renders actively | Per-format escaping, no-JS HTML, CSV formula defense, injection goldens (§8.2) |
| Template engine becomes code execution / data exfiltration | Placeholder-only, no env/file access, Rust-owned header/footer, size caps (§10.3) |
| Report bloat / unusable at scale | Caps with disclosed truncation, summary-first structure, scale fixture (§11.1) |
| SARIF/HTML format drift | Structural tests, versioned model, goldens; formats are renderers, model is contract |
| Workflow templates widen autonomy by stealth | Deterministic expansion printed first; per-step gates unchanged; no model-chosen steps (§7.5) |
| Scope creep into PDF/TUI/fetching | Explicit non-goals (§1.3) with evaluated deferrals (D8-1/D8-3) |
| Narrative cost creep | Reporting budget phase, pre-flight estimate, compact projection, measured targets (§12) |

---

## 15. Definition of done

- [ ] All §13 steps implemented; only Phase 8 scope (no Phase 7
      authoring, no Phase 9 TUI, no PDF/fetch/submission features).
- [ ] Requirement IDs (FR-SEC-3…6, FR-CLI-1, SEC-6/7/8) referenced
      in commits/tests; §11.2 acceptance demonstrated by tests.
- [ ] Security invariants intact: redaction gate, escaping corpus,
      grounding validator, export auditing — each with regression
      tests; no raw-evidence or secret path into any format.
- [ ] Token impact measured: deterministic = 0 calls asserted;
      narrative cost in mock benchmark; live numbers only if a
      fresh-key run actually happened, labeled as such.
- [ ] fmt, clippy `-D warnings`, full test suite (baseline 189),
      release build, cargo-audit clean; binary size/RSS noted.
- [ ] Docs: `docs/reporting.md`, example reports from fixtures,
      decision 0009 (defaults as approved + deviations), README,
      config example `[reporting]`, live-smoke procedure.
- [ ] Zero new dependencies, or each justified per AGENTS.md with
      cargo-audit re-run; `Cargo.lock` consistent.
- [ ] No secrets/real targets in fixtures, goldens, or examples
      (fictional targets, synthetic secrets only).

---

## Appendix A — Markdown report skeleton (audit type)

```markdown
# <title> — Security Audit Report
<engagement, author, date, report ID, generator mode>
> Scope attestation states configured-scope status only; it is not
> a claim of legal authorization. Contains target data — review
> before sharing.

## Executive summary
<deterministic counts/top findings, or labeled AI-drafted narrative>

## Scope and methodology
<scope label+hash, mode, tools+versions, sessions, period, limits>

## Findings summary
<severity × status table>

## Findings
### [HIGH] <title> — `find_…`
- Asset / Status / Confidence / CVSS / Scope attestation
- Reproduction / Impact / Remediation / Evidence `ev_…` / References

## Appendix: unverified findings (UNVERIFIED)
## Limitations
## Token and cost usage
```

## Appendix B — Completeness checklist (validator rules)

Errors: confirmed status without evidence IDs; secret pattern
after redaction; invalid CVSS vector; finding missing
title/asset/severity; report type `bug-bounty` containing
non-validated findings in body.
Warnings: missing remediation or severity rationale; CVSS/severity
band mismatch; stale cache evidence (>24h active / >7d passive —
final thresholds Step 8.1); dangling evidence links; truncated
finding list; unverified appendix non-empty; narrative rejected;
tools unavailable during covered sessions; no usage records for
covered sessions.

## Appendix C — Open questions for Rizky (non-blocking)

1. Default interactive output: file in cwd (recommended, §9) vs
   stdout always?
2. Bug-bounty format: generic submission blocks (recommended) vs
   a specific platform's field layout (HackerOne/Bugcrowd)? Generic
   keeps platform churn out of the codebase.
3. Narrative default tier for executive summary: standard
   (recommended) vs cheap-only to protect budget?
4. Operator workflow templates in Phase 8, or built-ins only with
   operator templates deferred (Step 8.7 evaluation decides on
   validation strictness either way)?
