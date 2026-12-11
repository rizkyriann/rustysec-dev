# Reporting (Phase 8 + Wave D knowledge + Phase 11 Wave F synthesis)

Deterministic-first reports from the findings store (FR-SEC-4/5/6).
The default path is **offline with zero LLM calls** (D8-2). Phase 7
skill authoring is skipped by the project owner; reporting depends
on no authored skills.

```sh
rustysec report                              # findings, Markdown (file on TTY, stdout otherwise)
rustysec report --type audit --out audit.md
rustysec report --type bug-bounty --finding find_... --out submission.md
rustysec report --type executive --format html --out exec.html   # print-ready = PDF path
rustysec report --format json|sarif|csv --out -
rustysec report check                        # completeness + redaction gate, writes nothing
rustysec report --session sess_... --type session
rustysec report --project proj_... --severity-min high --since 2026-12-01
rustysec findings cvss find_... --vector CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
rustysec findings cite find_... --url https://… --cve CVE-2026-0001 --affected "<2.4.50"
rustysec workflow list
rustysec workflow run bounty-single --finding find_... --yes --out submission.md
```

## Model and types

One typed `report/v1` model (`schemas/report.schema.json`) is
assembled deterministically in Rust (`crates/rustysec-report`) and
consumed by every renderer. Findings embed as exact `finding/v1`
objects; provenance/evidence metadata sit beside them. Sorting is
deterministic (severity, CVSS, first-seen, ID); re-running on
unchanged data yields byte-identical Markdown except generated-at.

Types: `findings`, `session`, `project`, `bug-bounty` (per-finding
submission blocks, no internal usage), `audit` (full document),
`executive` (counts + top findings only).

Inclusion (D8-5): validated/reported/resolved in the body;
candidate/unverified only in a marked UNVERIFIED appendix;
rejected false positives summarized, detailed only with
`--include-false-positives`. `--status` overrides explicitly.
Caps default to 500 findings with truncation disclosed (`--limit`).

## Formats

Markdown (primary), JSON (`report/v1`), self-contained HTML (no
JavaScript, no external assets, CSP meta, print stylesheet — the
PDF path; in-process PDF deferred, D8-3), CSV (RFC 4180 +
formula-injection defense), SARIF 2.1.0 (code findings; non-code
excluded with disclosed count).

## Safety

- Assembly redacts every text field; the **redaction gate blocks
  export** (exit 3) if a secret pattern survives, unless
  `--allow-redaction-warning` (audit-logged) — D8-12, SEC-6/7.
- Finding text is untrusted: Markdown/HTML escaping, CSV formula
  prefixing, URLs rendered as text.
- Evidence IDs/metadata only by default; redacted excerpts only
  via `--evidence-excerpts` (capped, re-redacted). Raw evidence is
  never embedded. Scope contents never appear (label + hash).
- Atomic writes, mode `0600`, no overwrite without `--force`.
- Every generation writes a hash-chained `report_exported` audit
  event (format/type/count/content SHA-256/narrative usage; no
  report content).
- Completeness validator: confirmed-without-evidence, invalid
  CVSS, and surviving secrets block; missing remediation/rationale,
  dangling evidence, stale cache, and truncation warn (`--strict`
  promotes warnings to errors). `report check` is the CI gate.

## Narrative (opt-in)

`--narrative executive|polish|both` spends from the reporting
budget phase (default 8,000 tokens) with a pre-flight estimate and
confirmation (`--yes` for scripts; non-interactive fails closed).
Input is only the compact report model. Output must cite
finding/evidence IDs; a deterministic grounding validator rejects
invented IDs, assets, severities, and CVSS numbers — rejection
falls back to the deterministic report with disclosure. Accepted
narrative is labeled AI-drafted and a diff sidecar
(`<report>.narrative.diff`) is always written. `--skill <name>`
pins one of your own skills as narrative context (data, not
policy). Usage is recorded under the reporting phase.

## CVSS, remediation, citations

CVSS 3.1 base scores are computed deterministically in Rust
(`findings cvss`); stored pairs are validated and the vector is
authoritative. Remediation resolves finding field → deterministic
rule/CWE mapping → explicit "not yet assessed". Citations are
operator-recorded (`findings cite`), rendered verbatim, with
deterministic version matching against the asset version — never
fetched, never existence-claimed (live advisory fetching deferred,
D8-1).

## Templates and workflows

Operator Markdown templates (`--template`, `[reporting]
template_path`) support placeholder substitution only
(`{{title}}`, `{{#findings}}…{{/findings}}`); unknown placeholders
error with line numbers; Rust-owned header/footer carry the scope
notice and UNVERIFIED appendix a template cannot suppress.

Workflow templates (`recon-report`, `audit-report`,
`bounty-single`, plus Wave D `recon-full`, `web-authenticated`
(requires `--auth <profile>`), and `validate-findings`) are
deterministic sequences over guided tools + report; the plan
prints before running, each step keeps its own policy
gate/approvals/budget phase, and a step failure stops with state
preserved. Operator-defined templates are deferred
(decision 0009).

## Knowledge layer (Wave D)

Every report embeds deterministic Rust knowledge beside the exact
`finding/v1` objects: per-finding CWE/CVE mapping (explicit CWE,
validation class, nuclei tags, trivy CVE/package/installed/fixed,
dalfox, rule/title keywords; mapping source disclosed), CVSS
vector hints (labeled hints, never scores), remediation pointers,
and freshness notes. CVE/version data is operator-local only
(trivy offline DB age probed from metadata and disclosed; nuclei
templates; operator citations) — no live CVE fetch. Reports also
carry capped prioritized next steps (severity/status/seen-count/
regression/CVSS/exposure/explicit-memory scoring with reasons;
labeled deterministic, not model-ranked) and methodology
coverage gaps (phases not covered, missing adapters, unverified
areas, no-adapter classes). Markdown/HTML render both sections;
JSON carries `prioritization`/`coverage`/`knowledge_notes`;
CSV adds CWE/CVE/package/fixed columns; SARIF adds CWE/CVE
properties and includes trivy code findings. The same data is
available offline via `rustysec findings prioritize|coverage`.

## Engagement synthesis (Phase 11 Wave F)

`report --engagement <name|id>` filters findings to that
engagement and embeds deterministic synthesis: coverage-ledger
summary (tested/applicable per class), proof/retest summary,
attack chains with per-link proof state (validated only with
proof per finding link, DH-18), and prioritized intents with
disclosed score components. Markdown/HTML render the section;
JSON carries `synthesis`; CSV/SARIF stay finding-row formats.
Bug-bounty reports keep validated chains + proof counts only —
coverage matrix and intent queue are internal and stripped.
Narrative grounding rejects invented chain ids. See
`docs/synthesis.md`.

## Config

```toml
[reporting]
format = "markdown"
default_type = "findings"
include_unverified = true
warn_on_redaction_patterns = true
narrative_tier = "standard"
# author = "Your Name"
# template_path = "~/my-report-template.md"
```

Example reports from fixture data: `docs/examples/`.
Live verification procedure: `docs/live-smoke-phase-8.md`
(fresh key via env only for the narrative part).
