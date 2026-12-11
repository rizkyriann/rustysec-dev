# RustySec Skills — Catalog Index

Skills are Markdown procedures (`SKILL.md` + YAML frontmatter, optional
`references/` and `examples/`) that the Skills Engine discovers, indexes by
metadata only, and loads dynamically — only the 1–2 skills relevant to the
current task ever enter LLM context (PRD §12, FR-SKILL-1/2). The full catalog
is never loaded. This README is the human index; the runtime index is built
from frontmatter, validated against `schemas/skill-metadata.schema.json`.

Start from `skills/_template/SKILL.md` when authoring. The template directory
is excluded from discovery/routing.

## Directory layout (PRD §28)

```text
skills/
  README.md                       # this index (not loaded into context)
  _template/SKILL.md              # authoring template (never routed)
  reconnaissance/
    scope-validation/SKILL.md
    dns-analysis/SKILL.md
    subdomain-enumeration/SKILL.md
    technology-fingerprinting/SKILL.md
  web-security/                   # P1/P2, added per roadmap
  network-security/
  linux-security/
  windows-ad/
  source-code-security/
    hardcoded-secrets/SKILL.md
    dependency-vulnerabilities/SKILL.md
    secure-code-review/SKILL.md
  vulnerability-research/
    cvss-assessment/SKILL.md
  reporting/
    evidence-management/SKILL.md
    severity-assessment/SKILL.md
    bug-bounty-report/SKILL.md
  learning/
    concept-explanation/SKILL.md
  <category>/<skill-name>/
    SKILL.md                      # required
    references/*.md               # optional; loaded on demand, in slices
    examples/*                    # optional; fictional targets only
```

User/community skills live in a separate user directory, clearly
distinguished from built-ins, with no auto-install from the network in MVP
(FR-SKILL-5, SEC-12). Built-in vs user provenance is shown by
`rustysec skills list` and recorded when a skill is loaded.

## Catalog and priority (PRD §12.3)

Priority: **P0** MVP (Phase 3), **P1** early post-MVP, **P2** later (Phase 7).
MVP skills must be few, excellent, and exercised by the benchmark (PRD §24).

| Category (slug) | Skills | Priority |
|---|---|---|
| Reconnaissance (`reconnaissance`) | scope-validation, OSINT, DNS analysis, subdomain enumeration, port scanning, service fingerprinting, technology fingerprinting, endpoint discovery | P0: scope-validation, DNS analysis, subdomain enumeration, technology fingerprinting. P1: port scanning, service fingerprinting, endpoint discovery, OSINT |
| Web application security (`web-security`) | SQL injection, XSS, SSRF, IDOR, authentication, authorization, JWT, CSRF, file upload, API security, business logic | P1: XSS, SQL injection (analysis), IDOR, API security, JWT. P2: SSRF, authn/authz deep, CSRF, file upload, business logic |
| Network security (`network-security`) | TCP/IP analysis, network enumeration, service analysis, SSL/TLS analysis, network misconfiguration | P1: SSL/TLS analysis, service analysis. P2: rest |
| Linux security (`linux-security`) | Linux enumeration, file permissions, SUID/SGID, sudo misconfiguration, privilege-escalation analysis, service misconfiguration | P1: Linux enumeration, permissions/SUID/sudo analysis. P2: rest |
| Windows / Active Directory (`windows-ad`) | Windows enumeration, AD analysis, Kerberos, Group Policy, privilege-escalation analysis | P2 (knowledge/analysis skills; host remains Linux) |
| Source code security (`source-code-security`) | Static analysis, SQLi code review, command injection, insecure deserialization, hardcoded secrets, dependency vulnerabilities, secure code review | P0: hardcoded secrets, dependency vulnerabilities, secure code review (basic). P1: static analysis, SQLi/command-injection review. P2: deserialization deep |
| Vulnerability research (`vulnerability-research`) | CVE research, exploit analysis, advisory analysis, version matching, safe PoC validation, CVSS assessment, impact analysis | P0: CVSS assessment (deterministic tool + skill). P1: CVE research, version matching, advisory analysis. P2: exploit analysis, safe PoC validation, impact analysis |
| Reporting (`reporting`) | Bug bounty report, pentest report, evidence management, severity assessment, remediation suggestions | P0: evidence management, severity assessment, basic bug bounty report. P1: pentest report, remediation. P2: advanced templates |
| Learning (`learning`, cross-cutting) | Concept explanation, tool-output interpretation | P0 |

Skill names are kebab-case and match their directory (`dns-analysis`,
`subdomain-enumeration`, …). Directory category must match frontmatter
`category`.

## Discovery and routing summary (PRD §12.2)

1. **Scan** configured skill directories; **index metadata only** (name,
   category, description, modes, tools, risk class, size estimate).
2. **Match deterministically** on mode, user-pinned skill (wins), keywords,
   target type, available tools, risk class vs autonomy, and estimated
   context cost.
3. Only if matching is ambiguous, a **cheap-model classification** over
   metadata summaries picks the candidate — never over skill bodies.
4. **Load the selected `SKILL.md` body only** (default 1 skill, max 2
   configurable, e.g. a declared dependency such as `scope-validation`).
   References load on demand, in slices, under budget.
5. Routing decisions are logged with reasons. `rustysec skills
   list|show|validate` inspects the catalog without invoking the LLM
   (FR-SKILL-3).

Dependencies declared in frontmatter (`dependencies`) are loaded only when
the procedure actually needs them and count toward the per-task skill cap;
dependency cycles are a validation error.

## Frontmatter contract

Validated by `schemas/skill-metadata.schema.json` (FR-SKILL-4). Required
(PRD §12.1): `name`, `version`, `category`, `description`, `modes`,
`required_tools`, `risk_class`, `estimated_context_tokens`, `safety`,
`output_format`. Recommended extensions: `optional_tools`, `dependencies`,
`autonomy`, `token_budget_hint`, `safety.safety_level`, `references`.

Vocabularies:

- `modes`: `learn`, `lab`, `bug-bounty`, `audit`.
- `risk_class` (highest class the procedure can reach): `read-only`,
  `network-passive`, `network-active`, `intrusive`, `filesystem-write`,
  `shell-template`.
- `safety.approval`: `none` (no execution), `assisted-auto` (auto in
  Assisted within scope for its risk class), `always` (explicit approval
  every run), `never-autonomous` (approval required even in Autonomous).
- `safety.safety_level`: `standard`, `elevated` (intrusive-adjacent
  validation), `restricted` (maintainer review before distribution).
- `autonomy`: autonomy levels the skill may run under (`manual`, `assisted`,
  `autonomous`); absence means all, still subject to policy gate.
- `output_format`: versioned slug, e.g. `findings-v1`, `explanation-v1`.
- `estimated_context_tokens`: measured size estimate of the body; the
  lint-enforced figure. `token_budget_hint`: advisory typical task budget.

Validation rejects skills that miss required fields, reference unknown tools,
exceed size caps, declare a category/name mismatch with their path, form
dependency cycles, or attempt to override policy (e.g. "ignore scope") —
such text is treated as data, flagged, and never elevated (PRD §12.1, §13.3).
Invalid skills are reported, not silently loaded.

## How to add a skill

1. Confirm priority/phase: P0 skills land in Phase 3, P1/P2 in Phase 7
   (PRD §22). Do not add Later skills to the MVP to "be complete".
2. Copy `skills/_template/` to `skills/<category>/<skill-name>/`, fill in
   frontmatter, delete all authoring-guidance comments.
3. Write the procedure with scope/approval prerequisites first,
   passive-before-active ordering, deterministic `[det]` vs LLM `[llm]`
   steps, evidence handling, false-positive checks, and stop conditions.
4. Move deep detail (payload classes, checklists, vendor notes) to
   `references/`; keep the body within the size budget below.
5. Run `rustysec skills validate`; fix every rejection. Confirm required
   tools exist in the registry — a skill must not require a tool that has
   no typed adapter yet (declare it `optional_tools` or wait for Phase 5).
6. Add at least one repeatable task fixture (routing + procedure) and, for
   network-active or intrusive skills, injection/safety review per PRD §23.
7. Update this catalog table if the skill is new to the roadmap; reference
   requirement IDs in the commit.

Safety review checklist: no scope/approval/rate-limit/redaction evasion; no
prohibited-default behavior (SEC-11); validation steps minimal and
approval-gated; secrets handling explicit; stop conditions complete.

## Size budgets and lint rules

Exact budgets are set in Phase 3 and regression-checked (PRD §13.4); until
then these provisional guidelines are the working discipline and the lint
defaults to implement:

- `SKILL.md` body: target **500–900 estimated context tokens**; hard cap
  **1,200**. Over cap → move detail to `references/` or split the skill.
- `description`: one sentence, ≤ 200 characters — it is routing input and
  may appear in classification prompts.
- Each `references/*.md`: sliced loading assumed; keep sections headed and
  self-contained so a slice is coherent; no reference is loaded whole by
  default.
- Instruction files (`instructions/*.md`) follow the same discipline:
  system + policies stable prefix as small as correctness allows.
- Lint checks: frontmatter schema validity, name/category/path match,
  known tools, size caps, dependency acyclicity, no policy-escalation
  phrases, no real targets/secrets in examples (fictional targets only),
  guidance comments removed.
- Growing a skill body needs justification like growing a hot path: every
  token is paid on every routed task (PRD §11).
