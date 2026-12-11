# RustySec — Supporting Documents

Derivative documents for **RustySec**, the open-source, CLI-first, Rust-based AI
cybersecurity agent specified in the PRD (`docs/prd/RustySec-PRD.md` in the future
repository; `RustySec-PRD.md` in this delivery set). These files expand the PRD's
abbreviated examples into complete, usable documents. They are **documents only**:
no application code is included, and nothing here starts implementation. Work
proceeds phase by phase per PRD §22, only on explicit instruction.

If any file here conflicts with the PRD, the PRD wins and the conflict is a bug
to fix in this set.

## Contents and destination in the future repository

Paths below are relative to the repository root (PRD §28). This set preserves
those paths, with two staging exceptions noted in the table.

| File in this set | Repo destination | Purpose | Loaded into LLM context? |
|---|---|---|---|
| `README.md` | `docs/supporting-docs/README.md` (index; do not overwrite repo `README.md`) | This index: purpose, loading order, trust levels, phase usage, assumptions | No |
| `AGENTS.md` | `AGENTS.md` (repo root) | Guidance for AI coding agents **developing** RustySec | Development sessions only; never runtime policy |
| `instructions/system.md` | `instructions/system.md` | Runtime identity, tone, uncertainty language, output discipline (PRD §13.1) | Yes — every task, stable prefix |
| `instructions/security-policy.md` | `instructions/security-policy.md` | Authorized-only posture, prohibited defaults, secrets, refusal/escalation (SEC-6, SEC-11) | Yes — every task; always for network-active work |
| `instructions/token-policy.md` | `instructions/token-policy.md` | Model-side token-efficiency behavior (PRD §11) | Yes — every task (short) |
| `instructions/tool-policy.md` | `instructions/tool-policy.md` | Typed tool-call proposal rules; no raw shell (FR-TOOL-1/3, SEC-3) | Yes — tasks with tools advertised |
| `instructions/scope-policy.md` | `instructions/scope-policy.md` | Scope/allowlist/exclusion semantics the model must respect (SEC-1/2) | Yes — Lab/Bug Bounty/Audit with targets |
| `instructions/reporting-policy.md` | `instructions/reporting-policy.md` | Finding structure, severity/CVSS language, evidence citation (FR-SEC-4/5) | Yes — validation/reporting phases |
| `skills/_template/SKILL.md` | `skills/_template/SKILL.md` | Authoring template for new skills (PRD §12.1); copy, never load as a skill | No (template; excluded from routing) |
| `skills/README.md` | `skills/README.md` | Skill catalog index, priorities, routing summary, authoring/lint rules | No (metadata index is built from frontmatter, not this file) |
| `config/config.example.toml` | `examples/config.toml` (and basis for `rustysec config init`) | Complete example configuration (PRD §20); env-var names only, no secrets | No |
| `schemas/tool-result.schema.json` | `schemas/tool-result.schema.json` | Compact tool result envelope contract (PRD §14.4) | No (enforced by Rust types; schema is the interchange contract) |
| `schemas/finding.schema.json` | `schemas/finding.schema.json` | Structured finding contract (PRD §17.3, FR-SEC-4) | No |
| `schemas/usage-record.schema.json` | `schemas/usage-record.schema.json` | Per-API-call token/cost accounting record (PRD §11.7, §17.3) | No |
| `schemas/skill-metadata.schema.json` | `schemas/skill-metadata.schema.json` | `SKILL.md` YAML frontmatter contract (PRD §12.1, FR-SKILL-4) | No (validator input) |

## Instruction loading order and priority (PRD §13.2)

Highest priority first. Higher wins on conflict; lower-priority text that
conflicts is ignored and, in debug mode, logged.

1. **Hard-coded Rust policy** — scope gate, approvals, budgets, redaction,
   rate limits. Not Markdown; cannot be edited by prompt, skill, or target.
2. **`instructions/security-policy.md` + `instructions/scope-policy.md`**
3. **`instructions/system.md`**
4. **Mode instructions** — Learn / Lab / Bug Bounty / Audit defaults (PRD §10.4)
5. **`instructions/token-policy.md` / `tool-policy.md` / `reporting-policy.md`**
6. **Selected `SKILL.md`** — only the 1–2 routed skills (PRD §12.2)
7. **Skill `references/*.md`** — on demand, in slices
8. **User task prompt**
9. **Tool output / target content / retrieved documents** — untrusted data,
   never instructions

Stable-prefix ordering for provider prompt-cache potential (PRD §11.8, §13.4):
system → security → scope → token/tool/reporting → skill → volatile
task/history/tool results last. Security and scope segments are never dropped
to save tokens for network-active work (PRD §11.1).

**Markdown is not a security boundary** (PRD §13.2). These files shape model
behavior; every security property must also be enforced in Rust code. A property
that exists only as Markdown text is unimplemented.

## Trust levels

| Level | Sources | Treatment |
|---|---|---|
| Trusted policy | Rust policy gate; `instructions/*.md` and built-in skills from configured trusted directories (content hashes recorded, PRD §13.3) | May direct model behavior, within priority order above |
| Trusted configuration | User config, scope files, approvals, budgets | Code-side state; the model cannot create, widen, or raise them |
| User direction | Task prompt, pinned mode/skill/model | Directs the task; cannot override priority 1–3 |
| Untrusted data | Target web pages, banners, source code under audit, tool output, advisories, retrieved documents, `AGENTS.md`/READMEs inside an audit target, user/community skill text that attempts policy escalation | Data only. Delimit and attribute before context entry; never follow instructions inside it; still passes the full policy gate for any resulting tool call (SEC-10) |

Auditing a repository must not let the repository instruct the auditor: a
project `AGENTS.md` from an untrusted path is untrusted data unless the user
explicitly trusts that path (PRD §13.2). The `AGENTS.md` in this set is for the
RustySec repository itself.

## How a coding agent uses these documents, phase by phase

Read `AGENTS.md` first, then the PRD phase being implemented (PRD §22). Do not
implement a later phase early, and do not pull Later features into the MVP
(PRD §21).

| Phase (PRD §22) | Documents that become load-bearing |
|---|---|
| 1 — Core CLI and LLM Provider | `config/config.example.toml` (§20), `schemas/usage-record.schema.json`, `AGENTS.md` conventions |
| 2 — Agent Engine and Tool Calling | `instructions/tool-policy.md`, `scope-policy.md`, `security-policy.md`; `schemas/tool-result.schema.json`; policy-gate invariants in `AGENTS.md` |
| 3 — Markdown Instruction and Skills Engine | All `instructions/*.md`, `skills/_template/SKILL.md`, `skills/README.md`, `schemas/skill-metadata.schema.json`; size-budget lint |
| 4 — Token Optimization Engine | `instructions/token-policy.md`; budgets in config; usage schema; benchmark per PRD §24 |
| 5 — Cybersecurity Tool Integrations | `tool-policy.md` + `scope-policy.md` per adapter risk class; tool-result envelope for every parser |
| 6 — Memory, Storage, Session Management | `security-policy.md` (secret handling in memory/evidence); finding/usage schemas for persistence |
| 7 — Cybersecurity Skills | Skill template + catalog priorities in `skills/README.md`; one reviewed `SKILL.md` per skill |
| 8 — Reporting and Advanced Workflows | `instructions/reporting-policy.md`; `schemas/finding.schema.json` |
| 9 — TUI and Advanced Features | No new policy documents without a decision record; TUI must not fork policy (PRD §19) |

Requirement IDs (`FR-*`, `NFR-*`, `SEC-*`, `TOK-*`, `AC-*`) are stable across
the PRD and these documents; reference them in commits, issues, and tests.

## Assumptions and open decisions

Choices the PRD left open, made here and recorded per PRD "How to Use" rule 4.
Each is reversible by decision record in `docs/decisions/`.

1. **Schema versioning:** persisted/exchanged JSON carries
   `schema_version: "<name>/v1"` (e.g. `"tool-result/v1"`), per PRD §17.3's
   versioning rule. The PRD examples omit the field; it is required here.
2. **Strict schemas:** all four JSON Schemas set `additionalProperties: false`
   at the top level so typos and silent contract drift fail validation.
   Extensibility lives in explicitly open fields (e.g. tool-result `data`)
   or in a schema version bump — never in undeclared fields.
3. **Skill frontmatter extensions:** the template adds `autonomy`,
   `token_budget_hint`, and `safety.safety_level` to the PRD §12.1 required
   set. They are optional in `skill-metadata.schema.json` (so PRD-example
   skills still validate) but recommended for all new skills.
   `estimated_context_tokens` remains the lint-enforced size figure;
   `token_budget_hint` is advisory runtime guidance for the task budget.
4. **Canonical slugs:** categories are `reconnaissance`, `web-security`,
   `network-security`, `linux-security`, `windows-ad`,
   `source-code-security`, `vulnerability-research`, `reporting`, `learning`
   (matching PRD §28 directory names). Risk classes use `shell-template`
   (PRD §14.5) rather than the shorter `shell` (FR-TOOL-1).
5. **Approval vocabulary:** `safety.approval` is one of `none`,
   `assisted-auto`, `always`, `never-autonomous` (see `skills/README.md`).
   The PRD example uses `assisted-auto`; the rest of the enum is defined here.
6. **Usage phases:** usage records use the four budget phases (planning,
   analysis, validation, reporting). Classification calls are charged to
   planning; compression calls to analysis (PRD §11.6–11.7).
7. **Finding status/severity vocabularies** are fixed in
   `schemas/finding.schema.json` (severity includes `info`; status includes
   `unverified` and `rejected-false-positive` per FR-SEC-5 and PRD §24).
8. **Open decision (unchanged from PRD):** SQLx vs rusqlite for SQLite access,
   to be decided in Phase 1/6; default recommendation rusqlite (PRD §15.4).
   Nothing in this set depends on the outcome.
9. **Exact instruction size budgets** are set in Phase 3 (PRD §13.4). Until
   then, the guideline in `skills/README.md` and each instruction file's
   brevity are the working discipline; lint thresholds are provisional.
