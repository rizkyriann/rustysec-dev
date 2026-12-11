# AGENTS.md — Developing RustySec

Guidance for AI coding agents (Claude Code, OpenCode, Codex, or similar) and
human contributors **developing** RustySec. This file is not runtime policy:
runtime behavior is governed by `instructions/*.md` plus Rust-enforced policy
(PRD §13). Do not confuse the two, and do not copy runtime policy into code
comments as a substitute for enforcement.

## Project summary

RustySec is an open-source, CLI-first, Rust-based AI cybersecurity agent for
**authorized** security work: reconnaissance, web/source-code vulnerability
analysis, CVE research, bug bounty assistance, structured reporting, and
security learning (PRD §1–§2). Its defining constraint is **extreme token
efficiency**: deterministic Rust code parses, filters, aggregates, caches, and
stores evidence locally; the LLM receives only compact, structured,
decision-relevant summaries and is invoked only for judgment deterministic code
cannot do (PRD §11).

- Primary specification: `docs/prd/RustySec-PRD.md`. Supporting documents are
  indexed in `docs/supporting-docs/README.md`.
- Platform: Linux first (Kali/Debian/Ubuntu, headless, low-resource). No GPU,
  no local LLM assumption, no background daemon in MVP (PRD §21, Appendix A).
- Stable Rust only; no nightly features (NFR-MAINT-2).

## Phase discipline

1. Implement **only the requested phase** from the roadmap (PRD §22), in order.
   Do not start a phase whose dependencies are unmet.
2. **MVP vs Later** is normative (PRD §21). Later features (extra providers,
   full tool catalog, TUI, multi-agent, long-term memory/embeddings) must not
   block, bloat, or complicate the MVP — including "small" preparatory code
   with no MVP consumer, beyond the contract-readiness the PRD explicitly
   asks for (e.g. `agent_id` defaulting to `"main"`, PRD §10.5).
3. Each phase ends with: tests passing, docs updated, that phase's acceptance
   criteria demonstrated (PRD §22, §25). A phase is not done because code
   compiles.
4. Where the PRD is ambiguous, record the assumption in `docs/decisions/`
   instead of silently inventing a requirement (PRD "How to Use" rule 4).
5. Token-efficiency targets are hypotheses until measured (PRD §24). Never
   present them as results in code, docs, or commit messages.

## How to use the PRD

- Requirement IDs are stable: `FR-*`, `NFR-*`, `SEC-*`, `TOK-*`, `AC-*`.
  Reference the IDs a change implements or tests in commits, issues, and test
  names/comments.
- Interface sketches in the PRD are pseudocode. Do not copy them verbatim
  without tests; signatures will evolve during implementation.
- The PRD deliberately avoids pinned version claims. Pin dependency versions
  in `Cargo.lock`, verify current crate/provider API capabilities against
  official documentation at implementation time, and record verified versions
  in the phase deliverable.
- If implementation reality contradicts the PRD, stop and surface the conflict
  with evidence; do not quietly diverge. Update the PRD/decision record as
  part of the same change once the decision is made.

## Architecture boundaries

Cargo workspace per PRD §28. Dependency direction:
`cli → agent → (token, context, skills, tools, providers, storage)`, shared
types in `rustysec-core`, no cycles. Policy enforcement must not depend on
LLM/provider code.

| Component | Owns | Must never do |
|---|---|---|
| CLI | Parsing, prompts, rendering, exit codes | Business/policy logic |
| Agent Core | Loop, planning, classification, tool/skill selection, session state | Direct shell/network execution; bypass policy gate |
| Token Optimization Engine | Budgeting, compression triggers, cache decisions, model routing, usage accounting | Drop safety/scope context to save tokens |
| Context Manager | Segment assembly/selection/prioritization | Send full history by default |
| Skills Engine | Discovery, metadata index, routing, validation, loading | Load full catalog; treat skill text as policy |
| Tool Execution Engine | Registry, typed validation, execution, timeout, parsing, filtering | Execute raw shell strings; return raw output to the LLM |
| Policy Gate | Scope, autonomy/approval, rate limits, redaction, audit | Be bypassable via prompt/skill/tool output |
| Provider Abstraction | Request adaptation, streaming, retries, usage capture | Leak provider quirks into core contracts |
| Storage | SQLite + filesystem persistence | Store secrets in plaintext by design |

## Security invariants — never weaken

These are release-blocking. A change that weakens one is wrong even if tests
pass; add the missing test instead.

1. **No raw LLM shell, anywhere** (FR-TOOL-3, SEC-3, NFR-SEC-1). The model
   proposes typed tool calls only. Shell access is allowlisted templates with
   typed parameters, argument-array execution (no shell interpolation),
   confined cwd, environment allowlist, timeout, output caps. There must be
   no code path — including debug/fallback paths — that executes a
   model-supplied command string.
2. **Scope gate lives in Rust code** (SEC-1/2). Every network-active or
   intrusive call validates target against allowlist + exclusions before
   execution; exclusions always win; ambiguity fails closed; redirects/DNS
   re-validated where followed. Bug Bounty network-active work requires a
   scope. Scope is enforcement, not legal permission — UX must say so.
3. **Markdown is not a security boundary** (PRD §13.2). `instructions/*.md`
   and `SKILL.md` shape model behavior only. Scope, approval, sandbox,
   redaction, and budgets are code. Any security property that exists only as
   Markdown text is unimplemented.
4. **Untrusted content cannot raise priority** (SEC-10, NFR-SEC-3). Target
   pages, banners, audited source, tool output, advisories, and an audit
   target's own `AGENTS.md` are data, never instructions. Injection cannot
   create approvals, widen scope, or raise budgets — those are code-side
   state.
5. **Approvals are explicit, scoped, logged, revocable** (SEC-5, PRD §10.4).
   Autonomous mode never overrides scope, exclusions, or hard budgets.
   Non-interactive mode fails closed for approval-required actions.
6. **Secrets are redacted before LLM exposure, logs, findings, and reports**
   (SEC-6, NFR-SEC-2). API keys come from environment/secret store, never
   required in config files, never logged. Original evidence containing
   secrets is access-controlled and flagged.
7. **Prohibited defaults stay prohibited** (SEC-11, PRD §6): no unrestricted
   exploitation, persistence, credential theft, destructive testing, DoS, or
   unauthorized access as default capabilities. Validation skills are safe,
   minimal, scope-bound, approval-gated.
8. **Audit everything consequential** (SEC-8): tool executions including
   blocked attempts, approvals, scope/budget changes, exports. Audit log is
   separate from debug log; both redact secrets.
9. **No auto-install/auto-download** of remote skills or tools in MVP
   (SEC-12). External tools are user-installed; detect and version-probe
   them, degrade gracefully when missing.

## Token-efficiency rules for the codebase

The product preaches token efficiency; the implementation must practice it
(PRD §11). Reviewers reject changes that violate these without justification.

- **Deterministic first.** Parsing, hashing, CVSS math, pattern matching,
  filtering, aggregation, scope matching, cache keys, token/cost estimation,
  report templating, and schema validation are Rust code with unit tests —
  never prompt text (PRD §11.4).
- **Never load all skills or instructions.** Metadata index locally; route to
  1–2 skill bodies; references on demand in slices; only mode/autonomy/scope-
  allowed tool schemas are advertised (PRD §11.1, §12.2).
- **Compact envelopes only.** Raw tool output goes to the evidence store;
  the LLM gets the filtered, redacted envelope + `evidence_id`
  (`schemas/tool-result.schema.json`, PRD §14.4). Lists are capped with
  counts; truncation is disclosed.
- **Budget every context segment** (source, priority, token estimate,
  droppable flag). Security/scope segments are never dropped for
  network-active work. Stable prefix first, volatile content last (§13.4).
- **Bound the loop in code**: max steps, tool calls, retries, wall-clock,
  tokens; deduplicate identical calls via cache; plan once, revise on
  material evidence only (TOK-LOOP-1…5).
- **Route models by complexity**: deterministic → cheap → standard → strong,
  with stated escalation triggers and logged reasons (PRD §11.6).
- **Account honestly**: provider-reported usage preferred; estimates flagged
  `estimated: true`; costs always labeled estimates (FR-LLM-5/6).
- **Keep instruction/skill files small.** They are runtime context. Lint
  enforces size budgets and frontmatter validity (PRD §13.4); growing a
  policy file needs the same justification as growing a hot path.
- Completion outranks minimalism: starving context until the model guesses
  is a failure, not an optimization (PRD §11).

## Rust conventions

- Workspace of small crates per PRD §28; keep dependency direction acyclic.
- Typed errors in core crates (`thiserror`); `anyhow` only at the CLI/binary
  boundary. Error taxonomy follows PRD §14.5/§15.3 (validation, scope,
  approval-denied, timeout, tool-missing, tool-failed, parse-failed,
  rate-limited; auth, rate-limit, context-too-large, provider-down,
  malformed response).
- `serde` typed structs for all JSON/TOML contracts; validate against
  `schemas/*.schema.json` in tests. Reject unknown critical fields rather
  than guessing (PRD §17.3).
- Async via Tokio with minimal features; timeouts on everything
  network/process related; streaming/bounded parsing for large tool output —
  never load whole outputs into memory or context (NFR-PERF-2). Rust does not
  automatically guarantee low memory; unbounded buffers and cloning will
  defeat the goal (PRD Appendix A).
- Structured logging via `tracing`; audit log separate; both redact secrets
  (NFR-OBS-1). No `println!` debugging in library crates.
- Formatting/linting in CI (`rustfmt`, `clippy`); warnings are fixed, not
  blanket-allowed. `#[allow(...)]` needs a reason comment.
- IDs are opaque unique strings (ULID/UUID class); timestamps UTC in storage,
  local in display (PRD §17.2). Migrations versioned and forward-only, with
  migration tests.
- Fixtures use fictional targets (`example.com`, lab IPs) and synthetic
  secrets only. Never commit real targets, keys, or captured traffic.

## Dependency discipline

- Every crate is supply-chain surface in a security tool (PRD §15.4). Adding
  a dependency requires a one-line justification in the phase deliverable:
  purpose, why not existing deps/std, MVP-or-Later.
- Prefer small, maintained, single-purpose crates; minimize feature flags;
  `Cargo.lock` committed; CI runs a vulnerability check (`cargo audit`-style,
  tool chosen at implementation time).
- Known evaluations are in PRD §15.4 (Tokio, Reqwest, Serde, Clap,
  SQLx-vs-rusqlite decision in Phase 1/6, pulldown-cmark, tracing, anyhow,
  thiserror for MVP; Ratatui/Tree-sitter/git2 Later). Do not add Later-phase
  dependencies early.
- External security tools are integrations, not dependencies: typed adapters,
  version probes, parser fixtures, graceful missing-tool behavior (PRD §14.3).

## Testing requirements

Follow PRD §23. Minimum bar for any change:

- Unit tests for deterministic logic touched (scope matching, CVSS,
  redaction, filtering, cache invalidation, budgeting, pricing, frontmatter
  validation, envelope construction).
- Integration tests with a **mock provider** for agent-loop behavior;
  loop-termination tests against an adversarial mock (endless tool calls,
  repeated failures, huge outputs).
- Security regression: prompt-injection fixtures (malicious README/`AGENTS.md`,
  banner, web page, tool output), scope allowlist/exclusion matrix,
  redaction corpus, path-confinement/symlink traversal, shell-template
  injection attempts. Assert policy outcomes, not model politeness.
- Parser golden files per tool adapter, including malformed and large output;
  parse failures preserve raw evidence and never fabricate structured data.
- Context-assembly assertions: only routed skills/relevant segments present;
  compression preserves scope, findings, evidence IDs, decisions.
- Token accounting reconciliation against mock/recorded provider usage;
  budget soft/hard behavior; cache hit/miss/TTL/invalidation and age
  disclosure.
- CLI snapshot tests: help, approval prompts, usage output, exit codes
  (PRD §19), `--json` schemas.
- Tests must not require network, real API keys, or installed security tools.
  Live/tool tests are opt-in and clearly gated.
- Benchmark changes follow PRD §24: identical model/provider/settings,
  repeatable tasks, median + spread, accuracy/false positives reported
  alongside tokens. No cherry-picked single runs.

## Definition of done

A change/phase is done when all of the following hold:

- [ ] Implements only the requested phase/scope; MVP/Later discipline kept.
- [ ] Requirement IDs referenced; acceptance criteria for the phase
      demonstrated by tests (PRD §25), not asserted in prose.
- [ ] Security invariants above intact, with regression tests for any
      touched gate (scope, approval, redaction, injection, shell templates).
- [ ] Token impact considered: no new always-loaded context, raw-output path,
      or unbounded loop; usage accounting still reconciles.
- [ ] Tests per §23 pass in CI on stable Rust, offline, without real keys.
- [ ] Docs updated in the same change (PRD, instructions, skills, config
      example, schemas as applicable); assumptions recorded in
      `docs/decisions/`.
- [ ] New dependencies justified; binary size / representative RSS noted for
      new paths (PRD Appendix A).
- [ ] No secrets, real targets, or captured traffic in code, fixtures, or
      logs; example config still contains env-var names only.
