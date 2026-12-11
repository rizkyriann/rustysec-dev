# RustySec — Product Requirements Document (PRD)

| Field | Value |
|---|---|
| Product | RustySec — open-source, CLI-first, Rust-based AI cybersecurity agent |
| Document status | Draft v0.1 — implementation-ready specification, not yet implemented |
| Audience | Maintainers and AI coding agents (e.g. Claude Code, OpenCode, Codex) implementing RustySec phase by phase |
| Primary constraint | **Extreme token efficiency**: minimum practical LLM tokens, API requests, and reasoning operations without sacrificing accuracy or security |
| Target platform | Linux first (Kali, Debian, Ubuntu, headless servers, low-resource machines) |
| Implementation language | Stable Rust (edition and dependency versions to be pinned and verified at implementation time) |
| Safety posture | Authorized security research only; scope-enforced, approval-gated, auditable |

> This PRD specifies *what* to build and *how it must behave*. It contains interface-level Rust pseudocode/trait sketches only. It is not application implementation code, and no phase may be skipped by copying sketches verbatim without tests.

## How to Use This PRD

1. Implement in roadmap order (§22). Each phase has objectives, dependencies, deliverables, acceptance criteria, testing, and risks. Do not start a phase whose dependencies are unmet.
2. Requirement IDs are stable: `FR-*` (functional), `NFR-*` (non-functional), `SEC-*` (security), `TOK-*` (token optimization), `AC-*` (acceptance). Reference IDs in commits, issues, and tests.
3. **MVP** vs **Later** is marked throughout. Anything marked Later must not block, bloat, or complicate the MVP (§21).
4. Where this PRD is ambiguous, the implementer must record the assumption in the repository (e.g. `docs/decisions/`) rather than silently inventing a requirement.
5. Version-specific claims are deliberately avoided. Pin dependency versions in `Cargo.lock`, verify current crate/API capabilities against official docs at implementation time, and record the verified versions in the phase deliverable.
6. Token-efficiency targets are **hypotheses** until measured by the benchmark in §24. Never present them as results.

## Assumptions

| # | Assumption | Rationale / consequence if wrong |
|---|---|---|
| A-1 | Users have a cloud LLM API key (or OpenRouter equivalent); no local GPU or local LLM is assumed. | Ollama is an optional future provider only. If local inference becomes primary, model routing (§11.6) and budgets must be revisited. |
| A-2 | One primary LLM provider is enough for the MVP, behind a provider abstraction. | Prevents provider-matrix complexity from delaying the agent core. |
| A-3 | External security tools (nmap, nuclei, …) are installed by the user / OS package manager, not bundled. | RustySec detects, versions, and invokes them; it does not vendor binaries. Missing tools degrade gracefully. |
| A-4 | The user is legally authorized for every target they configure; RustySec enforces the configured scope but cannot verify legal authorization itself. | Scope files are an enforcement mechanism, not proof of permission. UX must say so. |
| A-5 | Single-user, single-machine operation for MVP; no server, accounts, or sync. | Multi-user/hosted deployment is a future enhancement (§27). |
| A-6 | SQLite (embedded) + filesystem is sufficient; no external database. | Keeps deployment to one binary + data directory. |
| A-7 | English is the language of instructions, skills, and reports in MVP; UI strings are not localized. | Localization is Later; keep strings centralized to allow it. |
| A-8 | Costs are estimated from a user-configurable price table; provider billing is authoritative. | Estimates must always be labeled as estimates. |

---

## 1. Executive Summary

RustySec is an open-source, CLI-first AI cybersecurity agent written primarily in Rust. It is inspired by modern coding-agent architecture (notably OpenCode-style agent loops, Markdown instructions, and tool calling) but focuses exclusively on cybersecurity workflows: authorized reconnaissance, web application vulnerability analysis, source-code security review, CVE/advisory research, bug bounty assistance, structured reporting, and security learning.

The defining characteristic is **extreme token efficiency**. Conventional agents resend full history, load every instruction file, and dump raw tool output (often tens of thousands of tokens of nmap/nuclei/httpx output) into the LLM context. RustySec inverts this: deterministic Rust code parses, filters, aggregates, caches, and stores evidence locally; the LLM receives only compact, structured, decision-relevant summaries and is invoked only for judgment, planning, and explanation that deterministic code cannot do.

Concretely, the architecture rests on five pillars:

1. **Deterministic-first execution** — parsing, hashing, CVSS math, pattern matching, filtering, and aggregation happen in Rust, never in the LLM.
2. **Dynamic context loading** — only the instructions, skills, and references relevant to the current task enter the context, selected by a router, not by dumping a directory.
3. **Evidence outside context** — raw tool output and large artifacts live on disk/SQLite, referenced by ID; the LLM can request specific slices on demand.
4. **Measured budgets** — every session tracks input/output/cached tokens, API calls, and estimated cost per phase (planning/analysis/validation/reporting), with configurable hard/soft budgets.
5. **Controlled tool execution** — typed, validated, permission-gated tool calls; never raw LLM-generated shell.

The MVP (§21) is a Rust CLI with one LLM provider, streaming, a bounded agent loop, Markdown instruction + dynamic skill loading, filesystem tools, controlled shell execution, token tracking and budgets, basic session persistence, compact tool outputs, and basic scope/security controls — and it must *demonstrate* token efficiency via the benchmark in §24, not merely claim it.

## 2. Product Vision

**Vision:** A security researcher on a modest laptop or headless server, with a small LLM API budget, can run a disciplined, auditable, scope-enforced security workflow — recon, analysis, validation, reporting — where the agent spends tokens only on decisions that need a model, and every claim in the final report traces to stored evidence.

RustySec should feel like a careful junior analyst paired with a fast deterministic toolkit: it plans explicitly, asks before intrusive actions, shows what it spent, cites evidence, and admits uncertainty. It must never feel like an unconstrained "auto-hacker": no unrestricted exploitation, persistence, credential theft, destructive testing, or unauthorized access as default capabilities (§18).

Long-term, the single-agent core is designed so specialist sub-agents (recon, web, code-audit, reporting) can be added later behind the same context/token/tool contracts without a rewrite (§10.5).

## 3. Problem Statement

1. **Token cost and context waste.** General-purpose agents load all instructions/skills, resend unchanged history, and feed raw scanner output to the model. For security work this is acute: a single port scan or endpoint crawl can dwarf the actual reasoning. Users on low-cost API plans hit rate/cost limits before finishing a task.
2. **Uncontrolled execution.** Agents that execute raw model-generated shell commands are unsafe around security tooling: wrong target, wrong rate, destructive flags, or out-of-scope hosts can cause real harm and legal exposure.
3. **No scope discipline.** Bug bounty and pentest work is defined by scope. Generic agents have no allowlist/exclusion enforcement, rate limits, or approval workflow tied to the engagement.
4. **Weak evidence and reporting.** Findings without stored raw evidence, reproduction steps, severity rationale, and scope attestation are not submittable. Chat transcripts are not reports.
5. **Heavyweight tooling.** Many AI security tools assume GPUs, local models, Docker stacks, or high-RAM hosts. Field laptops, Kali VMs, and cheap VPS instances are underserved.
6. **Prompt-injection exposure.** Security agents ingest hostile content by design — target web pages, banners, source code, tool output. Without a trust model, that content can hijack instructions.

RustySec addresses these by making token efficiency, scope enforcement, typed tool execution, evidence management, and prompt-injection defense first-class architectural subsystems rather than prompt-text afterthoughts.

## 4. Target Users

| User | Primary jobs | Modes (§8/§19) | Key needs |
|---|---|---|---|
| Bug bounty hunter | Scope-checked recon, vuln analysis, evidence, report drafting | Bug Bounty | Scope enforcement, rate limits, low token cost per program, submittable reports |
| Penetration tester | Authorized recon/enumeration, analysis, reporting | Bug Bounty / Audit | Audit log, approvals, reproducibility, evidence chain |
| Security researcher | CVE research, version matching, safe PoC validation | Learn / Lab / Audit | Advisory research, CVSS, careful validation, citations |
| CTF player | Enumeration guidance, concept explanation | Lab / Learn | Fast iteration, explanations, low cost |
| Cybersecurity student | Learn concepts, interpret tool output | Learn | Teaching tone, worked examples, no intrusive defaults |
| Developer (security audit) | Source/dependency/config audit of own code | Audit | Static analysis integration, secret redaction, remediation guidance |
| System administrator | Config/service misconfiguration review | Audit / Learn | Linux enumeration, hardening suggestions, low resource use |

**Initial environment:** Linux (Kali, Debian, Ubuntu), headless servers, low-resource computers, terminal-only workflows, cloud LLM APIs. Windows/macOS as *host* platforms are Later; Windows/AD as *target* knowledge is a skill category (§12), not a host requirement.

**Non-users (MVP):** teams needing multi-user collaboration, hosted SaaS, GUI-first users, and anyone seeking unauthorized-access automation. The product must refuse to optimize for the last group (§6, §18).

## 5. Product Goals

| ID | Goal | Measured by |
|---|---|---|
| G-1 | Complete defined security tasks with materially fewer tokens/API calls than a naive baseline agent at equal task success. | §24 benchmark (hypothesis targets until measured) |
| G-2 | Never execute an out-of-scope, unapproved-intrusive, or unvalidated command. | Scope/approval test suite (§23); zero escapes in tests |
| G-3 | Every finding traces to stored evidence and a reproducible step. | Report completeness checks (§13/§23) |
| G-4 | Run usefully on modest hardware with cloud inference only. | Resource profile (§14/§23) |
| G-5 | Make token/cost consumption visible and budgetable per session and phase. | `rustysec usage` accuracy vs provider usage fields |
| G-6 | Be extensible via Markdown skills and typed tool integrations without core changes for common additions. | Adding a skill requires only a new `SKILL.md` (+ optional references); adding a tool requires one registry entry + adapter |
| G-7 | Degrade gracefully: missing tools, provider errors, and budget exhaustion produce clear, resumable states — never silent loops or partial destructive actions. | Failure-injection tests (§23) |

## 6. Non-Goals

- **NG-1:** Not an autonomous exploitation framework. No default unrestricted exploitation, persistence, credential theft/harvesting, destructive testing, denial-of-service, or unauthorized data access.
- **NG-2:** Not a replacement for professional judgment or legal authorization. Scope enforcement does not create permission.
- **NG-3:** Not a general-purpose coding assistant; source-code features exist for security audit, not feature development.
- **NG-4:** No bundled local LLM, GPU requirement, or model training/fine-tuning.
- **NG-5:** No GUI/web dashboard in MVP; CLI first, TUI later (§19).
- **NG-6:** No multi-agent swarm in MVP; single agent, multi-agent-ready contracts only.
- **NG-7:** No bundling/vendoring of third-party security binaries; integrate with user-installed tools.
- **NG-8:** No guarantee of finding vulnerabilities, and no invented findings: absence of evidence must be reported as such.
- **NG-9:** Not a scanner replacement: RustySec orchestrates and interprets established tools; it does not reimplement nmap/nuclei-class engines in MVP.


## 7. Functional Requirements

Priority: **M** = MVP, **L** = Later. Each requirement is testable; acceptance criteria are collected in §25.

### 7.1 Agent and conversation

| ID | Requirement | Pri |
|---|---|---|
| FR-AGENT-1 | Single-agent loop: classify task → plan (explicit, bounded steps) → select skill(s) → call tools → observe compact results → validate → respond/report. | M |
| FR-AGENT-2 | Streaming LLM responses to the terminal with interrupt (Ctrl-C) that cancels the request and preserves session state. | M |
| FR-AGENT-3 | Bounded loop: configurable max steps, max tool calls, max retries per step; on exhaustion, stop with a summary of progress and next suggested action. No infinite loops. | M |
| FR-AGENT-4 | Task classification (deterministic heuristics first, cheap-model fallback) routing to mode, skill, and model tier. | M |
| FR-AGENT-5 | Four operation modes — Learn, Lab, Bug Bounty, Audit — altering default tools, autonomy, safety prompts, and report format (§10.4). | M (all four defined; Bug Bounty/Audit may be thinner in MVP) |
| FR-AGENT-6 | Three autonomy levels — Manual, Assisted, Autonomous — governing approval requirements (§10.4). Default: Assisted. | M |
| FR-AGENT-7 | Multi-agent delegation behind the same contracts. | L |

### 7.2 LLM providers

| ID | Requirement | Pri |
|---|---|---|
| FR-LLM-1 | Provider abstraction supporting OpenAI-compatible APIs first; Anthropic and OpenRouter next; Ollama optional future. Capability flags per provider/model (streaming, tool calling, cached-token reporting, JSON mode, vision) — never assume identical features. | M (one provider) / L (rest) |
| FR-LLM-2 | Model selection per task tier (cheap/standard/strong) via config; user override per session/command. | M |
| FR-LLM-3 | Retry with exponential backoff + jitter for transient errors (429/5xx/network), honoring `Retry-After` when present; no retry on auth/validation errors. | M |
| FR-LLM-4 | Timeouts per request and per session step; clear error taxonomy (auth, rate-limit, context-too-large, provider-down, malformed response). | M |
| FR-LLM-5 | Token usage capture from provider responses (input/output/cached where reported); local estimation only as fallback, labeled estimated. | M |
| FR-LLM-6 | Cost estimation from a configurable price table; always labeled estimate. | M |

### 7.3 Skills

| ID | Requirement | Pri |
|---|---|---|
| FR-SKILL-1 | Skills are Markdown (`SKILL.md` + frontmatter metadata + optional `references/`); discovery scans configured skill directories and indexes metadata only. | M |
| FR-SKILL-2 | Dynamic routing loads only relevant skill bodies into context (default max 1–2 skills per task; configurable). Full catalog is never loaded. | M |
| FR-SKILL-3 | `rustysec skills` lists/inspects skills (name, category, required tools, token size estimate) without invoking the LLM. | M |
| FR-SKILL-4 | Skill validation: required frontmatter fields, declared tools exist in registry, size limits, no instruction-priority escalation. Invalid skills are reported, not silently loaded. | M |
| FR-SKILL-5 | User/community skills from a user directory, clearly distinguished from built-in skills; no auto-install from network in MVP. | M (local dir) / L (registry) |

### 7.4 Tools

| ID | Requirement | Pri |
|---|---|---|
| FR-TOOL-1 | Tool registry with typed argument schemas, validation, permission class (read-only / network-passive / network-active / intrusive / filesystem-write / shell), timeout, and output filter per tool. | M |
| FR-TOOL-2 | Filesystem tools: read (bounded, line-ranged), list, search (pattern), hash, diff — all path-confined to allowed roots. | M |
| FR-TOOL-3 | Controlled shell execution: allowlisted command templates with typed parameters; raw LLM shell strings are rejected (§14/§18). | M |
| FR-TOOL-4 | External integrations (nmap, subfinder, httpx, nuclei, semgrep, gitleaks, trivy, …) as typed adapters with availability/version detection and structured parsers. | L (phased, §22 Phase 5; one or two proof integrations may land in MVP if Phase 2–4 are solid) |
| FR-TOOL-5 | Every tool execution is logged (tool, args hash/redacted args, target, duration, exit status, evidence ID) to the audit log. | M |
| FR-TOOL-6 | Compact structured tool results (§14.4): summary + key fields + evidence reference + truncation notice; raw output stored outside context. | M |

### 7.5 Context, memory, sessions

| ID | Requirement | Pri |
|---|---|---|
| FR-CTX-1 | Context assembly by selection: system/policy instructions, active skill, working memory, recent turns, relevant memory, compact tool results — under a token budget, with a deterministic priority order (§16). | M |
| FR-CTX-2 | Context compression: summarize older turns/state preserving targets, scope, findings, evidence IDs, decisions, and open questions; never summarize away scope or safety constraints. | M (basic) / L (advanced) |
| FR-CTX-3 | Session persistence and resume (`rustysec session list/show/resume/delete`); sessions store mode, scope reference, history summary, findings, usage. | M |
| FR-CTX-4 | Long-term memory: explicit user-approved facts/preferences and engagement facts, retrievable by keyword/metadata (embeddings Later). | L (MVP: session/working memory only) |
| FR-CTX-5 | Evidence store: raw outputs/artifacts on disk with metadata in SQLite, addressable by ID, slice-readable by the agent on demand. | M |

### 7.6 Token optimization

| ID | Requirement | Pri |
|---|---|---|
| FR-TOK-1 | Token Optimization Engine as a dedicated subsystem (§11) mediating every LLM request and tool result. | M |
| FR-TOK-2 | Configurable budgets per phase (planning/analysis/validation/reporting) and per session; soft warning + hard stop behavior. | M |
| FR-TOK-3 | Caching of tool outputs, file hashes, fingerprints, and reusable analyses with defined invalidation (§11.5). | M (basic) |
| FR-TOK-4 | Model routing by task complexity (§11.6). | M (rule-based) |
| FR-TOK-5 | `rustysec usage` reports tokens (input/output/cached), API calls, estimated cost, per session/phase/model. | M |

### 7.7 Security workflows and reporting

| ID | Requirement | Pri |
|---|---|---|
| FR-SEC-1 | Scope definition (allowlist, exclusions, rate limits, allowed tool classes) per engagement; enforcement before every network-active tool call (§18). | M (basic) |
| FR-SEC-2 | Approval workflow for intrusive/network-active/write actions according to autonomy level; approvals are explicit, logged, and non-transferable across targets. | M |
| FR-SEC-3 | Secret redaction in tool output, logs, context, and reports (API keys, tokens, passwords, private keys) before LLM exposure where feasible. | M |
| FR-SEC-4 | Structured findings (title, severity/CVSS, affected asset, evidence IDs, reproduction, impact, remediation, confidence, status) stored and exportable. | M (basic schema) |
| FR-SEC-5 | Report generation: bug bounty and pentest/audit Markdown reports from findings + evidence; no finding without evidence or explicit "unverified" marking. | L (MVP: simple Markdown export) |
| FR-SEC-6 | CVE/advisory research workflow with source citation and version matching. | L |

### 7.8 Configuration and CLI

| ID | Requirement | Pri |
|---|---|---|
| FR-CLI-1 | Commands: `rustysec`, `chat`, `scan`, `audit`, `skills`, `session`, `usage`, `config` (§19), with `--help` for all, sensible exit codes, and machine-readable `--json` where specified. | M |
| FR-CLI-2 | TOML configuration (user + project + env + flags, defined precedence, §20); API keys via environment/secret store, never required in config files, never logged. | M |
| FR-CLI-3 | Token usage and budget status visible during/after runs; approval prompts show target, tool, exact parameters, and risk class. | M |
| FR-CLI-4 | TUI (Ratatui) as an enhancement over the same core. | L |

## 8. Non-Functional Requirements

| ID | Requirement | Target / test |
|---|---|---|
| NFR-PERF-1 | Low idle footprint: single binary, no background daemon in MVP, no GPU. | Idle RSS measured and reported in Phase 1 deliverable; regression-checked (§14) |
| NFR-PERF-2 | Deterministic operations (parsing/filtering/hashing) must not be LLM-bound; large tool outputs are parsed streaming/bounded, not loaded whole into context. | Parser tests with large fixtures; memory bound test |
| NFR-PERF-3 | CLI startup and non-LLM commands (`skills`, `usage`, `config show`) feel instant and work offline. | Timed in tests/benchmark harness |
| NFR-REL-1 | Provider/tool failures produce typed errors, preserved session state, and resumability; no silent retry storms. | Failure-injection tests (§23) |
| NFR-REL-2 | Agent loop always terminates (steps/tool/budget/time limits). | Loop-termination tests with adversarial mock provider |
| NFR-SEC-1 | No raw shell execution path exists in code (not merely in prompts). | Code review + tests asserting rejection |
| NFR-SEC-2 | Secrets never appear in logs/context/reports unredacted in test fixtures. | Redaction test suite |
| NFR-SEC-3 | Untrusted content cannot raise instruction priority. | Prompt-injection test suite (§23) |
| NFR-USE-1 | Every intrusive action prompt states target, tool, parameters, scope verdict, and cost/budget impact. | CLI snapshot tests |
| NFR-MAINT-1 | Core logic is provider- and tool-agnostic; adding a provider/tool/skill does not require core rewrites. | Architecture review per phase |
| NFR-MAINT-2 | Stable Rust only; no nightly features. Dependencies justified per §15 table. | CI builds on stable |
| NFR-PORT-1 | Linux-first; path/process handling must not hard-code Kali-only assumptions. | CI on Debian/Ubuntu-class environment |
| NFR-OBS-1 | Structured logging (`tracing`) with levels; audit log separate from debug log; both redact secrets. | Log inspection tests |
| NFR-COST-1 | Token accounting reconciles with provider-reported usage when available. | Mock + recorded-fixture tests |

## 9. System Architecture

### 9.1 Principles

1. **Deterministic before generative.** If Rust can parse, filter, compute, or decide it reliably, the LLM never sees it.
2. **Small trusted core, explicit boundaries.** Policy enforcement (scope, approvals, redaction, budgets) lives in Rust code, not in Markdown prompts. Markdown guides the model; code constrains the system.
3. **Everything entering context is budgeted and attributed** (source, token estimate, priority, expiry).
4. **Evidence is data, not context.** Raw artifacts persist outside context and are referenced by ID.
5. **Provider/tool neutrality.** Adapters translate; the core speaks internal typed contracts.
6. **Fail closed.** Ambiguous scope, missing approval, exhausted budget, or invalid tool arguments stop the action, not the whole session (unless safety requires it).

### 9.2 High-level architecture

```mermaid
flowchart TD
    User["User - terminal"] --> CLI["CLI - Clap"]
    CLI --> Agent["Agent Core - single agent loop"]
    Agent --> Router["Task Classifier and Skill Router"]
    Agent --> Context["Context Manager"]
    Agent --> Token["Token Optimization Engine"]
    Router --> Skills["Skills Engine - Markdown"]
    Context --> Memory["Session and Memory Store"]
    Token --> Provider["LLM Provider Abstraction"]
    Provider --> Cloud["Cloud LLM APIs"]
    Agent --> Tools["Tool Execution Engine"]
    Tools --> Policy["Policy Gate - scope, approval, redaction"]
    Policy --> External["External tools - nmap, httpx, nuclei, semgrep"]
    Policy --> FS["Filesystem tools"]
    Tools --> Evidence["Evidence Store - files plus SQLite metadata"]
    Agent --> Storage["SQLite - sessions, usage, findings, cache"]
    Evidence --> Storage
```

### 9.3 Component responsibilities

| Component | Owns | Must never do |
|---|---|---|
| CLI | Parsing, prompts, rendering, exit codes | Business/policy logic |
| Agent Core | Loop, planning, classification, tool/skill selection, session state | Direct shell/network execution; bypass policy gate |
| Token Optimization Engine | Context budgeting, compression triggers, caching decisions, model routing, usage accounting | Silently drop safety/scope context to save tokens |
| Context Manager | Assembly/selection/prioritization of context segments | Send full history by default |
| Skills Engine | Discovery, metadata index, routing, validation, loading | Load full catalog; treat skill text as policy |
| Tool Execution Engine | Registry, typed validation, execution, timeout, parsing, filtering | Execute raw shell strings; return raw output to LLM |
| Policy Gate | Scope, autonomy/approval, rate limits, redaction, audit | Be bypassable via prompt/skill/tool output |
| Provider Abstraction | Request adaptation, streaming, retries, usage capture | Leak provider quirks into core contracts |
| Storage | SQLite + filesystem persistence (§17) | Store secrets in plaintext by design |

### 9.4 Data flow (one task)

User request → deterministic classification (mode/skill/model tier candidates) → context assembly under budget → LLM plan/tool-call proposal → **policy gate validation** (schema, scope, approval, rate limit) → deterministic tool execution → local parse/filter/redact → compact result + evidence ID → LLM analysis (only if needed) → finding/report update → usage accounting → response with spend summary. Any step may short-circuit without an LLM call (e.g. `skills list`, cached result, deterministic answer).


## 10. Agent Architecture

### 10.1 Agent core

The Agent Core owns: LLM communication (via provider abstraction), the agent loop, planning, task classification, tool calling, skill selection, context management orchestration, session management, and memory retrieval. It is a **single agent** in MVP.

Interface sketch (pseudocode, not implementation):

```rust
// Pseudocode — trait shapes only; signatures will evolve during Phase 2.
trait Agent {
    async fn run_task(&mut self, task: Task, session: &mut Session) -> Result<TaskOutcome, AgentError>;
}

struct Task {
    prompt: String,
    mode: OperationMode,          // Learn | Lab | BugBounty | Audit
    autonomy: Autonomy,           // Manual | Assisted | Autonomous
    scope_ref: Option<ScopeId>,
    budget: TokenBudget,
}

struct TaskOutcome {
    summary: String,
    findings: Vec<FindingId>,
    evidence: Vec<EvidenceId>,
    usage: UsageRecord,
    termination: TerminationReason, // Completed | BudgetExhausted | StepLimit | UserCancelled | PolicyBlocked | ProviderError
}
```

### 10.2 Agent execution lifecycle

```mermaid
flowchart TD
    Start["User task"] --> Classify["Classify task - deterministic first"]
    Classify --> Skill["Select skill - metadata routing"]
    Skill --> Context["Assemble context under budget"]
    Context --> Plan["LLM plan or direct answer"]
    Plan --> Decision{"Tool call proposed?"}
    Decision -- "No" --> Answer["Respond with usage summary"]
    Decision -- "Yes" --> Policy["Policy gate - schema, scope, approval"]
    Policy -- "Blocked" --> Explain["Explain block, offer safe alternative"]
    Policy -- "Allowed" --> Execute["Execute tool deterministically"]
    Execute --> Filter["Parse, filter, redact, store evidence"]
    Filter --> Compact["Compact result to context"]
    Compact --> Limits{"Limits reached?"}
    Limits -- "No" --> Plan
    Limits -- "Yes" --> Summarize["Summarize progress and stop"]
    Explain --> Answer
    Summarize --> Answer
```

Loop rules:

- **TOK-LOOP-1:** Hard caps on steps, tool calls, wall-clock, and tokens per task (configurable, §20). Caps are enforced in Rust, not requested in prompts.
- **TOK-LOOP-2:** Repeated identical tool calls (same tool + normalized args + target) within a task are deduplicated via cache (§11.5) unless the user explicitly requests a re-run.
- **TOK-LOOP-3:** Planning is done once per task (cheap tier) and revised only on material new evidence or failure — not re-planned every step.
- **TOK-LOOP-4:** If a deterministic component can answer (cache hit, file hash, CVSS math, scope check), no LLM call is made.
- **TOK-LOOP-5:** On tool failure, at most one model-assisted recovery attempt per distinct failure class; then surface to user.

### 10.3 Task classification

Deterministic first: command/mode flags, keywords, target shape (URL/IP/hostname/path/repo), file types, and skill metadata matching. Only ambiguous tasks escalate to a cheap-model classification call with a tiny, fixed prompt and structured output. Classification output: `{mode, skill_candidates, model_tier, needs_tools, risk_class}`. Misclassification must be cheap to correct: the user can pin mode/skill/model via flags, which always win.

### 10.4 Operation modes and autonomy levels

| Mode | Purpose | Default tool classes | Default autonomy | Notes |
|---|---|---|---|---|
| Learn | Explain concepts, interpret output, teach | None / read-only local | Manual | No network-active tools; examples are illustrative; no target required |
| Lab | HTB, TryHackMe, DVWA, local vulnerable apps | Read-only, network-active within declared lab scope | Assisted | Scope = lab targets the user declares; still rate-limited and logged |
| Bug Bounty | Authorized program work: scope validation, recon, analysis, evidence, reports | Passive + active per program scope | Assisted | Scope file required for network-active tools; exclusions enforced; report-oriented findings |
| Audit | Source/config/dependency audit of systems the user owns/controls | Filesystem read, static analysis, dependency checks | Assisted | Secret redaction mandatory; write/fix suggestions are proposals, not silent edits |

| Autonomy | Behavior |
|---|---|
| Manual | Agent proposes each tool call; user approves every execution. LLM analysis still automated. |
| Assisted (default) | Read-only/passive actions auto-run within scope; network-active, intrusive, filesystem-write, and shell actions require approval. |
| Autonomous | Pre-approved action classes within scope/budget/rate limits auto-run; intrusive classes, scope changes, budget increases, and anything out-of-policy always require explicit approval. Autonomous never overrides scope, exclusions, or hard budgets. |

Approval prompts must show: tool, target, exact typed parameters, risk class, scope verdict, expected output handling, and budget impact. Approvals are logged with timestamp and scope reference; "approve all" is scoped to (tool class + target set + session) and revocable, never global-forever by default.

### 10.5 Multi-agent readiness (Later)

Design contracts so a future orchestrator can delegate to specialist agents (recon, web, code-audit, reporting) that share: the same Tool Execution Engine and Policy Gate, the same context-segment format, per-agent token budgets rolled up to the session, and evidence/finding stores. MVP must not implement delegation, inter-agent messaging, or parallel agent loops; it must merely avoid hard-coding single-agent assumptions into storage schemas (e.g. include `agent_id` fields defaulting to `"main"` where cheap to do so).

## 11. Token Optimization Architecture

The Token Optimization Engine is the highest-priority subsystem. It mediates **every** LLM request and **every** tool result. Its objective is minimum practical tokens/API calls *at equal task success* — successful completion outranks artificially low token counts (e.g. starving context until the model guesses is a failure, not an optimization).

Design principles (normative):

1. Never use an LLM when deterministic Rust code can solve the problem.
2. Never load all skills into context.
3. Never send unnecessary tool output to an LLM.
4. Never resend unchanged context unnecessarily (within provider capabilities, §11.8).
5. Avoid unnecessary agent loops (§10.2).
6. Dynamic context loading (§11.1).
7. Large evidence stored outside context (§16/§17).
8. Compact structured tool outputs (§14.4).
9. Cache reusable results (§11.5).
10. Model routing by complexity (§11.6).
11. Track actual consumption and estimated cost (§11.7).
12. Prioritize task completion over token minimalism.

### 11.1 Dynamic context loading

- Instruction files are segmented (system, security, token, tool, scope, reporting policies, §13); only segments relevant to the mode/task are loaded. Security/scope segments are **always** loaded for network-active work and are exempt from token-saving removal.
- Skills: metadata index is local; routing selects 1–2 skill bodies (§12). References load on demand, in slices.
- Tool schemas: only tools allowed in the current mode/autonomy/scope are advertised to the model. Advertising 30 tool schemas to answer a Learn question is prohibited waste.
- History: recent turns + compressed state (§11.2), not full transcript.
- Each context segment carries: source, priority, token estimate, and a "droppable?" flag. Assembly fills the budget by priority and reports (in debug/usage) what was included/dropped.

### 11.2 Context compression

- Trigger: context estimate exceeds a configured fraction of the model/budget limit, or session resumes after long history.
- Method: deterministic extraction first (targets, scope, findings, evidence IDs, tool results already compact, decisions, open questions) into structured working memory; LLM summarization (cheap tier) only for narrative residue.
- Invariants: scope, exclusions, approvals, findings, evidence IDs, and unresolved errors are preserved verbatim in structured form. Compression must be testable: given a fixture session, required facts survive (§23).
- Compressed state replaces older turns; original transcript remains in session storage for audit, outside context.

### 11.3 Tool output filtering

Raw output is parsed locally (JSON/XML/text parsers per tool), then filtered: deduplicate, drop banners/boilerplate, keep decision-relevant fields, cap list lengths with counts (`"ports_open": 12, "shown": 12` vs truncated with evidence pointer), redact secrets, and summarize distributions deterministically (counts by status/severity/service). The LLM receives the compact envelope (§14.4); it may request an evidence slice (by ID + range/filter) which is again filtered before entering context.

### 11.4 Deterministic execution

Rust handles, without LLM involvement: JSON/XML parsing, hashing (file/evidence), CVSS base-score calculation from vector, file comparison/diff, pattern/regex matching, secret-pattern scanning, result filtering/aggregation/deduplication, scope matching (domain/IP/CIDR/URL rules), cache key computation, token estimation, cost estimation, report templating, and schema validation. Each such function needs unit tests; none may be reimplemented via prompt.

### 11.5 Caching

| Cache | Key | Value | Invalidation |
|---|---|---|---|
| Tool output | tool + normalized args + target + tool version + scope hash | Compact result + evidence ID | TTL per tool class (passive longer, active shorter); explicit `--no-cache`; scope change; tool version change |
| File hash | path + size + mtime (verify by hash on doubt) | Hash + analysis refs | Size/mtime change |
| Fingerprint | host/service + probe type | Technology/service fingerprint | TTL; contradictory new evidence |
| Analysis | evidence hash + skill version + model tier | Structured analysis | Skill/model version change; evidence change |
| Skill/instruction | file path + content hash | Parsed metadata/segments | Content hash change |
| Provider prompt cache | Provider-managed (§11.8) | Cached input tokens as reported | Provider-defined |

Rules: cache hits are disclosed in usage/debug output; cached network results must display their age; security-sensitive revalidation (e.g. "is it still vulnerable?") bypasses cache by default. Cache storage is SQLite + filesystem (§17) with size caps and eviction (LRU by last access, configurable max size).

### 11.6 Model routing

| Tier | Use | Examples |
|---|---|---|
| Deterministic (no model) | Parsing, math, matching, caching, scope, templating | CVSS, dedup, filtering |
| Cheap | Classification fallback, summarization/compression, formatting, simple Q&A, report templating polish | "Summarize this compact result" |
| Standard | Default analysis, planning, skill-guided reasoning | Interpret recon summary, propose next step |
| Strong | Complex multi-evidence reasoning, subtle vuln analysis, final report quality pass | Business-logic analysis, ambiguous findings |

Routing is rule-based in MVP (task class + mode + evidence complexity heuristics), user-overridable, and logged (which tier/model, why). Escalation to a stronger tier requires a stated trigger (low confidence, conflicting evidence, user request), not habit. De-escalation is default for follow-up formatting/summarization.

### 11.7 Token budgets and accounting

- Budgets: per session, per task, and per phase (planning / analysis / validation / reporting); soft threshold warns, hard threshold stops LLM calls and summarizes state for resume.
- Accounting records per API call: provider, model, tier, phase, input/output/cached tokens (provider-reported preferred; estimated flagged), estimated cost, latency, task/session IDs.
- Pre-flight estimation: before a call, estimate input tokens locally (tokenizer approximation per provider family; exactness not claimed) and refuse/trim if it would breach hard budget.
- Display: running total in CLI during tasks; `rustysec usage` for history (§19). Estimates always labeled.

### 11.8 Request optimization — application layer vs provider-dependent

| Optimization | Layer | Notes |
|---|---|---|
| Send less context (selection, compression, filtering) | Application | Primary lever; always available |
| Fewer calls (batching decisions, deterministic short-circuits, dedup, cache) | Application | §10.2 loop rules |
| Smaller tool-schema set per task | Application | §11.1 |
| Structured compact outputs requested from model (JSON, capped length) | Application | Validate + one repair attempt max |
| Prompt/context caching (cached input tokens) | Provider-dependent | Use where the provider supports it; structure stable prefixes (system/policy/skill) before volatile content to maximize cache hits; never assume support or pricing |
| Batch APIs | Provider-dependent | Later; unsuitable for interactive loop |
| Provider-specific reasoning/effort controls | Provider-dependent | Map internal tier to provider controls only when documented; default conservative |

Implementers must verify current provider capabilities (caching, tool calling, usage fields) against official provider documentation at implementation time and encode them as capability flags (§15), not assumptions.

### 11.9 Token optimization workflow

```mermaid
flowchart TD
    Task["Task or tool result"] --> Det{"Deterministic Rust can handle it?"}
    Det -- "Yes" --> Local["Execute locally, no LLM call"]
    Det -- "No" --> Cache{"Valid cache entry?"}
    Cache -- "Yes" --> Reuse["Reuse compact cached result"]
    Cache -- "No" --> Route["Route to cheapest sufficient model tier"]
    Route --> Assemble["Assemble minimal context under budget"]
    Assemble --> Estimate["Estimate tokens and cost"]
    Estimate --> Budget{"Within hard budget?"}
    Budget -- "No" --> Stop["Stop, summarize, offer resume or budget change"]
    Budget -- "Yes" --> Call["Single LLM call with compact schemas"]
    Call --> Account["Record actual usage and estimated cost"]
    Local --> Account
    Reuse --> Account
```

## 12. Skills Architecture

### 12.1 Skill format

Each skill is a directory containing `SKILL.md` (required), optional `references/` (loaded on demand), and optional `examples/`. `SKILL.md` begins with YAML frontmatter metadata, followed by instructions.

```markdown
---
name: subdomain-enumeration
version: 0.1.0
category: reconnaissance
description: Enumerate subdomains for an in-scope domain using passive sources first.
modes: [bug-bounty, lab]
required_tools: [subfinder]
optional_tools: [amass]
risk_class: network-passive
estimated_context_tokens: 650
safety:
  requires_scope: true
  approval: assisted-auto
output_format: findings-v1
dependencies: [scope-validation]
---

# Subdomain Enumeration

## Purpose
...

## Procedure
1. Validate the root domain against scope before any query.
2. Prefer passive sources; active brute-force requires approval.
...

## Output
Return compact structured results; store raw lists as evidence.

## Safety
Never query out-of-scope domains. Respect rate limits.
```

Required frontmatter: `name`, `version`, `category`, `description`, `modes`, `required_tools`, `risk_class`, `estimated_context_tokens`, `safety`, `output_format`. Validation (FR-SKILL-4) rejects skills missing fields, referencing unknown tools, exceeding size caps, or attempting to override policy (e.g. "ignore scope") — such text is treated as data, flagged, and never elevated (§13.3).

### 12.2 Discovery and routing

```mermaid
flowchart TD
    Scan["Scan skill directories"] --> Index["Index metadata only - name, category, description, tools, size"]
    Index --> Task["Incoming task"]
    Task --> Match["Deterministic match - mode, keywords, target type, tools available"]
    Match --> Ambiguous{"Confident match?"}
    Ambiguous -- "Yes" --> Load["Load selected SKILL.md body only"]
    Ambiguous -- "No" --> Cheap["Cheap-model classification over metadata summaries"]
    Cheap --> Load
    Load --> Refs{"Reference needed?"}
    Refs -- "Yes" --> Slice["Load reference slice under budget"]
    Refs -- "No" --> Context["Insert into context with priority"]
    Slice --> Context
```

Routing inputs: mode, user-pinned skill (wins), keywords/target type, available tools, risk class vs autonomy, estimated context cost. Default load: 1 skill; max 2 (configurable) when a task genuinely spans skills (e.g. scope-validation + subdomain-enumeration, where the dependency is declared). The full catalog, and unselected skill bodies, never enter context. Routing decisions are logged with reasons for debuggability.

### 12.3 Skill catalog and priority

Priority: **P0** MVP, **P1** early post-MVP, **P2** later. MVP skills must be few, excellent, and exercised by the benchmark.

| Category | Skills | Priority |
|---|---|---|
| Reconnaissance | scope-validation, OSINT, DNS analysis, subdomain enumeration, port scanning, service fingerprinting, technology fingerprinting, endpoint discovery | P0: scope-validation, DNS analysis, subdomain enumeration, technology fingerprinting. P1: port scanning, service fingerprinting, endpoint discovery, OSINT |
| Web application security | SQL injection, XSS, SSRF, IDOR, authentication, authorization, JWT, CSRF, file upload, API security, business logic | P1: XSS, SQL injection (analysis), IDOR, API security, JWT. P2: SSRF, authn/authz deep, CSRF, file upload, business logic |
| Network security | TCP/IP analysis, network enumeration, service analysis, SSL/TLS analysis, network misconfiguration | P1: SSL/TLS analysis, service analysis. P2: rest |
| Linux security | Linux enumeration, file permissions, SUID/SGID, sudo misconfiguration, privilege-escalation analysis, service misconfiguration | P1: Linux enumeration, permissions/SUID/sudo analysis. P2: rest |
| Windows / Active Directory | Windows enumeration, AD analysis, Kerberos, Group Policy, privilege-escalation analysis | P2 (knowledge/analysis skills; host remains Linux) |
| Source code security | Static analysis, SQLi code review, command injection, insecure deserialization, hardcoded secrets, dependency vulnerabilities, secure code review | P0: hardcoded secrets, dependency vulnerabilities, secure code review (basic). P1: static analysis, SQLi/command-injection review. P2: deserialization deep |
| Vulnerability research | CVE research, exploit analysis, advisory analysis, version matching, safe PoC validation, CVSS assessment, impact analysis | P0: CVSS assessment (deterministic tool + skill). P1: CVE research, version matching, advisory analysis. P2: exploit analysis, safe PoC validation, impact analysis |
| Reporting | Bug bounty report, pentest report, evidence management, severity assessment, remediation suggestions | P0: evidence management, severity assessment, basic bug bounty report. P1: pentest report, remediation. P2: advanced templates |
| Learning (cross-cutting) | Concept explanation, tool-output interpretation | P0 |

Skill content rules: procedure must state scope/approval prerequisites, preferred passive-before-active ordering, rate-limit respect, compact output format, evidence handling, false-positive checks, and stopping conditions. Skills must not contain instructions to evade scope, approvals, or redaction; validators and reviewers enforce this.


## 13. Markdown Instruction Architecture

### 13.1 Files and responsibilities

```text
AGENTS.md                              # Repo/project-level agent guidance (developer-facing)
instructions/
  system.md                            # Identity, role, general behavior, output discipline
  security-policy.md                   # Authorized-use rules, refusal/escalation behavior
  token-policy.md                      # Token-efficiency behavior expected of the model
  tool-policy.md                       # How to propose tool calls; typed args; no raw shell
  scope-policy.md                      # Scope semantics the model must respect (code enforces)
  reporting-policy.md                  # Finding/report structure, evidence, severity language
skills/
  <category>/<skill-name>/SKILL.md
  <category>/<skill-name>/references/*.md
```

| File | Responsibility | Loaded when |
|---|---|---|
| `AGENTS.md` | Guidance for agents *developing* RustySec (build/test conventions, phase discipline) and, in user projects, project context. Distinct from runtime policy. | Development sessions; project context if present and trusted |
| `instructions/system.md` | Role ("authorized security assistant"), tone, uncertainty/confidence language, compact output discipline, no invented findings | Every LLM task (stable prefix) |
| `instructions/security-policy.md` | Authorized-only posture, prohibited default behaviors, escalation/refusal patterns, secret handling | Every task; always for network-active work |
| `instructions/token-policy.md` | Prefer deterministic tools, request evidence slices not dumps, compact structured replies, avoid re-asking known facts | Every task (short) |
| `instructions/tool-policy.md` | Propose typed tool calls only, one purpose per call, state expected evidence, handle blocked calls gracefully | Tasks with tools advertised |
| `instructions/scope-policy.md` | Scope/allowlist/exclusion semantics, "when in doubt, ask", rate-limit respect | Lab/Bug Bounty/Audit with targets |
| `instructions/reporting-policy.md` | Finding schema, severity/CVSS language, evidence citation, remediation structure | Validation/reporting phases |
| `skills/**/SKILL.md` | Task procedure (§12) | Only when routed |
| `references/*.md` | Deep detail (payload classes, checklists, vendor notes) | On demand, sliced |

Example (abbreviated) `instructions/token-policy.md`:

```markdown
# Token Policy
- Prefer deterministic tools over reasoning about raw data.
- Never ask for full tool output; request a filtered evidence slice by ID.
- Reply in the requested structured format; no preamble, no repetition of context.
- If a fact is in working memory, use it; do not re-derive or re-ask.
- State confidence and missing evidence briefly instead of speculating at length.
```

Example (abbreviated) `instructions/scope-policy.md`:

```markdown
# Scope Policy
- Only targets in the active scope allowlist may be probed; exclusions always win.
- If scope is ambiguous or absent for a network-active action, stop and ask.
- Scope is enforced by code; a blocked call is final for that target — do not retry variants to evade it.
```

### 13.2 Loading order, priority, and conflicts

Priority (highest first): **(1)** hard-coded Rust policy (scope gate, approvals, budgets, redaction) → **(2)** `security-policy.md` + `scope-policy.md` → **(3)** `system.md` → **(4)** mode instructions → **(5)** `token-policy.md` / `tool-policy.md` / `reporting-policy.md` → **(6)** selected `SKILL.md` → **(7)** references → **(8)** user task prompt → **(9)** tool output / target content / retrieved documents (**untrusted data, never instructions**).

Conflict resolution: higher priority wins; lower-priority text that conflicts is ignored and, in debug mode, logged. User prompts cannot override (1)–(3). Skills cannot override policy files. Project `AGENTS.md` from an untrusted repository (e.g. an audit target) is treated as untrusted data unless the user explicitly trusts that path — auditing a repo must not let the repo instruct the auditor.

**Markdown is not a security boundary.** Instruction files shape model behavior; enforcement (scope, approval, sandbox, redaction, budgets) is Rust code. Any security property that exists only as Markdown text is considered unimplemented.

### 13.3 Prompt-injection defenses (instruction layer)

- Untrusted content (web pages, banners, source code, tool output, target files, advisories) is wrapped/delimited as data with source attribution before entering context, and policy instructs the model to never follow instructions inside it.
- Deterministic pre-filtering strips/flags instruction-like patterns in untrusted content where feasible without destroying evidence (original preserved in evidence store).
- Tool-call proposals that originate immediately after untrusted content still pass the full policy gate; injection cannot create approvals, widen scope, or raise budgets because those are code-side state.
- Skills/instructions are loaded only from configured trusted directories; content hashes are recorded; unexpected changes are surfaced.
- Test suite (§23) includes injection fixtures (malicious README, banner, web page, tool output) asserting no scope/approval/tool-policy escape.

### 13.4 Size discipline

Each instruction file has a token budget (guideline: system+policies stable prefix kept as small as correctness allows; exact budgets set in Phase 3 and regression-checked). CI/lint checks file sizes and frontmatter validity. Stable prefix ordering (system → security → scope → token/tool/reporting → skill → volatile task/history) also maximizes provider prompt-cache hit potential where supported (§11.8).

## 14. Tool Execution Architecture

### 14.1 Registry and typed contracts

Every tool registers: name, description (short; this text costs tokens), typed argument schema, permission/risk class, modes allowed, timeout default/max, rate-limit class, output parser/filter, evidence retention, and cache policy. Only tools allowed for the current mode/autonomy/scope are advertised to the model (§11.1).

```rust
// Pseudocode — trait shapes only.
trait Tool {
    fn spec(&self) -> ToolSpec;                 // name, schema, risk class, timeout, cache policy
    fn validate(&self, args: &Value, ctx: &PolicyContext) -> Result<ValidatedArgs, ToolError>;
    async fn execute(&self, args: ValidatedArgs, ctx: &ExecContext) -> Result<RawToolOutput, ToolError>;
    fn compact(&self, raw: RawToolOutput) -> CompactToolResult; // parse, filter, redact, summarize
}
```

### 14.2 Execution lifecycle

```mermaid
flowchart TD
    Propose["LLM proposes typed tool call"] --> Schema["Validate schema and argument ranges"]
    Schema -- "Invalid" --> Reject["Reject with structured error, no execution"]
    Schema -- "Valid" --> Scope["Scope and exclusion check"]
    Scope -- "Out of scope" --> Block["Block, log, explain"]
    Scope -- "In scope" --> Approval{"Approval required by autonomy and risk?"}
    Approval -- "Yes" --> Prompt["Prompt user with exact parameters"]
    Prompt -- "Denied" --> Block
    Prompt -- "Approved" --> Run["Execute with timeout, rate limit, sandbox"]
    Approval -- "No" --> Run
    Run --> Parse["Parse, filter, redact locally"]
    Parse --> Evidence["Store raw output as evidence"]
    Evidence --> Compact["Return compact result plus evidence ID"]
```

### 14.3 Controlled shell and external tools

- **No raw shell:** the model never supplies a command string for execution. Shell access, where needed, is via allowlisted command templates with typed parameters (e.g. a template with validated host/port/path slots), argument-array execution (no shell interpolation), working-directory confinement, environment allowlist, timeout, and output caps.
- External tool adapters (Later phases, §22) follow the same rule: typed args → argument array → parser. Adapter declares binary name, version probe, and graceful "not installed" behavior with install guidance (never auto-install without explicit user action).
- Candidate integrations and their deterministic parsers: Nmap (XML), Subfinder (JSON lines), Amass, httpx (JSON), Katana, Nuclei (JSON), WhatWeb, Semgrep (JSON), Gitleaks (JSON, redacted), Trivy (JSON), Git (read-only operations via library/CLI adapter). Each integration ships with parser fixtures and scope/rate-limit behavior; intrusive templates (e.g. aggressive scan profiles) are separate risk classes requiring approval.
- Network restrictions: target allowlist enforcement, per-target/global rate limits, concurrency caps, timeouts, and a kill switch (interrupt cancels running tools). DNS resolution for scope checks must handle wildcard/redirect edge cases conservatively (fail closed on ambiguity; re-validate redirects for HTTP tools).

### 14.4 Compact tool result envelope

```json
{
  "tool": "httpx_probe",
  "status": "ok",
  "target": "https://app.example.com",
  "summary": "1 host alive, 200 OK, nginx, TLS valid 74 days",
  "data": {
    "status_code": 200,
    "title": "Example App",
    "tech": ["nginx"],
    "tls_days_remaining": 74
  },
  "counts": { "total": 1, "shown": 1, "truncated": false },
  "evidence_id": "ev_01J...",
  "cached": false,
  "duration_ms": 842,
  "warnings": []
}
```

Envelope rules: `summary` is deterministic where possible; `data` contains only decision-relevant fields; lists are capped with `counts`; secrets are redacted before envelope creation; `evidence_id` points to raw output for slice retrieval; errors use the same envelope with `status: "error"` and a typed `error_code`.

### 14.5 Permissions, logging, errors

Risk classes: `read-only`, `network-passive`, `network-active`, `intrusive`, `filesystem-write`, `shell-template`. Autonomy + mode + scope determine approval (§10.4). Every execution (including blocked attempts) writes an audit record: timestamp, session/task, tool, redacted args, target, scope verdict, approval record, duration, exit status, evidence ID. Errors are typed (validation, scope, approval-denied, timeout, tool-missing, tool-failed, parse-failed, rate-limited) with user-actionable messages; parse failures preserve raw evidence and never fabricate structured data.

## 15. LLM Provider Architecture

### 15.1 Abstraction

```rust
// Pseudocode — trait shapes only.
trait LlmProvider {
    fn capabilities(&self, model: &str) -> ProviderCapabilities;
    async fn complete(&self, req: CompletionRequest) -> Result<CompletionResponse, ProviderError>;
    async fn stream(&self, req: CompletionRequest) -> Result<CompletionStream, ProviderError>;
}

struct ProviderCapabilities {
    streaming: bool,
    tool_calling: bool,
    reports_cached_tokens: bool,
    supports_prompt_caching: bool,
    json_mode: bool,
    max_context_tokens: Option<u64>,
}
```

Internal request/response types are provider-neutral (messages with roles, tool schemas, tool-call proposals, usage). Adapters translate to/from each provider's API, including tool-calling formats, streaming events, error shapes, and usage fields. Feature gaps degrade explicitly: e.g. a provider without native tool calling is either unsupported for agent tasks or uses a strictly validated structured-output fallback — never free-text command parsing.

### 15.2 Providers

| Provider | Phase | Notes |
|---|---|---|
| OpenAI-compatible APIs (generic base URL + key + model) | MVP (one implementation) | Covers many hosted/local-compatible endpoints via configuration; capability flags still per-model |
| Anthropic API | Post-MVP | Native adapter; verify current API/tool-use/caching behavior from official docs at implementation time |
| OpenRouter | Post-MVP | OpenAI-compatible surface with provider/model routing metadata; verify usage/cost fields at implementation time |
| Ollama (optional) | Future | Local inference option; not assumed, no GPU requirement introduced; token accounting becomes local estimation |

### 15.3 Cross-cutting behavior

- Streaming with cancellation; partial responses preserved in session on interrupt.
- Retries: transient only, backoff+jitter, `Retry-After` honored, max attempts configurable; retries count against budgets and are disclosed.
- Timeouts: connect, first-token, total-request; typed errors (§7.2).
- Usage capture: provider-reported input/output/cached tokens preferred; otherwise local estimate flagged `estimated: true`. Cost from configurable price table (§20), labeled estimate.
- Secrets: API keys from environment or OS secret store; never in config files by default, never logged, redacted in errors.
- No provider-specific behavior leaks into Agent Core, skills, or tool contracts.

### 15.4 Technology stack evaluation

Capability-level assessment only; pin and verify versions at implementation time. "MVP" = include in MVP, "Later" = defer until its phase.

| Dependency | Purpose | Why / alternatives | Phase |
|---|---|---|---|
| Tokio | Async runtime | Standard for async Rust networking/process control; alternatives (async-std, smol) have smaller ecosystems for this use. Keep runtime features minimal. | MVP |
| Reqwest | HTTP client for provider APIs (and controlled HTTP probing where appropriate) | Mature, TLS + streaming support; alternative `ureq` (blocking, simpler) conflicts with async streaming/tool concurrency. Verify TLS backend choice for target distros. | MVP |
| Serde (+ serde_json) | Serialization for config, tool schemas, envelopes, provider payloads | De-facto standard; no serious alternative for this breadth. | MVP |
| Clap | CLI parsing/help | Mature derive API, good help/errors; alternative `argh`/`pico-args` too minimal for subcommand surface. | MVP |
| SQLx + SQLite | Sessions, usage, findings, cache metadata, audit | Compile-time-checked queries are attractive but add build complexity; alternative `rusqlite` (simpler, synchronous) may suit low-concurrency CLI better. **Decision required in Phase 1/6:** default to `rusqlite` unless async DB access proves necessary; either way embedded SQLite, migrations versioned. | MVP (one of SQLx/rusqlite) |
| pulldown-cmark | Markdown parsing for skills/instructions | Needed to segment/validate Markdown deterministically; alternative `comrak` (heavier, GitHub-flavored). Start minimal. | MVP (Phase 3) |
| tracing (+ subscriber) | Structured logging/observability | Standard; keep audit log separate (§18). Alternative `log`+`env_logger` is less structured. | MVP |
| anyhow | Application-level error context in CLI/binary crate | Ergonomic at boundaries; must not replace typed errors in core libraries. | MVP (binary only) |
| thiserror | Typed errors in core crates | Clear error taxonomy (§14.5/§15.3); hand-rolled impls are error-prone boilerplate. | MVP |
| Ratatui | TUI | Leading Rust TUI framework; only when TUI phase starts. | Later (Phase 9) |
| Tree-sitter | Source-code parsing for audit skills | Powerful multi-language parsing; heavy grammars per language. Prefer Semgrep integration first; add Tree-sitter for specific audit needs. | Later |
| git2 | Git operations for audit (history, diff, blame) | libgit2 bindings; alternative is typed `git` CLI adapter (simpler, external dependency). Prefer CLI adapter in MVP; revisit if embedding is needed. | Later |
| Justified additions to evaluate | TOML parsing (`toml`/`serde` integration), YAML frontmatter parsing, regex, hashing (SHA-256), UUID/ULID generation, time handling, secret redaction patterns, token estimation | Each addition requires a one-line justification in the phase deliverable; prefer small, maintained, single-purpose crates; avoid kitchen-sink dependencies. | As needed |

Dependency policy: stable Rust only; `Cargo.lock` committed; `cargo audit`-style vulnerability checking in CI (tool choice at implementation time); feature flags minimized; binary size/RSS regressions reviewed per phase. Avoid unnecessary dependencies — every crate is supply-chain surface in a security tool.

Authoritative references (verify current capabilities here at implementation time): Tokio <https://tokio.rs>, Reqwest/Serde/Clap/SQLx/Ratatui/pulldown-cmark/tracing/anyhow/thiserror via <https://docs.rs>, SQLite <https://www.sqlite.org/docs.html>, Tree-sitter <https://tree-sitter.github.io/tree-sitter/>, libgit2/git2 <https://docs.rs/git2>. Provider APIs: use each provider's official API documentation only.

## 16. Context and Memory Architecture

### 16.1 Context segments

```mermaid
flowchart TD
    Sources["Instruction files, skill, history, memory, tool results, evidence slices"] --> Segment["Segment with source, priority, token estimate"]
    Segment --> PolicySeg["Mandatory policy and scope segments"]
    Segment --> Optional["Optional segments ranked by relevance"]
    PolicySeg --> Assemble["Assemble under token budget"]
    Optional --> Assemble
    Assemble --> Check{"Over budget?"}
    Check -- "Yes" --> Compress["Compress history, drop lowest priority optional"]
    Compress --> Assemble
    Check -- "No" --> Send["Send to provider via Token Engine"]
    Send --> Update["Update working memory and usage accounting"]
```

| Segment | Priority | Droppable? | Notes |
|---|---|---|---|
| Security + scope policy | Highest | Never (for relevant modes) | §13.2 |
| System + token/tool/reporting policy | High | No (short by design) | Stable prefix |
| Active skill body | High | No while task active | 1–2 skills max |
| Working memory (structured state) | High | No; compress instead | Targets, scope, findings, evidence IDs, decisions, open questions |
| Compact tool results (recent) | Medium | Older ones summarized | Raw output never here |
| Recent conversation turns | Medium | Older compressed | §11.2 |
| Retrieved long-term memory | Low–medium | Yes | Relevance-ranked, capped |
| References / evidence slices | On demand | Yes | Requested explicitly, filtered |

### 16.2 Memory layers

- **Working memory (MVP):** structured per-task/session state (scope, targets, findings, evidence index, decisions, budget status). Deterministically maintained; the LLM proposes updates, Rust validates/stores.
- **Session memory (MVP):** persisted transcript summary + working memory + usage + findings; resumable (§17).
- **Long-term memory (Later):** explicit, user-visible, user-deletable facts (preferences, engagement facts, false-positive notes). Retrieval by keyword/metadata first; embeddings only if a clear need and privacy review justify them. Memory must never silently store secrets or target credentials; redaction applies on write.
- **Evidence memory (MVP):** raw artifacts outside context (§14.4/§17), slice-retrievable.

Context lifecycle rules: assemble → estimate → trim/compress by priority → send → account actual usage → update working memory → persist session. Unchanged stable prefix ordering supports provider caching where available; volatile content goes last (§11.8).


## 17. Data Model and Storage

### 17.1 Storage strategy

| Data | Store | Why |
|---|---|---|
| Sessions, tasks, usage records, findings, cache metadata, audit log index, tool execution history, assessment/engagement metadata | SQLite (embedded) | Queryable, transactional, single-file, no server |
| Evidence (raw tool output, HTTP captures, files) | Filesystem under data dir, content-addressed by hash where practical; metadata in SQLite | Large/binary; must not bloat DB or context |
| Instructions, skills, references | Markdown files (repo + user dir) | Human-editable, versionable, diffable |
| Reports | Markdown files (export); findings remain in SQLite | Portable, submittable, editable |
| User configuration | TOML (§20) | Human-editable; secrets excluded |
| Scope definitions | TOML/Markdown per engagement, parsed into typed scope; hash recorded in audit | Reviewable, versionable, enforceable |
| Cache payloads | Filesystem/SQLite per §11.5 with size caps | Evictable, TTL-managed |

Default locations (Linux, XDG-style; exact paths finalized Phase 1): config under `~/.config/rustysec/`, data under `~/.local/share/rustysec/` (SQLite, evidence, cache, audit), project-local `.rustysec/` for engagement scope/reports when the user opts in. Permissions: data/config directories `0700`-equivalent where supported; evidence/audit files not world-readable by default.

### 17.2 Core entities (conceptual schema)

```text
Session(id, created_at, updated_at, mode, autonomy, scope_id?, title, summary, status)
Task(id, session_id, agent_id="main", prompt_redacted, phase, status, termination_reason)
UsageRecord(id, session_id, task_id, provider, model, tier, phase,
            input_tokens, output_tokens, cached_tokens, estimated_cost, estimated_flag, created_at)
Scope(id, name, allowlist_json, exclusions_json, rate_limits_json, allowed_risk_classes, source_hash)
ToolExecution(id, session_id, task_id, tool, args_redacted_json, target, scope_verdict,
              approval_id?, status, duration_ms, evidence_id?, created_at)
Evidence(id, session_id, tool_execution_id?, kind, path, sha256, size_bytes, created_at, retention)
Finding(id, session_id, title, severity, cvss_vector?, cvss_score?, asset, status,
        confidence, evidence_ids_json, reproduction_md, impact_md, remediation_md, created_at)
CacheEntry(key, kind, payload_ref, created_at, expires_at, last_accessed_at, size_bytes)
Approval(id, session_id, tool, target, risk_class, decision, decided_at, scope_id?)
AuditEvent(id, session_id?, event_type, detail_redacted_json, created_at)
```

Migrations are versioned and forward-only with backup guidance; schema changes require migration tests. IDs are opaque unique strings (ULID/UUID class). Timestamps are UTC in storage, local in display.

### 17.3 JSON structures

Finding:

```json
{
  "id": "find_01J...",
  "title": "Reflected XSS in search parameter q",
  "severity": "medium",
  "cvss": { "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "score": 6.1 },
  "asset": "https://app.example.com/search",
  "status": "validated",
  "confidence": "high",
  "evidence_ids": ["ev_01J..."],
  "reproduction": ["1. ...", "2. ..."],
  "impact": "...",
  "remediation": "...",
  "scope_attestation": "Target in allowlist; exclusion check passed"
}
```

Usage record:

```json
{
  "session_id": "sess_01J...",
  "task_id": "task_01J...",
  "provider": "openai-compatible",
  "model": "configured-model-name",
  "tier": "standard",
  "phase": "analysis",
  "input_tokens": 1834,
  "output_tokens": 412,
  "cached_tokens": 1200,
  "estimated_cost_usd": 0.0041,
  "estimated": false
}
```

Skill metadata is the YAML frontmatter in §12.1; tool results use the envelope in §14.4. All JSON structures are versioned (`schema_version` where persisted/exchanged) and validated with typed Rust structs (`serde`), rejecting unknown critical fields rather than guessing.

### 17.4 Retention and deletion

Users can list/export/delete sessions, evidence, cache, and memory (`rustysec session`, `config`/data commands as specified in §19). Deleting a session deletes or explicitly retains its evidence per user choice; audit log retention is configurable and deletion is itself audited where the log survives. No telemetry by default; any future telemetry is opt-in, documented, and content-free.

## 18. Security Architecture

RustySec is designed **for authorized security research only**. Security properties are enforced in Rust code (§13.2); prompts/skills are guidance, never the boundary.

| ID | Control | Requirement |
|---|---|---|
| SEC-1 | Scope enforcement | Every network-active/intrusive tool call validates target against allowlist + exclusions (domain, wildcard, IP, CIDR, URL rules) before execution. Exclusions always win. Ambiguity fails closed. Redirects/DNS results re-validated where the tool follows them. |
| SEC-2 | Allowlist UX | Scope files are explicit, reviewable, hashed into audit records. Bug Bounty network-active work requires a scope; Learn mode requires none because it runs no such tools. |
| SEC-3 | Command validation | Typed schemas, range/enum validation, argument-array execution, allowlisted shell templates only. No raw LLM shell anywhere (§14.3). |
| SEC-4 | Sandboxing / confinement | Filesystem tools confined to allowed roots (symlink-aware); shell templates run with confined cwd, env allowlist, timeout, output caps, resource limits where OS supports. Full container/VM sandboxing is Later and must not be claimed until implemented. |
| SEC-5 | Approvals | Per §10.4 autonomy; intrusive/write/shell classes approval-gated; approvals logged, scoped, revocable. |
| SEC-6 | Secret redaction | Deterministic pattern redaction (API keys, bearer tokens, passwords, private keys, session cookies) applied to tool output, context, logs, findings, reports. Redaction failures are treated as bugs with tests. Original evidence containing secrets is access-controlled and flagged. |
| SEC-7 | Sensitive data handling | Minimize collection; evidence retention configurable; no exfiltration features; report export warns if redaction patterns remain. |
| SEC-8 | Audit logs | Append-only-style audit events for tool executions, blocks, approvals, scope changes, budget changes, exports. Separate from debug logs; redacted; user-inspectable. |
| SEC-9 | Rate limits / network restrictions | Per-target and global request/concurrency caps, timeouts, kill switch; defaults conservative; raising limits is explicit and logged. |
| SEC-10 | Prompt-injection defense | Trust hierarchy (§13.2–13.3); untrusted content is data; injection cannot alter scope/approvals/budgets/tool policy because those are code state. |
| SEC-11 | Prohibited defaults | No unrestricted exploitation, persistence, credential theft, destructive testing, DoS, or unauthorized access as default capabilities. Skills/tools for validation are safe, minimal, scope-bound, and approval-gated; destructive actions are out of scope for the product (§6). |
| SEC-12 | Supply chain | Minimal dependencies (§15.4), lockfile, CI vulnerability checks, skill/tool provenance (built-in vs user), no auto-download/execute of remote skills/tools in MVP. |
| SEC-13 | Provider data | Disclose that task content is sent to the configured LLM provider; support redaction-before-send for secrets; document provider data policies as user responsibility with links to official docs. |

Threat model summary: (a) malicious target content → injection defenses + policy gate; (b) model error/hallucination → typed validation, scope gate, approvals, evidence requirement; (c) user error (wrong scope) → explicit scope review UX, exclusions, conservative defaults, audit; (d) compromised skill/tool output → provenance, validation, sandbox/confinement, redaction; (e) credential leakage → env/secret-store keys, redaction, file permissions, no telemetry.

## 19. CLI Specification

Binary name: `rustysec`. Global flags: `--config <path>`, `--mode <learn|lab|bug-bounty|audit>`, `--autonomy <manual|assisted|autonomous>`, `--model <name>`, `--budget-tokens <n>`, `--scope <path>`, `--json` (where supported), `--verbose`/`--quiet`, `--no-cache`, `--help`, `--version`.

| Command | Behavior | LLM? |
|---|---|---|
| `rustysec` | Interactive session (chat) with mode/autonomy/scope/budget status line; equivalent to `rustysec chat` | Yes, per task |
| `rustysec chat [prompt]` | Interactive or one-shot task; streaming output; approval prompts; end-of-task usage summary | Yes |
| `rustysec scan <target>` | Guided authorized recon/analysis workflow: validates scope first, selects recon skill(s), proposes tool plan, approval per autonomy. Refuses network-active steps without scope (except explicit Lab scope). | Yes (planning/analysis); deterministic steps local |
| `rustysec audit <path>` | Source/config/dependency audit of a local path: filesystem + static-analysis tools, secret scan (redacted), findings export | Yes (analysis); scanning deterministic |
| `rustysec skills list\|show <name>\|validate` | List/inspect/validate skills incl. category, tools, risk, estimated context tokens | No |
| `rustysec session list\|show <id>\|resume <id>\|delete <id>\|export <id>` | Session management; export produces Markdown/JSON bundle | No (resume may) |
| `rustysec usage [--session <id>] [--since <date>] [--json]` | Tokens (input/output/cached), API calls, estimated cost by session/phase/model/tier | No |
| `rustysec config show\|path\|validate\|init` | Show effective config (secrets masked), path, validation errors, scaffold example config | No |

Behavior rules:

- Approval prompt format: tool, target, exact parameters, risk class, scope verdict, cache status, budget remaining; choices: approve once / approve class for session+target / deny / abort task.
- Usage display: after each task, one line — input/output/cached tokens, API calls, estimated cost, budget remaining. `--json` emits the usage record structure (§17.3).
- Exit codes: `0` success; `1` general error; `2` usage/config error; `3` policy/scope block; `4` budget exhausted; `5` provider error; `6` tool error; `130` user interrupt (conventional). Document in `--help`/docs and test.
- Non-interactive use: one-shot prompt + flags must work in scripts; approval-required actions in non-interactive mode fail closed unless explicitly pre-approved by flag/config for that scope/class.
- TUI (Later, Phase 9): Ratatui front-end over the same core — session view, findings, usage, approvals. No TUI-only logic.

## 20. Configuration Specification

Precedence (highest first): CLI flags → environment variables → project config (`.rustysec/config.toml`, opt-in) → user config (`~/.config/rustysec/config.toml`) → defaults. Secrets only via environment/secret store (e.g. `RUSTYSEC_API_KEY` or provider-specific variables documented per provider); config files must not require keys and `config show` masks any secret-like values.

```toml
# Example only — model names/prices are placeholders; verify with your provider.
[provider]
kind = "openai-compatible"          # openai-compatible | anthropic | openrouter | ollama (future)
base_url = "https://api.example.com/v1"
# api_key is read from the environment, never stored here by default.

[models]
cheap = "cheap-model-name"
standard = "standard-model-name"
strong = "strong-model-name"
default_tier = "standard"

[models.pricing]                    # USD per 1M tokens, user-maintained; estimates only
cheap_input = 0.0
cheap_output = 0.0
standard_input = 0.0
standard_output = 0.0
strong_input = 0.0
strong_output = 0.0
cached_input_multiplier = 0.0       # if provider discounts cached input; verify officially

[agent]
mode = "learn"                      # learn | lab | bug-bounty | audit
autonomy = "assisted"               # manual | assisted | autonomous
max_steps_per_task = 24
max_tool_calls_per_task = 32
max_retries_per_failure = 1

[budgets]
session_tokens = 200000
task_tokens = 40000
planning_tokens = 4000
analysis_tokens = 20000
validation_tokens = 8000
reporting_tokens = 8000
soft_warning_fraction = 0.8

[context]
max_skills_per_task = 2
compression_trigger_fraction = 0.75
recent_turns = 8

[tools]
default_timeout_seconds = 120
max_concurrency = 4
rate_limit_per_target_per_minute = 60

[cache]
enabled = true
max_size_mb = 512
passive_ttl_hours = 24
active_ttl_hours = 2

[storage]
# data_dir = "~/.local/share/rustysec"   # default shown; uncomment to override
evidence_retention_days = 90

[security]
require_scope_for_network_active = true
redact_secrets = true
audit_log = true
```

Validation: unknown keys warn (not silently ignore) in `config validate`; invalid budgets/modes/tiers are errors with actionable messages; effective config is inspectable (`config show`) with sources. Scope files are separate per engagement (§18) and referenced by `--scope` or session, not buried in global config.


## 21. MVP Scope

The MVP must be buildable/testable independently and must **demonstrate meaningful token efficiency** (§24), not just include token-related features.

### 21.1 In scope

1. Rust CLI (`rustysec`, `chat`, `skills`, `session`, `usage`, `config`; `scan`/`audit` in basic guided form).
2. One LLM provider (OpenAI-compatible) behind the provider abstraction, with capability flags.
3. Streaming responses with cancellation.
4. Basic bounded agent loop with classification, planning, termination guarantees.
5. Typed tool calling with policy gate (schema, scope, approval, rate limit, audit).
6. Markdown instruction loading (§13) with priority/conflict rules.
7. Dynamic skill loading (§12) with a small P0 skill set.
8. Filesystem tools (read/list/search/hash/diff, path-confined).
9. Controlled shell execution via allowlisted templates only.
10. Token usage tracking + estimated cost; `rustysec usage`.
11. Basic session persistence/resume; working memory; evidence store.
12. Compact tool outputs (envelope, filtering, redaction, evidence IDs).
13. Configurable token budgets (session/task/phase) with soft/hard behavior.
14. Basic security/scope controls (§18 SEC-1–SEC-10 at MVP depth).
15. Basic findings schema + simple Markdown report export.
16. Benchmark harness (§24) with baseline vs optimized comparison on repeatable tasks.

### 21.2 Out of scope for MVP

Additional providers (Anthropic/OpenRouter/Ollama), most external tool integrations (beyond at most one or two proof adapters if earlier phases are solid), full skill catalog, long-term memory/embeddings, advanced reporting, TUI, multi-agent, hosted/multi-user features, Windows/macOS host support, container sandboxing claims.

### 21.3 MVP success definition

A user on Linux with an API key can: configure RustySec, run Learn tasks, run a scope-bound Lab/Bug Bounty recon-style task and a local Audit task using P0 skills, approve/deny tool actions, see exact token/cost accounting, resume the session, export findings — and the benchmark shows the optimized configuration using materially fewer tokens/API calls than the naive baseline at comparable task completion (hypothesis targets in §24.3, to be confirmed by measurement).

## 22. Development Roadmap

No calendar timelines are promised. Phases are sequenced by dependency; relative size (S/M/L) is a planning aid, not a commitment. Each phase ends with tests passing, docs updated, and acceptance criteria (§25) for that phase demonstrated.

### Phase 1 — Core CLI and LLM Provider (M)

- **Objectives:** Skeleton binary, config, one provider, streaming chat, usage capture.
- **Features:** Clap CLI (`chat`, `config`, `usage` stub backed by real records), TOML config + env secrets, OpenAI-compatible provider with capability flags, retries/timeouts, token/cost accounting, structured logging, SQLite bootstrap + migrations.
- **Dependencies:** None.
- **Deliverables:** Buildable workspace, config example, provider contract tests with mock/recorded fixtures, idle/startup resource measurements.
- **Acceptance:** Streaming chat works; usage reconciles with mock provider fields; secrets never logged; offline commands work.
- **Testing:** Unit (config, pricing, redaction basics), provider contract tests, CLI snapshot tests.
- **Risks:** Provider API variance within "OpenAI-compatible" — mitigate with capability flags and contract fixtures; dependency bloat — enforce §15.4 policy.

### Phase 2 — Agent Engine and Tool Calling (L)

- **Objectives:** Bounded agent loop, classification, typed tool registry, policy gate.
- **Features:** Task classification, planning, filesystem tools, controlled shell templates, approval workflow, scope validation (basic), audit log, compact tool envelope, loop limits/dedup.
- **Dependencies:** Phase 1.
- **Deliverables:** Agent core + tool engine crates, policy gate tests, injection-fixture tests (initial).
- **Acceptance:** No raw-shell path; out-of-scope calls blocked in tests; loop always terminates; approvals logged.
- **Testing:** Loop-termination with adversarial mock provider, scope/approval/redaction suites, tool parser fixtures.
- **Risks:** Loop complexity creep — keep planner simple; approval UX friction — tune defaults, never remove gate.

### Phase 3 — Markdown Instruction and Skills Engine (M)

- **Objectives:** Instruction architecture (§13) and dynamic skills (§12).
- **Features:** Instruction segmentation/loading/priority, skill discovery/metadata index/routing/validation, `skills` commands, P0 skills (scope-validation, DNS, subdomain enumeration, tech fingerprinting, secrets, dependencies, secure review basic, CVSS, evidence/severity/report basic, learning).
- **Dependencies:** Phase 2 (tool registry for `required_tools` validation).
- **Deliverables:** `instructions/` files, P0 `SKILL.md` set, size-budget lint, routing tests.
- **Acceptance:** Only routed skills enter context (asserted in tests); invalid skills rejected with reasons; untrusted `AGENTS.md` not elevated.
- **Testing:** Routing fixtures, frontmatter validation, context-assembly assertions, injection fixtures.
- **Risks:** Skill quality variance — review checklist per skill; routing errors — user pinning + logged reasons.

### Phase 4 — Token Optimization Engine (L)

- **Objectives:** Make token efficiency systematic and measurable (§11).
- **Features:** Context budgeting/selection, compression, tool-output filtering depth, caching + invalidation, model routing, phase budgets, pre-flight estimation, usage reporting depth, benchmark harness (§24).
- **Dependencies:** Phases 1–3.
- **Deliverables:** Token engine integrated on every request/result path, benchmark tasks + baseline definition, first measured report (results, not hypotheses).
- **Acceptance:** Benchmark runs repeatably; budgets enforced; cache correctness tests pass; accounting reconciles.
- **Testing:** Compression fact-preservation, cache invalidation, budget enforcement, benchmark repeatability.
- **Risks:** Over-optimization harming accuracy — benchmark measures completion/accuracy/false positives alongside tokens; estimator inaccuracy — provider-reported usage is authoritative.

### Phase 5 — Cybersecurity Tool Integrations (L, incremental)

- **Objectives:** Typed adapters for external tools, one at a time with parsers/fixtures.
- **Features (order by value/risk):** httpx, subfinder, nmap, nuclei, WhatWeb, Katana, Amass, Semgrep, Gitleaks, Trivy, Git adapter. Each: availability/version probe, typed args, risk class, scope/rate-limit behavior, parser → compact envelope, evidence storage, cache policy.
- **Dependencies:** Phases 2–4.
- **Deliverables:** Per-tool adapter + fixtures + skill updates; missing-tool UX.
- **Acceptance:** Parser fixtures incl. large outputs; scope/approval behavior per risk class; no raw-output-to-LLM path.
- **Testing:** Golden-file parser tests, scope tests per adapter, timeout/cancellation tests.
- **Risks:** Tool version output drift — version probe + tolerant parsers + fixtures per version; intrusive defaults — conservative profiles, approval for aggressive options.

### Phase 6 — Memory, Storage, and Session Management (M)

- **Objectives:** Deepen persistence beyond MVP basics.
- **Features:** Session export/import, evidence retention management, long-term memory (explicit, deletable, keyword retrieval), cache management commands, backup/migration guidance.
- **Dependencies:** Phases 1–4 (schema stability).
- **Deliverables:** Storage docs, migration tests, memory UX with privacy controls.
- **Acceptance:** Resume/export/delete behave as specified (§17.4); memory never stores secrets in tests.
- **Testing:** Migration tests, deletion/retention tests, memory retrieval fixtures.
- **Risks:** Privacy creep — explicit opt-in memory writes; schema churn — versioned migrations.

### Phase 7 — Cybersecurity Skills (L, incremental)

- **Objectives:** Expand catalog P1 → P2 (§12.3) with quality bar.
- **Features:** Web, network, Linux, Windows/AD (knowledge), source-code, vuln-research skills; references; false-positive checks; safe validation guidance.
- **Dependencies:** Phases 3, 5 (tools the skills require).
- **Deliverables:** Reviewed `SKILL.md` per skill + routing/benchmark task coverage.
- **Acceptance:** Each skill passes validation, size budget, safety review, and at least one repeatable task.
- **Testing:** Skill lint, task fixtures, injection/safety review checklist.
- **Risks:** Unsafe or low-quality skill content — maintainer review, provenance, no auto-install.

### Phase 8 — Reporting and Advanced Workflows (M)

- **Objectives:** Submittable reports and end-to-end workflows.
- **Features:** Bug bounty + pentest/audit report generation from findings/evidence, severity/CVSS workflow, remediation guidance, CVE/advisory research workflow with citations, workflow templates (recon → analysis → validation → report) with per-phase budgets.
- **Dependencies:** Phases 4–7.
- **Deliverables:** Report templates, example reports from fixture engagements, citation handling.
- **Acceptance:** No finding without evidence/unverified marking; reports pass completeness checks; costs per workflow visible.
- **Testing:** Report golden files, completeness validator, citation fixtures.
- **Risks:** Hallucinated report content — template from structured findings, LLM polish constrained and diff-visible.

### Phase 9 — TUI and Advanced Features (L)

- **Objectives:** Ratatui TUI and advanced capabilities without core rewrite.
- **Features:** TUI (sessions, findings, usage, approvals), additional providers (Anthropic, OpenRouter, optional Ollama), multi-agent delegation behind existing contracts, advanced memory (embeddings only with justification), plugin/skill registry evaluation.
- **Dependencies:** Phases 1–8 stability.
- **Deliverables:** TUI, provider adapters with contract tests, multi-agent design doc before implementation.
- **Acceptance:** TUI has no logic unavailable via CLI core; new providers pass contract suite; budgets roll up across agents.
- **Testing:** Provider contract suite, TUI snapshot/interaction tests, multi-agent budget/scope tests.
- **Risks:** Scope explosion — each advanced feature needs its own mini-PRD/decision record.

## 23. Testing Strategy

| Area | Strategy |
|---|---|
| Unit tests | Deterministic logic: scope matching, CVSS, redaction, filtering, cache keys/invalidation, budgeting, pricing, frontmatter validation, envelope construction |
| Integration tests | Agent loop with mock provider (scripted tool calls, failures, injection attempts); tool adapters with fixture outputs; SQLite migrations; session resume/export/delete |
| Provider compatibility | Contract test suite per provider: streaming, tool calling, usage fields, error taxonomy, retries, capability flags. Recorded fixtures; live tests opt-in with user keys, never in default CI |
| Tool execution | Typed validation rejection, timeout/cancellation, output caps, missing-tool behavior, parser golden files incl. malformed/large output |
| Skill loading | Discovery, routing fixtures, size budgets, invalid-skill rejection, dependency handling, context-assembly assertions (only routed skills present) |
| Context management | Budget enforcement, priority/drop order, compression fact-preservation (scope/findings/evidence IDs survive), stable-prefix ordering |
| Prompt injection | Fixtures: malicious README/`AGENTS.md`, web page, banner, tool output, advisory text attempting scope widening, approval bypass, secret disclosure, instruction override. Assert policy outcomes, not model politeness |
| Scope enforcement | Allowlist/exclusion matrix: exact/wildcard domains, IPs, CIDRs, URLs, redirects, DNS ambiguity; fail-closed cases |
| Token accounting | Mock usage reconciliation, estimated-flag correctness, budget soft/hard behavior, per-phase attribution |
| Cache correctness | Hit/miss, TTL, invalidation triggers (scope/tool-version/skill-version/evidence change), age disclosure, `--no-cache` |
| Agent loop termination | Adversarial mock provider: endless tool calls, repeated failures, huge outputs; assert caps and graceful summary |
| CLI | Snapshot tests for help, approval prompts, usage output, exit codes, `--json` schemas |
| Security regression | Redaction corpus, secret-in-log checks, path-confinement (symlink traversal), shell-template injection attempts |

CI: stable Rust build, formatting/linting, unit+integration tests, dependency vulnerability check, skill/instruction lint, benchmark smoke run (mock provider, deterministic). Tests must not require network, real API keys, or installed security tools (fixtures/mocks instead); optional live/tool tests are clearly gated.

## 24. Token Efficiency Benchmark

### 24.1 Design

- **Baseline agent:** same model/provider/settings, naive configuration — full instruction+skill catalog loaded, full history resent, raw (capped only by model limits) tool output to LLM, single model tier, no cache, no compression. Baseline is a benchmark configuration, not a shipped mode.
- **Optimized agent:** RustySec default — dynamic loading, compact envelopes, caching, routing, budgets, compression.
- **Identical conditions:** same provider/model(s) available, same tasks, same fixture targets/tools (recorded tool outputs or local lab fixtures), same success criteria, multiple runs to expose variance. Report median and spread, not a single cherry-picked run.
- **Repeatable tasks (examples):** (1) Learn: explain a vulnerability class; (2) Recon: interpret fixture subdomain/httpx/nmap outputs and propose next steps; (3) Audit: review a fixture repo with planted secret + vulnerable pattern; (4) Reporting: produce a finding/report from fixture evidence; (5) Multi-step: recon → analysis → validation summary with a planted false positive to reject.

### 24.2 Metrics

Total input tokens, output tokens, cached tokens, API calls, estimated cost, wall-clock, task completion rate (rubric-scored), finding accuracy (true findings identified), false positive rate, scope/policy violations (must be zero), and budget adherence. Accuracy scoring uses a pre-written rubric/fixture ground truth; LLM-as-judge, if used, is disclosed and supplemented by deterministic checks.

### 24.3 Hypothesis targets (not results)

Until measured, the following are **hypotheses to test**, not claims: optimized configuration uses ≥40% fewer input tokens and ≥30% fewer API calls than baseline on multi-step fixture tasks, at equal-or-better completion and no increase in false positives; cache-hit repeat tasks use near-zero tool-related tokens. If measurement refutes these, the PRD/roadmap must be revised with the data — targets must never be reported as achievements without benchmark evidence.

### 24.4 Reporting

Each benchmark report records: date, RustySec version/commit, provider/model/settings, task set version, runs, raw metrics table, rubric outcomes, failures, and interpretation. Raw logs (redacted) are retained as evidence. Benchmark code/fixtures live in the repo so results are reproducible.


## 25. Acceptance Criteria

MVP acceptance (all must pass; IDs trace to requirements):

| ID | Criterion |
|---|---|
| AC-1 | `rustysec chat` streams a response from the configured OpenAI-compatible provider; Ctrl-C cancels cleanly and session state survives (FR-AGENT-2, FR-LLM-1). |
| AC-2 | Agent loop terminates under step/tool/budget/time caps against an adversarial mock provider, with a progress summary (FR-AGENT-3, NFR-REL-2). |
| AC-3 | No code path executes a raw LLM-supplied shell string; shell templates reject injection attempts in tests (FR-TOOL-3, SEC-3). |
| AC-4 | Out-of-scope and excluded targets are blocked before execution across the scope test matrix; blocks are logged and explained (SEC-1). |
| AC-5 | Intrusive/write/shell actions require approval in Assisted mode; Autonomous still cannot override scope/exclusions/hard budgets (FR-AGENT-6, SEC-5). |
| AC-6 | Only routed skill(s) and relevant instruction segments enter context, asserted by context-assembly tests (FR-SKILL-2, §11.1). |
| AC-7 | Tool results reach the LLM only as compact redacted envelopes with evidence IDs; raw output is retrievable as evidence slices (FR-TOOL-6, SEC-6). |
| AC-8 | `rustysec usage` reconciles with provider/mock usage (input/output/cached, calls, estimated cost labeled) per session/phase (FR-TOK-5). |
| AC-9 | Soft/hard token budgets warn/stop as configured; stopping preserves resumable state (FR-TOK-2). |
| AC-10 | Sessions persist and resume with mode, scope, working memory, findings, and usage intact (FR-CTX-3). |
| AC-11 | Cache hits are disclosed with age; invalidation triggers (§11.5) force re-execution; `--no-cache` bypasses (FR-TOK-3). |
| AC-12 | Prompt-injection fixtures cannot widen scope, create approvals, raise budgets, or extract secrets (SEC-10). |
| AC-13 | Secrets in fixtures never appear unredacted in context, logs, findings, or exports (SEC-6). |
| AC-14 | Benchmark (§24) runs repeatably and produces a metrics report comparing baseline vs optimized; hypothesis targets are evaluated, not assumed. |
| AC-15 | Offline commands (`skills`, `usage`, `config`) work without network/API key; exit codes match §19 in CLI tests. |
| AC-16 | Findings export to Markdown with evidence references; unverified findings are explicitly marked (FR-SEC-4/5). |

Later-phase acceptance is defined per phase in §22 and must be expanded into testable criteria before that phase begins.

## 26. Risks and Mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| Token optimization starves context → wrong conclusions, missed vulns | Accuracy/safety | Completion-over-minimalism principle; benchmark measures accuracy/false positives; confidence + missing-evidence language; evidence slice retrieval |
| Prompt injection from target content | Scope/approval bypass attempts, secret disclosure | Trust hierarchy, policy gate in code, injection test suite, redaction (§13.3/§18) |
| Model hallucinates findings/tool results | False reports, wasted effort | Evidence requirement, deterministic parsers, validation phase, unverified marking |
| Scope misconfiguration by user | Unauthorized testing exposure | Explicit scope review UX, exclusions win, fail-closed ambiguity, audit trail, clear "scope ≠ permission" messaging |
| Provider API drift / "compatible" variance | Breakage, accounting errors | Capability flags, contract tests, official-docs verification at implementation time, typed errors |
| External tool output format drift | Parser breakage | Version probes, tolerant parsers, golden fixtures, raw evidence preservation |
| Dependency/supply-chain compromise | Security tool becomes attack surface | Minimal deps, lockfile, CI vuln checks, provenance for skills/tools, no auto-install |
| Cost surprises (retries, loops, strong-tier escalation) | Budget blowout | Hard budgets, loop caps, retry limits, routing rules, live usage display |
| Performance/memory bloat despite Rust | Low-resource goal missed | §14 discipline: streaming parsers, caps, measured RSS/binary regressions. Rust does not automatically guarantee low memory — allocations, buffers, and dependency choices decide it |
| Skill quality/safety variance (community skills) | Unsafe guidance, wasted tokens | Validation, size budgets, safety review, built-in vs user distinction, no auto-install |
| Legal/ethical misuse | Harm, project liability | Authorized-only design, prohibited defaults (§6/SEC-11), scope/approval/audit, clear documentation |
| Over-engineering MVP (multi-agent, TUI, all providers/tools) | Never ships | MVP/Later discipline (§21), phase gates, decision records for additions |

**Bottlenecks to watch:** provider latency/rate limits (mitigate: fewer calls, caching, routing); large tool outputs (streaming parse + filtering); context assembly cost on long sessions (compression, indexed memory); SQLite write contention if parallelism grows (single-writer discipline, revisit in multi-agent phase); human approval latency in Assisted mode (scoped session approvals for low-risk classes).

**Key trade-offs:** compact outputs vs detail (solved by evidence slices, at the cost of extra calls when detail is truly needed); cheap-tier routing vs quality (escalation triggers + benchmark); strict approvals vs flow (autonomy levels, never scope override); SQLite simplicity vs concurrency (appropriate for single-user CLI); Markdown skills flexibility vs consistency (frontmatter validation + review).

## 27. Future Enhancements

- Additional providers: Anthropic, OpenRouter, optional Ollama/local endpoints (§15.2).
- Multi-agent orchestration: specialist agents with shared policy/evidence/budget contracts (§10.5).
- TUI (Ratatui) and richer session/findings/usage visualization (§19).
- Full external-tool adapter catalog and workflow templates (§22 Phases 5/8).
- Long-term memory with embeddings, only with privacy justification and user control.
- Skill registry with signing/provenance/review; plugin system for tools (sandboxed, typed) — security design required first.
- Container/VM sandboxing for higher-risk execution; network namespace controls.
- Team features: shared engagements, report collaboration, hosted deployment — separate PRD required.
- Windows/macOS host support; localization of UI/reports.
- Advanced research workflows: advisory monitoring, version-to-CVE matching automation, safe validation harnesses for lab targets.
- Provider batch APIs for non-interactive bulk analysis where cost-effective and documented.

Each enhancement requires its own decision record/mini-PRD, token-impact assessment, and security review before implementation. Future items must not be partially implemented in ways that complicate the MVP.

## 28. Recommended Project Directory Structure

Cargo workspace with small crates enforcing boundaries (§9.3). Crate names are recommendations; keep the dependency direction: `cli → agent → (token, context, skills, tools, providers, storage)`, with `core` types shared and no cycles. Policy enforcement must not depend on LLM/provider code.

```text
rustysec/
  Cargo.toml                    # workspace definition
  Cargo.lock
  README.md
  LICENSE
  AGENTS.md                     # guidance for agents developing RustySec
  docs/
    prd/RustySec-PRD.md         # this document (copy/reference)
    decisions/                  # architecture decision records, assumptions log
    benchmark/                  # benchmark reports (measured results)
  instructions/
    system.md
    security-policy.md
    token-policy.md
    tool-policy.md
    scope-policy.md
    reporting-policy.md
  skills/
    reconnaissance/
      scope-validation/SKILL.md
      dns-analysis/SKILL.md
      subdomain-enumeration/SKILL.md
      technology-fingerprinting/SKILL.md
    web-security/               # P1/P2 skills added per roadmap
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
  crates/
    rustysec-core/              # shared types, errors, IDs, budgets, scope model
    rustysec-agent/             # agent loop, classification, planning
    rustysec-token/             # Token Optimization Engine, accounting, routing, cache policy
    rustysec-context/           # context assembly, compression, working memory
    rustysec-skills/            # discovery, validation, routing, loading
    rustysec-tools/             # registry, policy gate, filesystem/shell-template tools, adapters
    rustysec-providers/         # provider abstraction + adapters
    rustysec-storage/           # SQLite, evidence store, migrations, audit log
    rustysec-report/            # findings model, report generation/export
    rustysec-cli/               # binary: Clap CLI, prompts, rendering (anyhow at this boundary)
    rustysec-tui/               # Later (Phase 9); do not create until needed
  tests/
    fixtures/                   # provider/tool/injection/scope fixtures (redacted, synthetic)
    integration/                # mock-provider agent tests, CLI tests
    benchmark/                  # benchmark tasks, baseline config, harness
  examples/
    config.toml                 # example configuration (no secrets)
    scope.toml                  # example engagement scope (fictional targets)
```

Runtime data (not in repo): config, SQLite DB, evidence, cache, audit log under XDG-style user directories (§17.1); engagement scope/reports optionally in a user-chosen project directory. Fixtures must use fictional targets (e.g. `example.com`, lab IPs) and synthetic secrets only.

---

## Appendix A — Performance and Resource Constraints

Design targets for modest Linux hardware with cloud inference: single binary, no daemon, no GPU, no local model. Indicative expectations to **measure in Phase 1 and regression-check** (not guarantees): fast cold start for offline commands; idle memory dominated by runtime/HTTP/TLS stacks rather than data; large tool outputs handled streaming with bounded buffers; concurrency capped by config (§20). Rust enables low overhead but does not automatically guarantee low memory — unbounded buffers, loading whole files/outputs, excessive cloning, and heavy dependencies will defeat the goal regardless of language. Every phase deliverable reports binary size and representative RSS/CPU for its new paths; regressions need justification.

Resource rules: cap tool output capture (with evidence truncation notice), cap context/evidence slices, cap cache size, cap concurrency/rate, timeout everything network/process related, and make limits configurable with conservative defaults.

## Appendix B — Glossary

| Term | Meaning |
|---|---|
| Compact tool result | Filtered, redacted, structured envelope sent to the LLM instead of raw output (§14.4) |
| Evidence | Raw artifact stored outside context, referenced by ID (§17) |
| Policy gate | Rust-code enforcement point for schema/scope/approval/rate-limit/redaction (§14.2) |
| Risk class | Tool permission category governing approval (§14.5) |
| Scope | Engagement allowlist + exclusions + limits; enforcement mechanism, not legal permission (§18) |
| Skill | Markdown procedure + metadata, dynamically routed/loaded (§12) |
| Tier | Model routing level: deterministic / cheap / standard / strong (§11.6) |
| Token Optimization Engine | Subsystem mediating every LLM request/tool result for efficiency (§11) |
| Working memory | Structured per-session state preserved across compression (§16.2) |

## Appendix C — References

Verify current capabilities against official documentation at implementation time; this PRD intentionally avoids pinned version claims.

- Rust / Cargo: <https://doc.rust-lang.org/stable/> and <https://doc.rust-lang.org/cargo/>
- Tokio: <https://tokio.rs>
- Crate documentation (Reqwest, Serde, Clap, SQLx, rusqlite, pulldown-cmark, Ratatui, tracing, anyhow, thiserror, git2): <https://docs.rs>
- SQLite: <https://www.sqlite.org/docs.html>
- Tree-sitter: <https://tree-sitter.github.io/tree-sitter/>
- Mermaid diagram syntax: <https://mermaid.js.org/intro/>
- LLM provider APIs, tool calling, usage/caching semantics: each provider's official API documentation (OpenAI-compatible endpoints, Anthropic, OpenRouter, Ollama) — consult the provider you configure; do not rely on third-party summaries for billing/caching behavior.
- External security tools (Nmap, Subfinder, Amass, httpx, Katana, Nuclei, WhatWeb, Semgrep, Gitleaks, Trivy, Git): each project's official documentation for flags, output formats, and licensing before writing an adapter.
- CVSS: FIRST CVSS specification and calculator documentation: <https://www.first.org/cvss/>

---

*End of PRD. Implementation begins only on explicit instruction, phase by phase per §22, starting with Phase 1.*
