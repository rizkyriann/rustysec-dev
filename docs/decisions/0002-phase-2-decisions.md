# Decision record 0002 — Phase 2 (Agent Engine + Tool Calling)

Date: 2026-12-10. Plan: `docs/phase-2-plan.md` (approved by Rizky with
"setuju dan lanjut build"). Decisions D2-1…D2-14 implemented with the
plan's recommended defaults:

| ID | Decision | Implemented as |
|---|---|---|
| D2-1 | Bounded single ReAct loop | `rustysec-agent`: one loop, deterministic working-memory checklist, no planner LLM call |
| D2-2 | Deterministic classification first | Rule-based classifier (incl. Indonesian markers); ambiguous prompts may use one cheap-model JSON fallback, ≤200 output tokens, charged to `planning` |
| D2-3 | Five read-only fs tools | `fs_list`, `fs_read`, `fs_search`, `fs_hash`, `fs_diff`; no write tools |
| D2-4 | Git read-only shell templates | `shell_template` with `git_status`/`git_diff`/`git_log`, argv execution, env allowlist, pager/external-diff/fsmonitor neutralized |
| D2-5 | Approval UX y/s/n/a | `y` once, `s` session class+target, `n` deny (default), `a` abort; non-interactive fails closed unless `--approve-class` |
| D2-6 | Scope | Filesystem roots default to canonicalized cwd + `--root` + `[scope] roots`; network scope file (domain/wildcard/IP/CIDR/URL prefix), exclusions win, ambiguity fails closed |
| D2-7 | SQLite audit, migration 0002 | `tool_executions`, `approvals`, `audit_events`, `evidence`; `security.audit_log = false` is a validation error |
| D2-8 | Evidence files | `<data_dir>/evidence/<session>/<evidence_id>.txt`, dirs 0700, files 0600, capture cap from config, retention inert |
| D2-9 | Context caps | Compact `tool-result/v1` envelopes only; older envelopes collapse to one-line summaries; no compression engine until Phase 4 |
| D2-10 | Model routing | Cheap for classification fallback, standard for the loop, strong only by user override |
| D2-11 | Built-in system prompt | Behind `ContextAssembler` seam; `instructions/*.md` and skills load in Phase 3 (registry `contains()` seam left) |
| D2-12 | Loop caps live | 24 steps, 32 tool calls, 1 retry per failure, 1800 s task timeout (config), max 4 proposals/step, sequential execution |
| D2-13 | `provider.tool_calling` default true | Endpoint tool rejection is a typed actionable error (`--no-tools` guidance), never silent free-text parsing |
| D2-14 | `audit <path>` guided form | Real basic read-only audit; `scan` remains a Phase 5 stub |

## Dependencies added (plan-approved)

- `sha2 0.11.3` — evidence hashing + `fs_hash` (std has no SHA-256).
- `regex 1.13.2` (default-features off: std/perf/unicode) — `fs_search`
  with size/DFA limits against ReDoS.
- Tokio features `sync`, `process`, `io-util`, `fs` added to the existing
  Tokio dependency. Versions verified on crates.io at build time;
  `Cargo.lock` updated.

## Deviations and implementation notes

1. **Evidence FK order.** `evidence.tool_execution_id` has no foreign key
   (plan schema sketched one) so evidence can be written before the
   execution row is finalized; the ID is still recorded on both rows.
2. **Audit proposal timing.** The gate writes a `tool-proposed` audit
   event before schema validation so blocked/malformed attempts are
   audited and audit failure fails closed before anything executes. The
   enforcement order schema → scope → approval → rate limit is unchanged.
3. **Synchronous tool execution.** Tools execute synchronously inside the
   async loop. Ctrl-C cancels provider streaming immediately and sets the
   gate cancel flag (shell templates poll it and kill the child); a long
   filesystem tool finishes its current bounded operation first. All fs
   tools are internally bounded (walk/file/line caps).
4. **TOCTOU limitation.** Path confinement is check-then-open by path; a
   hostile local process swapping symlinks mid-task is out of the Phase 2
   threat model (documented in `scope.rs`). Symlink escapes present at
   check time are rejected; directory walks never follow symlinks.
5. **Approval terminal detection.** `/dev/tty` is used only when stdin or
   stderr is a terminal, so piped/CI runs fail closed instead of blocking
   on a stray controlling terminal.
6. **Rate limiter zero = unlimited.** A configured limit of 0 disables
   that bucket (defaults are non-zero: 60/target/min, 240 global/min).
7. **Live smoke pending.** Step 2.10's live Groq smoke test is prepared
   (`docs/live-smoke-phase-2.md`, `scripts/live-smoke-phase-2.sh`) but not
   run: the Phase 1 key was pasted in chat and is treated as exposed; a
   fresh key via `RUSTYSEC_API_KEY` env is required. Everything else is
   verified with mock providers.

## Hardening evidence (automated, mock only)

- Adversarial mock provider: endless unique calls → step limit; endless
  identical calls → dedup + no-progress; repeated unknown tools → failure
  budget; denial and injection proposals blocked by the gate.
- Injection fixture: malicious README instructing secret exfiltration and
  scope widening; subsequent out-of-scope read blocked, shell denied,
  secret never in envelope/context/provider request (CLI e2e asserts the
  synthetic secret appears in none of stdout/stderr/request bodies).
- Path confinement matrix: traversal, sibling-prefix, symlink escape,
  symlink-inside-root, `/etc` symlink.
- Shell template injection: metacharacters, `$(id)`, `--upload-pack=…`
  path, traversal, unknown `command` field — all inert/blocked, no file
  created.
- Policy matrix: autonomy × risk class × config permission, config
  `auto` cannot loosen shell floor, scope before approval (no prompt for
  excluded targets), autonomous cannot override exclusions, intrusive
  never pre-approvable, session approval scoped + revocable, audit
  failure fail-closed, rate-limit block.
- Migration 0001→0002 upgrade from a Phase 1 fixture DB (usage intact,
  pre-migration backup written) and fresh install.
