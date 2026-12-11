# RustySec Phase 9 Implementation Plan — TUI

Status: **implemented (parts 1+2).** Rizky approved the plan
defaults D9-1…D9-16 and build ("oke gas build", 2026-12-10).
Live-LLM/SSH/tmux verification pending a fresh key / real
terminal (`docs/live-smoke-phase-9.md`). See
`docs/decisions/0010-phase-9-decisions.md` and `docs/tui.md`.

Sources: PRD §6 (NG-5: CLI first, TUI later), §7.8 (FR-CLI-4),
§8 (NFR-PERF-1/3, NFR-USE-1, NFR-SEC-1/2/3, NFR-PORT-1), §10.4
(autonomy/approvals), §15.4 (Ratatui "Later (Phase 9)"), §18
(SEC-5 approvals, SEC-6 redaction, SEC-8 audit, SEC-12 supply
chain), §19 (CLI, approval prompt format, exit codes), §20
(config), §21 (MVP/Later), §22 Phase 9, §23 (testing), §28
(`rustysec-tui` crate reserved, "do not create until needed"),
Appendix A (resource constraints); repo `AGENTS.md`;
`docs/decisions/0001`–`0009`; the Phase 1–8 codebase (208 tests,
binary ~14.2 MiB, schema v4, findings store, report crate).
External research 2026-12-10: Ratatui 0.30.2 and crossterm 0.29.0
via docs.rs / ratatui.rs (Appendix C).

## How to use this plan

- §3 lists pre-build decisions (D9-1…) with recommended defaults.
  Approving the plan approves the defaults; deviations are recorded
  in `docs/decisions/0010-phase-9-decisions.md` during the build.
- §13 is the executable work breakdown: sequenced steps, each sized
  for roughly one coding-agent session, tests-green at each
  boundary. The read-only screens land before the live agent screen,
  because they prove the architecture with zero policy surface.
- **The TUI is a renderer, not a second core.** PRD §19/§22 are
  normative: "No TUI-only logic", "TUI has no logic unavailable via
  CLI core". Every action the TUI offers calls the same agent,
  policy gate, storage, and report APIs the CLI calls. If a feature
  cannot be expressed as a CLI/core call, it does not ship in the
  TUI either.
- **Approvals are the safety-critical screen.** SEC-5/NFR-USE-1
  require every intrusive-action prompt to state target, tool,
  exact parameters, scope verdict, and budget impact. In a TUI the
  failure mode is the accidental keypress: a stray Enter, a paste,
  or a key repeat approving a network-active action. §7 designs
  against that explicitly; it is the highest-risk part of this
  phase, ahead of any rendering concern.
- **Token cost is zero by construction for browsing.** Sessions,
  findings, usage, tools, scope, and report preview are
  deterministic local reads. Only the chat/agent screen spends
  tokens, through the existing budgeted loop. The TUI must never
  add context, polls, or background LLM calls (AGENTS.md token
  rules; PRD §11).
- **Measurement honesty is normative.** Binary-size, RSS, and
  startup figures in §11 are budgets/targets to measure at build
  time, not results. The PRD §24 token hypothesis remains
  unproven live (decisions 0005–0009); Phase 9 does not change
  that and must not claim otherwise.

---

## 1. Goal, scope, and PRD mapping

### 1.1 Goal

Give RustySec a terminal UI (PRD §22 Phase 9, FR-CLI-4) that makes
the existing core legible at a glance — live agent activity,
sessions, findings, usage/budget, tool health, scope, and
approvals — without weakening any invariant the CLI enforces:

- a **live agent screen**: streaming assistant output, tool
  proposals/results as compact envelope cards, budget gauge,
  cancellation — driven by the existing `AgentEvent` seam;
- **read-only browsers** over durable state: sessions (Phase 6),
  findings (Phase 6/8), usage (Phase 1/4), tools doctor
  (Phase 5), scope viewer (Phase 2/5), report preview (Phase 8);
- an **approval modal** implementing the existing
  `ApprovalHandler` trait with accidental-approval defenses (§7);
- **graceful degradation**: no TTY, dumb terminal, SSH, tmux,
  small windows, `NO_COLOR`, and headless use all fall back to the
  CLI behavior that exists today. The TUI is opt-in; scripts and
  pipes never see it.

### 1.2 PRD mapping

| PRD item | How Phase 9 addresses it |
|---|---|
| FR-CLI-4 (TUI enhancement over same core, L) | `rustysec-tui` crate + `rustysec tui` command; all actions via existing core APIs (§5) |
| §19 TUI: session view, findings, usage, approvals; no TUI-only logic | Screen set §6; architecture rule §5.1 with a test (§12) |
| §22 Phase 9 acceptance: no logic unavailable via CLI core | Parity table §6.3; every TUI action mapped to a CLI command |
| NFR-USE-1 (prompt states target/tool/params/scope/cost) | Approval modal content contract §7.2 |
| SEC-5 (approvals explicit, logged, scoped) | Modal returns existing `ApprovalDecision`; gate/audit unchanged (§7) |
| SEC-6 / NFR-SEC-2 (redaction) | TUI renders only already-redacted envelopes/records; hostile-text escaping §8.3 |
| NFR-PERF-1/3, Appendix A (footprint, instant offline) | Size/RSS/startup budgets §11; lazy screen data, no polling |
| NFR-PORT-1 (Linux-first, no Kali assumptions) | Crossterm backend; TERM/SSH matrix §9 |
| §15.4 / SEC-12 (dependency discipline) | Two new direct deps, justified §10; cargo-audit gate |
| §23 testing | Snapshot/render + event-simulation tests §12 |

### 1.3 Phase 9 in the PRD is broader than the TUI — scope cut

PRD §22 Phase 9 bundles four things: TUI, additional providers
(Anthropic/OpenRouter/Ollama), multi-agent delegation, advanced
memory/embeddings, and plugin/skill registry evaluation — with the
explicit warning "Risks: scope explosion — each advanced feature
needs its own mini-PRD/decision record."

This plan covers **only the TUI**. The other Phase 9 items are
explicitly deferred to their own future plans (D9-1):

- **Additional providers** — the OpenAI-compatible adapter already
  covers Groq/OpenRouter/Ollama-shaped endpoints by configuration;
  a native Anthropic adapter deserves its own plan with contract
  tests (PRD §23 provider suite).
- **Multi-agent delegation** — PRD requires a design doc before
  implementation; budget roll-up across agents is a core change,
  not a UI feature.
- **Embeddings memory** — "only with justification" (PRD §22);
  Phase 6 keyword retrieval has no measured failure yet.
- **Plugin/skill registry** — evaluation only in the PRD;
  SEC-12 forbids auto-download in MVP and Rizky supplies his own
  skills. Nothing to build here now.

### 1.4 Standing constraints carried into Phase 9

- **No skill authoring** (Rizky's standing instruction). The TUI
  may display skill metadata/routing from the Phase 3 engine; it
  never writes skills.
- **Plan-first discipline**: this document, then separate build
  approval.
- **Local commits only**; no push/remote; git identity placeholder
  (`rizky <rizky@gmail.com>`, not his real email) unchanged.
- **Live verification** still needs a fresh provider key via env;
  the exposed Groq key is not reused by default. TUI live checks
  are lab/fixture only, like Phases 5–8.
- Build with `-j 2`, `TMPDIR=~/workspace/.tmp` on this VM
  (`/tmp` tmpfs is 512M; cargo-audit already installed).

## 2. Current state the TUI builds on

Verified in the Phase 1–8 codebase (208 tests):

- **Agent event seam exists.** `rustysec-agent` emits
  `AgentEvent` (Classification, AssistantDelta, ToolProposed,
  ToolResult with compact envelope, Usage, ContextAssembled,
  Budget) through an `EventHandler` callback. The CLI renders
  these as lines today; the TUI consumes the same enum. No agent
  change is needed for the live screen beyond possibly an
  approval-pending event (see §5.4).
- **Approval seam exists.** `rustysec-tools` defines
  `ApprovalHandler::request(&ApprovalRequest) -> ApprovalDecision`
  (Once/Session/Deny/Abort) with the request carrying tool,
  target, redacted args, risk class, scope verdict, cache status,
  and session tokens. The CLI implements it with the `y/s/n/a`
  prompt; `DenyAll` covers non-interactive fail-closed. The TUI
  implements the same trait with a modal. The policy gate, audit
  events, and session-approval scoping are untouched.
- **Durable read models exist.** Sessions/findings/memory/data
  (Phase 6), usage aggregation (Phase 1/4), tools doctor
  detection (Phase 5), scope model + matcher (Phase 2/5), report
  model + renderers (Phase 8) are all library APIs behind CLI
  commands. The TUI browsers are new renderers over these.
- **Guided deterministic execution exists** (decision 0007):
  pinned tools run in Rust, then one synthesis call. The TUI
  scan/audit launchers reuse exactly this path.
- **TTY detection exists** (`std::io::IsTerminal` in CLI);
  approval prompts already require stdin+stderr TTY and fail
  closed otherwise. The TUI entry point extends this discipline.
- **No TUI code or deps exist yet.** `rustysec-tui` is reserved in
  PRD §28 but not created. Current release binary ~14.2 MiB,
  cold start ~3 ms, idle RSS ~5 MiB class (Phase 1 measurement;
  re-measure at Phase 9 start as the baseline for §11).

What does **not** exist and Phase 9 must add carefully:

- an async-to-UI bridge: the agent loop and provider streaming run
  on Tokio; terminal input is blocking/async via crossterm. §5.3
  designs the channel topology so neither side blocks the other
  and cancellation stays responsive;
- a render/event state machine with snapshot-testable pure
  transitions (§12);
- terminal lifecycle safety: raw mode + alternate screen restore
  on panic, error, SIGINT/SIGTERM, and suspend (§9.3). A TUI that
  leaves the user's terminal broken is worse than no TUI.

## 3. Decisions requiring approval (defaults)

Approving this plan approves D9-1…D9-16. Each lists the
recommendation first; alternatives are noted where real.

- **D9-1 Scope:** TUI only. Providers/multi-agent/embeddings/
  registry deferred to separate plans (§1.3).
- **D9-2 Entry point:** explicit `rustysec tui` subcommand.
  Bare `rustysec` keeps today's REPL behavior (PRD §19 defines it
  as interactive chat); making the TUI the default is a later,
  separate decision after it proves itself. `--json` with `tui`
  is a usage error (exit 2).
- **D9-3 Crate shape:** new `rustysec-tui` crate per PRD §28;
  `rustysec-cli` depends on it behind a default-on `tui` cargo
  feature so `--no-default-features` builds stay TUI-free for
  minimal/headless installs. TUI depends on core/agent/tools/
  storage/report/skills APIs; nothing depends back on TUI.
- **D9-4 Dependencies:** `ratatui` 0.30.x (crossterm backend,
  minimal features: no calendar/palette/serde widgets) +
  `crossterm` 0.29.x with `event-stream` (versions verified
  2026-12-10, Appendix C; pin exact in `Cargo.lock` at build).
  No other new direct deps; text input, tables, and gauges are
  ratatui widgets or hand-rolled. cargo-audit must stay clean.
- **D9-5 MVP screen subset first:** Dashboard/Usage, Sessions,
  Findings, Tools, Scope (read-only) + Approvals modal + live
  Agent screen. Report preview is render-only reuse of Phase 8
  Markdown. Skills browser and memory browser are stretch (§6.4).
- **D9-6 Approval safety:** modal defaults focus to **Deny**;
  approve requires an explicit distinct key (`y` once / `s`
  session) **after** a 300 ms arming delay from modal open;
  Enter/Space never approve; paste events are discarded while a
  modal is open; Esc = deny; `a` = abort task. Intrusive class
  keeps Phase 5 semantics (never pre-approvable, approval every
  run) — the TUI cannot widen it (§7).
- **D9-7 Mouse:** optional, off by default
  (`[tui] mouse = false`). Keyboard is the complete interface;
  mouse capture breaks terminal text selection, which operators
  need for copying evidence IDs.
- **D9-8 Color:** respect `NO_COLOR` and `TERM=dumb`; theme from
  config with a high-contrast default; severity/status never
  conveyed by color alone (always a text label).
- **D9-9 Keybindings:** fixed defaults + `[tui.keys]` overrides in
  config for navigation/quit only. Approval keys (`y/s/n/a`, Esc)
  are **not** rebindable — muscle memory is a safety property.
- **D9-10 No-TTY behavior:** `rustysec tui` without stdin+stdout
  TTY exits 2 with a message pointing at the equivalent CLI
  commands; it never falls back to a half-rendered stream and
  never auto-approves anything.
- **D9-11 Data refresh:** no polling timers. Screens load on entry
  and on explicit refresh (`r`); the live agent screen updates
  from `AgentEvent`s only. Idle TUI consumes ~0 CPU.
- **D9-12 Transcript in TUI:** same policy as Phase 6 — summary
  by default, full opt-in per session. The TUI scrollback is
  in-memory only and is not a second transcript store.
- **D9-13 Size/RSS budget:** binary growth ≤ +2.5 MiB over the
  Phase 8 baseline; idle RSS ≤ 25 MiB; TUI first frame ≤ 100 ms
  on this VM class; frame render ≤ 16 ms at 200×60. Measured and
  reported; regression needs justification (§11).
- **D9-14 Testing:** ratatui `TestBackend` buffer snapshots +
  pure state-machine event tests; no PTY required in CI. One
  manual SSH/tmux checklist in the live-smoke doc.
- **D9-15 Language:** UI text English (consistent with CLI/report
  D8-18); help overlay included (`?`).
- **D9-16 Exit behavior:** `q`/Ctrl-C from idle screens exits 0
  after terminal restore; Ctrl-C during a running task cancels
  the task first (existing cancellation path), second Ctrl-C
  exits. Exit codes otherwise per PRD §19.

Open questions (non-blocking, Appendix C): default entry point
promotion, session resume directly into live screen vs dashboard,
report export from preview (write file via Phase 8 path) in MVP
or stretch.

## 4. Research summary (verified 2026-12-10)

Full notes and URLs in Appendix C. Headlines:

- **Ratatui 0.30.2** is current. Since 0.30.0 the crate is a
  modular workspace (`ratatui-core`, `ratatui-widgets`,
  `ratatui-crossterm`, …) with a `ratatui::run()` entry that
  initializes/restores the terminal, `no_std` support we do not
  need, and MSRV 1.88 (our toolchain is far newer). Default
  features enable the crossterm backend + all widgets; we will
  trim features (D9-4) — notably the calendar widget pulls `time`,
  and `palette`/`serde` are unnecessary.
- **Ratatui has no input handling** by design; events come from
  the backend crate. Crossterm 0.29.0 is current, with an
  `event-stream` feature exposing a futures `Stream` of events
  usable from Tokio — the natural fit for §5.3. Default features
  include bracketed paste (important for §7 paste defense: paste
  arrives as one `Event::Paste`, discardable as a unit) and
  `events` (mio + signal-hook on Unix).
- **Rendering model:** immediate-mode widgets into a buffer;
  `Terminal::draw` diffs buffers and writes only changed cells.
  `TestBackend` renders to an in-memory buffer — snapshot tests
  need no PTY (D9-14).
- **Terminal compatibility:** crossterm targets ANSI/VT100-class
  terminals on Linux/macOS/Windows. Over SSH it is just a byte
  stream; the risks are `TERM` values (`dumb`, missing terminfo),
  latency (full-screen redraws on slow links — mitigated by
  cell-diffing and no animation timers), and tmux/screen key
  translation. §9 turns these into explicit behavior.
- **Binary size:** no authoritative figure exists for "ratatui
  adds X"; it depends on features/widgets used. §11 therefore
  sets a budget and a measurement step early in the build (step
  9.1) rather than quoting a guess. The modular 0.30 workspace
  and feature trimming are the levers if the budget is missed.

## 5. Architecture

### 5.1 The one rule

The TUI crate contains **presentation and input state only**.
Business/policy logic stays where it is:

| Concern | Owner (unchanged) | TUI role |
|---|---|---|
| Agent loop, budgets, routing | `rustysec-agent`, `rustysec-token` | Send task, render `AgentEvent`s |
| Scope, approvals, rate limits, audit | `rustysec-tools` policy gate | Implement `ApprovalHandler` modal |
| Sessions/findings/memory/data | `rustysec-storage` | Read models; invoke same ops as CLI |
| Reports | `rustysec-report` | Preview rendered Markdown; export via Phase 8 path |
| Skills metadata/routing | `rustysec-skills` | Display only |
| Config | `rustysec-core` | Read `[tui]` section; no new precedence rules |

Enforcement: `rustysec-tui` may not depend on provider internals
or issue its own tool executions; a dependency-direction test
(§12) asserts the crate graph. Any TUI action must name its CLI
equivalent in the parity table (§6.3) — if none exists, the
action is out of scope until the core/CLI gains it.

### 5.2 Crate and feature layout (D9-3)

```text
crates/rustysec-tui/
  src/lib.rs        # run(config, core handles) entry; terminal lifecycle
  src/app.rs        # App state machine: screens, focus, modal stack
  src/event.rs      # UiEvent: key/mouse/resize/agent/approval/tick-free
  src/screens/      # dashboard, agent, sessions, findings, tools,
                    # scope, usage, report, help
  src/widgets.rs    # envelope card, budget gauge, severity label
  src/theme.rs      # colors, NO_COLOR, high contrast
  src/keys.rs       # keymap defaults + [tui.keys] overrides
  tests/            # TestBackend snapshots, state transitions
```

`rustysec-cli` gains a `tui` subcommand and a default-on `tui`
feature forwarding to `rustysec-tui`. Headless/minimal builds use
`--no-default-features`; the subcommand then reports it was built
without TUI support (exit 2) instead of disappearing from help.

### 5.3 Event loop and async bridge

```mermaid
flowchart LR
    subgraph Terminal
        Keys[crossterm EventStream]
    end
    subgraph TUI task
        App[App state machine]
        Draw[ratatui Terminal::draw]
    end
    subgraph Core tasks
        Agent[agent loop / guided tools]
        Store[(SQLite / evidence)]
    end
    Keys -->|UiEvent::Input| App
    Agent -->|AgentEvent via mpsc| App
    Agent -->|ApprovalRequest via oneshot| App
    App -->|ApprovalDecision| Agent
    App -->|queries / ops| Store
    App --> Draw
    App -->|start task / cancel| Agent
```

Rules:

- **Single UI task owns all render state.** Crossterm events,
  `AgentEvent`s, and approval requests arrive over bounded
  `tokio::sync::mpsc` channels and are folded into `App` by a
  pure `update(state, event) -> effects` function — the unit
  under test in §12.
- **Agent work runs in spawned tasks**, never on the UI task.
  The existing `EventHandler` callback forwards into the mpsc
  channel (non-blocking `try_send` with a drop/coalesce policy
  for `AssistantDelta`: deltas may coalesce, tool/usage/budget
  events may not drop).
- **Approvals bridge sync trait → async UI** (§5.4).
- **No tick timer.** Redraw happens on state change only
  (D9-11). A spinner, if wanted, is driven by agent events, not
  wall-clock animation — idle CPU stays ~0 and SSH links stay
  quiet.
- **Cancellation:** Ctrl-C / `Esc` during a task signals the
  existing cancellation path; the UI shows `cancelling…` until
  the loop's termination event arrives. The TUI never kills
  tool subprocesses directly — the runner owns that (Phase 5).
- **Backpressure:** if the provider streams faster than the
  terminal drains, delta coalescing bounds memory; scrollback is
  capped (e.g. 2,000 lines / 1 MiB, disclosed in help) so a long
  session cannot grow RSS unboundedly (Appendix A).

### 5.4 Approval bridge

`ApprovalHandler::request` is synchronous and called from inside
the policy gate on the agent task. The TUI implementation:

1. sends `ApprovalRequest` (already redacted by the gate) to the
   UI task over mpsc with a `oneshot` reply channel;
2. blocks the agent task on the reply (the gate is already
   designed to block here — the CLI prompt does the same);
3. UI pushes the approval modal (§7); the operator's decision
   returns through the oneshot;
4. if the UI task dies or the channel closes, the handler returns
   `Deny` — fail-closed, identical to `DenyAll` semantics;
5. a generous timeout (config `[tui] approval_timeout_secs`,
   default 0 = wait indefinitely like the CLI prompt) may
   auto-deny; auto-approve on timeout is **never** an option.

One agent seam addition is anticipated: an
`AgentEvent::ApprovalPending` (tool + risk class only) so the
live screen can show why output paused even before the modal
renders. It carries no decision power; if implementation shows
it unnecessary, skip it and record the deviation.

### 5.5 Data loading

Screens query storage/report APIs synchronously on entry/refresh
(SQLite local reads are sub-millisecond class; findings/sessions
lists are paged with the same caps as CLI export, disclosed when
truncated). No background refresh, no file watching. Long lists
use ratatui `List`/`Table` state with windowed rendering —
rendering cost is O(viewport), not O(rows).

## 6. Screens

Global chrome: header (mode, autonomy, scope label, session id
prefix), footer (context keys, budget remaining, provider/model),
tab bar for screens. All screens reachable by number keys and
`Tab`; `?` opens help overlay; `q` quits from idle screens.

### 6.1 MVP screens (D9-5)

1. **Dashboard / Usage** — latest session + all-time usage
   (Phase 4 labeling discipline: latest vs all-time never mixed),
   budget gauges per phase, cache hits, recent sessions, findings
   by severity/status. Zero LLM calls.
2. **Agent (live)** — prompt input, streaming assistant text,
   classification/routing line, tool proposal/result envelope
   cards (tool, target, status, counts, evidence ID, cache age),
   budget gauge, termination summary. Launch forms for guided
   `scan`/`audit` with pinned tools (decision 0007 path) and
   plain chat. Approval modal overlays this screen (§7).
3. **Sessions** — list (id, title, mode, tasks, findings, tokens,
   updated, status), detail (task summaries, transcript summary),
   actions: resume into Agent screen, rename, archive, delete
   (confirm modal, §7.4), export bundle. All via Phase 6 ops.
4. **Findings** — filterable table (severity, status, tool,
   asset), detail pane (evidence IDs, CVSS, remediation,
   observations/seen-count, regression flag), status change via
   Phase 6 rules (validated needs evidence, false-positive needs
   notes — enforced by storage, surfaced by UI), export.
5. **Tools** — `tools doctor` rendered: five adapters + fs/git
   tools, binary, version, risk class, cache class,
   available/missing with install hint. Refresh re-probes.
6. **Scope** — read-only viewer: scope name, allowlist,
   exclusions, rate limits, hash; a "test target" input that runs
   the existing scope matcher and shows the verdict. Editing
   scope in TUI is out of scope (§14): scope files stay
   operator-authored text, reviewed in an editor.
7. **Report preview** — pick type/format, render via
   `rustysec-report` to a scrollable preview (Markdown source
   view; HTML/SARIF/CSV show size + first lines), completeness
   and redaction-gate result shown before any write. Export
   writes through the Phase 8 path (atomic 0600, audit event).
   Narrative generation from TUI is stretch (§6.4) because it
   spends tokens and needs the confirmation UX.

### 6.2 Layout sketch (Agent screen, 100×30)

```text
┌ RustySec ─ audit · assisted · scope: lab-localhost · sess_01M9… ─┐
│ [1 Dashboard][2 Agent][3 Sessions][4 Findings][5 Tools][6 Scope]│
├──────────────────────────────────────────────────────────────────┤
│ you: audit ./repo for hardcoded secrets                          │
│ routed: hardcoded-secrets · context ~2,948 est. tokens           │
│ ▸ gitleaks_scan ./repo — ok · 1 finding · evidence ev_01M9…      │
│ ▸ semgrep_scan ./repo — ok · 1 finding · cached 12m              │
│ assistant: One generic-api-key finding in config.txt …           │
├──────────────────────────────────────────────────────────────────┤
│ > prompt…                                                        │
│ budget task 12,330/40,000 ▓▓▓▓░░░░ · session 12,330/200,000      │
│ Enter send · Esc cancel · ? help · q quit                        │
└──────────────────────────────────────────────────────────────────┘
```

### 6.3 CLI parity table (acceptance evidence)

| TUI action | CLI/core equivalent |
|---|---|
| Chat / guided scan / audit | `chat`, `scan --tool`, `audit --tool` |
| Approve/deny/abort | approval prompt `y/s/n/a`; `--approve-class` unchanged |
| Session resume/rename/archive/delete/export | `session …` (Phase 6) |
| Finding status/export | `findings status/export` (Phase 6) |
| Tools refresh | `tools doctor` (Phase 5) |
| Scope test | scope matcher via `scan` validation (no new logic) |
| Report preview/export | `report` (Phase 8) |
| Usage dashboard | `usage` (Phase 1/4) |

### 6.4 Stretch (only if MVP lands early; each needs its own note)

Skills browser (metadata/routing explain), memory browser
(explicit-write rules unchanged), narrative report generation,
session import file picker, mouse support beyond D9-7 toggle.

## 7. Approval UX safety

### 7.1 Threat model for the modal

The operator is trusted; the risks are accidents and hostile
content: (a) key repeat / type-ahead from the prompt input
landing in the modal; (b) paste of untrusted text containing
`y`; (c) Enter/Space muscle memory; (d) hostile tool/target
strings rendering fake UI (escape sequences, bidi, lookalike
labels) inside the modal; (e) modal fatigue from too-frequent
prompts training blind approval — mitigated upstream by risk
classes and session approvals, not by UI tricks.

### 7.2 Content contract (NFR-USE-1)

The modal shows, un-truncated where safety-relevant: tool name,
risk class with plain-language meaning, target, exact parameters
(redacted args as supplied by the gate), scope verdict
(allowlist match / exclusion / no scope), cache status, session
tokens spent + task budget remaining, and the four choices with
their keys. Long args scroll; they are never silently elided —
if they cannot fit, the modal says so and `v` opens a full view
before approval keys arm.

### 7.3 Interaction rules (D9-6)

- Focus starts on **Deny**; there is no default-approve path.
- Approval keys arm after **300 ms**; keystrokes arriving
  earlier (type-ahead, repeats) are discarded, and the modal
  shows a brief "arming…" state so the delay is legible.
- `y` = approve once, `s` = approve class for session+target
  (only where the gate offers it; intrusive never offers `s`),
  `n`/Esc = deny, `a` = abort task. Enter and Space do nothing
  in the modal. Approval keys are not rebindable (D9-9).
- `Event::Paste` is discarded wholesale while any modal is open.
- Mouse clicks cannot approve (even with mouse enabled);
  approvals are keyboard-only by design.
- One modal at a time; queued approval requests (parallel tool
  proposals) serialize in arrival order with a queue count shown.
- Decision returns through §5.4; audit logging is the gate's,
  unchanged. Deny/abort semantics identical to CLI.

### 7.4 Destructive-action confirms

Session delete, findings delete, data wipe/prune-apply (if ever
exposed) reuse the modal pattern: default Deny, arming delay,
typed confirmation for wipe-class actions. MVP exposes delete
for sessions/findings only; `data` destructive ops stay CLI-only
in Phase 9 (§14).

## 8. Accessibility, hostile text, and small terminals

### 8.1 Color and contrast (D9-8)

`NO_COLOR` (any value) and `TERM=dumb` disable color; config
`[tui] theme = "default" | "high-contrast" | "mono"`. Severity
and status always render as text (`HIGH`, `unverified`) with
color as reinforcement only. Focus is shown by border + label,
not color alone.

### 8.2 Keyboard completeness

Every action is keyboard-reachable; help overlay (`?`) lists all
bindings for the current screen; navigation supports arrows and
`j/k`, paging, `g/G`, `/` filter where lists exist, Esc backs
out one level. Screen-reader support in raw-mode TUIs is
inherently limited — stated honestly in docs; the CLI remains
the accessible interface and loses no capability (parity §6.3).

### 8.3 Hostile text rendering (SEC-6/10)

Finding titles, hostnames, banners, model output, and skill
names are untrusted data. The TUI must strip/escape terminal
escape sequences and control characters before rendering (no
raw ANSI passthrough — model output is plain text, never
interpreted), neutralize bidi/zero-width tricks in single-line
fields, and cap line lengths. Redaction has already happened
upstream; the TUI adds no new secret surface and never renders
raw evidence payloads — evidence is referenced by ID, with
excerpt viewing only through the Phase 8 redacted/capped path.

### 8.4 Small terminals

Minimum viable layout 80×24. Below that, screens collapse to a
single pane with a "terminal too small" notice under 60×15
rather than garbled overlap. Resize events re-layout without
losing state or modal arming (§7.3 timer survives resize).

## 9. Terminal, SSH, and headless behavior

### 9.1 Entry conditions (D9-10)

`rustysec tui` requires stdin **and** stdout to be TTYs.
Otherwise: exit 2, one-line explanation, pointer to CLI
equivalents. Piped stdin (scripted prompts) keeps using `chat`;
the TUI never consumes piped input. `--json`, `--quiet` with
`tui` are usage errors. Global flags (`--config`, `--mode`,
`--autonomy`, `--scope`, `--budget-tokens`, `--model`) apply to
the TUI session exactly as they do to `chat`.

### 9.2 SSH / tmux / screen

The TUI is a byte stream; it works over SSH and inside tmux with
caveats handled explicitly:

- `TERM` unset/`dumb` → mono theme, no alternate screen tricks
  beyond cursor addressing the terminal claims to support;
  if raw mode fails, exit 2 with the CLI pointer.
- No animation timers (D9-11) keeps slow links usable; delta
  coalescing (§5.3) bounds redraw rate during streaming.
- Bracketed paste is requested when available; absence degrades
  to per-key input with the modal paste defense falling back to
  the arming delay + non-Enter approval keys.
- tmux: mouse off by default (D9-7) preserves tmux copy mode;
  resize events handled per §8.4.
- Color depth: use ANSI 16-color palette by default; truecolor
  only if `COLORTERM` advertises it. Never require it.

### 9.3 Lifecycle safety

- Terminal restore (raw mode off, leave alternate screen, show
  cursor, bracketed paste off, mouse capture off) runs on:
  normal exit, error return, panic (panic hook restores before
  unwinding prints), SIGINT/SIGTERM (signal handler sets a flag
  the UI task observes; second signal force-restores and exits
  130), and `Ctrl-Z` suspend/resume where the platform allows.
- A crash must never leave the operator's shell in raw mode.
  This gets a dedicated test (§12) and a manual checklist item.
- The TUI writes nothing to stdout except terminal control;
  logs go to the existing tracing/audit paths, never into the
  render stream. `--verbose` with `tui` logs to file/stderr
  after exit, not into the alternate screen.

### 9.4 Config

New `[tui]` section in the existing TOML (precedence unchanged,
§20): `theme`, `mouse`, `approval_timeout_secs`,
`scrollback_lines`, `[tui.keys]` navigation overrides (D9-9).
Unknown keys follow existing config-warning behavior (decision
0006 lesson). Example config updated; no secrets in `[tui]`.

## 10. Dependencies and supply chain

New direct dependencies (D9-4), each with the AGENTS.md
one-line justification:

| Crate | Version (verified 2026-12-10) | Justification |
|---|---|---|
| `ratatui` | 0.30.2 | PRD §15.4-designated TUI framework; widgets/layout/TestBackend; trimmed features (crossterm backend only, no calendar/palette/serde) |
| `crossterm` | 0.29.0 | Terminal backend + input events; `event-stream` for Tokio integration; bracketed paste for modal safety |

Transitive surface (mio, signal-hook, futures-core, unicode
width, etc.) is enumerated at build time from `Cargo.lock` diff
and recorded in decision 0010. Gates:

- `cargo audit` clean (tool installed; 247 deps clean at
  Phase 8). New advisories in TUI deps block the phase like any
  other.
- Feature flags minimized; `default-features = false` plus
  explicit opt-ins where the crate allows.
- The `tui` cargo feature (D9-3) keeps the deps out of minimal
  builds entirely — supply-chain exposure is opt-in at build
  time, not just runtime.
- No other new deps: input editing, tables, gauges, and text
  wrapping come from ratatui widgets or small hand-rolled code.
  A text-editor widget crate, image protocol crate, or
  component framework (tui-realm etc.) is explicitly rejected
  for MVP — the state machine in §5.3 is ours and testable.

## 11. Performance and size budgets (D9-13)

Baselines from Phase 8: binary ~14.2 MiB, cold start ~3 ms
(CLI), 208 tests. Budgets are measured at step 9.1 (skeleton)
and again at the end; missing a budget requires feature
trimming or a recorded justification, not silent acceptance.

| Metric | Budget | How measured |
|---|---|---|
| Binary growth (tui feature on) | ≤ +2.5 MiB | release size diff vs Phase 8 |
| Binary growth (tui feature off) | 0 | `--no-default-features` size diff |
| Idle RSS (dashboard open) | ≤ 25 MiB | `/usr/bin/time -v` on VM |
| First frame | ≤ 100 ms | timestamped startup trace |
| Frame render 200×60 | ≤ 16 ms | TestBackend bench in tests |
| Idle CPU | ~0 (no timers) | 60 s idle observation |
| Streaming redraw | coalesced, ≤ 30 fps | delta-flood test (§12) |
| Scrollback memory | capped, disclosed | config cap + test |

Token impact: browsing screens spend **zero** tokens; the agent
screen spends exactly what `chat` spends for the same task
(same loop, same context assembly). A mock test asserts TUI and
CLI runs of the same scripted task record identical usage.

## 12. Testing strategy

Per PRD §23 (TUI snapshot/interaction tests) and AGENTS.md:

- **State-machine unit tests**: `update(state, event)` pure
  transitions — navigation, focus, modal open/arm/decide,
  queueing, resize, filter, pagination. No terminal needed.
- **Render snapshots**: ratatui `TestBackend` buffer assertions
  per screen at 80×24 and 200×60, mono theme, hostile-text
  fixtures (escape sequences, bidi, 10k-char titles) asserting
  sanitized output. Snapshots are text files reviewed in diffs,
  not binary blobs.
- **Approval safety tests**: type-ahead discarded during arming
  window; Enter/Space never approve; paste discarded; Esc
  denies; intrusive offers no session option; channel-close
  denies; timeout denies. These are release-blocking tests.
- **Bridge tests**: mock provider + fake tools drive the agent
  screen headlessly through the mpsc bridge; delta flood
  coalesces; cancellation terminates; usage parity with CLI.
- **Lifecycle tests**: panic in render restores terminal
  (assert restore sequence emitted to a mock writer); no-TTY
  entry exits 2; `TERM=dumb` mono path.
- **Parity/architecture tests**: crate dependency direction;
  every TUI action mapped in §6.3 exists as CLI/core call.
- **Manual checklist** (live-smoke doc): real terminal, SSH,
  tmux, resize storm, Ctrl-Z, small window, `NO_COLOR`,
  approval modal with real guided scan on localhost lab.
  Live LLM part needs a fresh key via env; lab-only targets.

CI needs no PTY, no network, no API key, no scanner binaries
(hermetic PATH lesson from decision 0006 applies to tools
screen tests: fake detection fixtures).

## 13. Work breakdown

Sequenced; tests green at each boundary; step commits welcome.
Estimates are coding-agent sessions, not calendar promises.

1. **9.1 Skeleton + budgets** (1 session): `rustysec-tui` crate,
   `tui` subcommand + feature flag, terminal lifecycle
   (enter/restore/panic hook), empty dashboard frame, no-TTY
   exit 2, deps pinned + `Cargo.lock` diff recorded, size/RSS
   baseline measured against D9-13, cargo-audit.
2. **9.2 State machine + chrome** (1): `App`/`update` pure core,
   tab navigation, header/footer, help overlay, theme/NO_COLOR,
   keymap + config `[tui]`, snapshot test harness.
3. **9.3 Read-only screens** (1–2): Dashboard/Usage, Sessions
   list/detail, Findings list/detail, Tools, Scope viewer +
   matcher test. Hostile-text sanitization + fixtures.
4. **9.4 Approval modal + bridge** (1): `ApprovalHandler` TUI
   impl, oneshot bridge, arming/paste/focus rules, queueing,
   safety test suite (§12). No agent screen yet — drive via
   test harness + guided-tool fixture.
5. **9.5 Agent screen** (1–2): prompt input, streaming deltas
   with coalescing, envelope cards, budget gauge, guided
   scan/audit launch, cancellation, session resume into screen,
   usage-parity test vs CLI.
6. **9.6 Actions + report preview** (1): session
   rename/archive/delete/export, finding status/export, report
   preview + export via Phase 8 path, destructive confirms.
7. **9.7 Hardening + docs** (1): small-terminal layouts, SSH/
   tmux manual checklist run, README, `docs/tui.md` (keys,
   config, accessibility honesty), live-smoke Phase 9 doc +
   script, decision 0010, final size/RSS/audit report.

Total ≈ 7–9 sessions. Stretch items (§6.4) are separate,
post-MVP decisions.

## 14. Non-goals

- Additional providers, multi-agent, embeddings, plugin/skill
  registry (D9-1; separate plans).
- Scope editing, config editing, skill/memory authoring in TUI.
- `data` destructive ops (wipe/prune-apply/restore) in TUI;
  CLI-only in Phase 9.
- Mouse-first interaction, image protocols, syntax-highlighted
  code viewer, embedded terminal/shell. **No shell in the TUI,
  ever** — NFR-SEC-1 applies to the UI too.
- Replacing the CLI or making TUI the default entry (D9-2).
- Windows/macOS host support claims (NFR-PORT-1 Linux-first;
  crossterm portability is a bonus, not a Phase 9 promise).
- Telemetry, auto-update, remote anything (SEC-12).

## 15. Risks

| Risk | Mitigation |
|---|---|
| Accidental approval of intrusive action | §7 design + release-blocking tests; default Deny, arming delay, no Enter/paste/mouse approval |
| Scope explosion (PRD §22 warning) | D9-1 cut; parity table; stretch gated |
| Terminal left in raw mode after crash | Lifecycle §9.3 + panic-hook test + manual checklist |
| Binary/RSS bloat on low-resource target | D9-13 budgets measured at skeleton step; feature trim; opt-out build feature |
| Hostile content spoofing UI | §8.3 sanitization; snapshot fixtures; no ANSI passthrough |
| Async bridge deadlock (approval blocks agent, UI waits agent) | §5.3/5.4 topology; channel-close denies; bridge tests with timeouts |
| SSH latency making streaming unusable | No timers, delta coalescing, cell-diff rendering; manual SSH check |
| Ratatui 0.30 API churn (modular split is new) | Pin exact versions; thin widget usage; no unstable features |
| TUI quietly gaining policy logic | §5.1 rule + dependency/parity tests; code review checklist in decision 0010 |

## 16. Definition of done

- [ ] `rustysec tui` ships MVP screens (§6.1) + approval modal
      (§7); every action has a CLI/core equivalent (§6.3).
- [ ] Approval safety tests pass (§12); intrusive semantics
      unchanged from Phase 5; audit events identical to CLI path.
- [ ] No-TTY/dumb/SSH/tmux/small-terminal behavior per §8–9,
      manual checklist recorded in live-smoke doc.
- [ ] fmt, clippy `-D warnings`, full test suite (baseline 208,
      no regressions), release build `-j 2`, cargo-audit clean.
- [ ] Size/RSS/startup measured vs D9-13 and reported;
      `--no-default-features` build has zero TUI growth.
- [ ] Token parity: browsing zero tokens; agent screen usage
      identical to CLI for same scripted task (mock-asserted).
- [ ] Docs: README, `docs/tui.md`, example config `[tui]`,
      decision 0010 with deviations, live-smoke procedure.
- [ ] No secrets, real targets, or captured traffic in fixtures;
      hostile-text fixtures synthetic.
- [ ] Local commit(s), clean tree, no push. Live verification
      (fresh key, localhost lab) recorded as pending or done —
      honestly labeled either way.

## Appendix A — Keybindings (defaults)

| Key | Action |
|---|---|
| `1`–`7` / `Tab` | Switch screen |
| `j/k`, arrows, `PgUp/PgDn`, `g/G` | Navigate lists/text |
| `/` | Filter current list |
| `r` | Refresh current screen data |
| `Enter` | Open detail / send prompt (agent screen only) |
| `Esc` | Back one level / cancel running task / deny modal |
| `?` | Help overlay |
| `q` | Quit (idle screens) |
| Ctrl-C | Cancel task; again to exit |
| `y` / `s` / `n` / `a` | Approval modal only: once / session / deny / abort (not rebindable) |

## Appendix B — Config sketch

```toml
[tui]
theme = "default"          # default | high-contrast | mono
mouse = false
approval_timeout_secs = 0  # 0 = wait; timeout always denies
scrollback_lines = 2000

[tui.keys]
quit = "q"
help = "?"
refresh = "r"
# approval keys are fixed and cannot be rebound (D9-9)
```

## Appendix C — Research notes and open questions

Verified 2026-12-10 from official sources:

- Ratatui 0.30.2 (docs.rs crate page + Cargo.toml): default
  features `all-widgets`, `crossterm`, `layout-cache`, `macros`,
  `underline-color`; backend features for crossterm 0.28/0.29,
  termion, termina, termwiz; calendar widget pulls `time`.
  Ratatui 0.30.0 release notes (ratatui.rs): modular workspace
  (`ratatui-core/-widgets/-crossterm/-termion/-termwiz/-macros`),
  `ratatui::run()` entry, `no_std` support, widget/layout
  improvements, breaking backend conversion traits.
- Crossterm 0.29.0 (docs.rs Cargo.toml): default features
  `bracketed-paste`, `events`, `windows`, `derive-more`;
  `event-stream` adds `futures-core` and exposes an async
  `EventStream` usable with Tokio; `events` pulls mio +
  signal-hook on Unix; MSRV 1.63 (not a constraint).
- Ratatui documents no built-in input handling; event handling
  is the backend's job — hence the direct crossterm dependency.
- Unverified / to confirm at build: exact transitive dep count
  and binary-size delta (measure, §11); `ratatui::run()` restore
  behavior under panic vs hand-rolled lifecycle (§9.3 may prefer
  explicit control); bracketed-paste availability across the
  operator's terminals; TestBackend snapshot stability across
  ratatui patch releases.

Open questions (non-blocking; defaults apply if unanswered):

1. After MVP proves out, should bare `rustysec` on a TTY open
   the TUI instead of the REPL? (Plan default: no, D9-2.)
2. Session resume: land on Agent screen with history, or
   Dashboard? (Plan default: Agent screen.)
3. Report export from preview in MVP, or preview-only with CLI
   export? (Plan default: export included via Phase 8 path,
   step 9.6; narrative generation stretch.)
4. Skills/memory browsers in MVP or stretch? (Plan default:
   stretch, §6.4.)
