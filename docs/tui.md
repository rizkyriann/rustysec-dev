# RustySec TUI (Phase 9)

`rustysec tui` is a terminal UI over the same core as the CLI
(FR-CLI-4): the same agent loop, policy gate, storage, tools,
scope matcher, and report APIs, with no TUI-only logic. Browsing
spends **zero tokens** and constructs no provider; the provider is
constructed only when you submit on the Agent screen. Every action
below names its CLI equivalent — the CLI loses no capability and
remains the accessible interface.

```sh
rustysec tui                       # needs stdin+stdout TTY
rustysec --mode audit --scope scope.toml tui   # global flags apply, as in chat
cargo build --release --no-default-features    # TUI-free minimal build
```

- `--json` / `--quiet` with `tui` are usage errors (exit 2).
- Without a TTY, `tui` exits 2 and points at the CLI equivalents;
  it never half-renders into a pipe.
- A build without the default-on `tui` cargo feature still lists
  `tui` in help and reports that it was built without TUI support
  (exit 2).

## Screens and CLI parity

| # | Screen | CLI equivalent | Actions |
|---|--------|----------------|---------|
| 1 | Dashboard / Usage | `usage` / `findings coverage` / `findings prioritize` | Latest session/task vs caps, all-time separate, phase gauges, cache, recent sessions, findings counts, deterministic coverage gaps + top prioritized next steps |
| 2 | Agent | `chat` / `scan --tool` / `audit --tool` | Live chat prompt; guided scan/audit launch forms; streaming deltas, classification/routing line, envelope cards, budget gauges, cancellation, termination summary |
| 3 | Sessions | `session list/show/resume/rename/archive/delete/export` | `R` resume into Agent, `e` rename, `A` archive/unarchive, `D` delete (confirm modal), `x` export bundle (0600) |
| 4 | Findings | `findings list/show/status/validate/prioritize/coverage/export` | Knowledge CWE/CVE mapping + priority score/next step in detail; `s` status change (Tab cycles), `v` validate (intrusive confirm modal = approve-each), `x` export JSON (0600) |
| 5 | Tools | `tools doctor` | Eleven adapters (detection + version probes, lazy on first entry) + built-in fs/git tools; `r` re-probes |
| 8 | Auth | `auth list/show/forget` | Profiles label/kind/expiry/hosts only (values never rendered); `D` forget (destructive confirm); add via CLI `auth add` (material never typed into the TUI) |
| 6 | Scope | scope matcher via `scan` validation | Read-only viewer + test-target input using the gate's matcher; editing stays in your editor |
| 7 | Report | `report` | Deterministic preview via rustysec-report; `t` type, `f` format, `x` export (Phase 8 path: atomic 0600, audit event, redaction gate blocks) |
| 9 | Engage | `graph chains\|prioritize`, `intent approve\|skip`, `proof list` | Wave F: coverage matrix summary, budget gauge, proof/chain counts, prioritized intent queue with transparent scores; `Enter` proof viewer (chains per-link proof state + bound proof quotes/retests), `A` approve / `S` skip intent (confirm modal; intrusive still approve-each), `[`/`]` switch engagement |

Data loads on entry and on `r` refresh only. There is no polling
timer; an idle TUI consumes ~0 CPU and stays quiet over SSH.
Actions are unavailable while an agent task is running (browsing
stays available); destructive confirms reuse the approval-modal
discipline (default keep/deny, 300 ms arming, Enter/Space/paste/
mouse can never confirm).

### Agent screen

- `Enter` sends the prompt through the same budgeted agent loop as
  `chat` (same context assembly, budgets, gate, accounting; a mock
  test asserts identical recorded usage vs the CLI for the same
  scripted task). Submitting without an API key is a clean error
  in scrollback and spends zero tokens.
- From navigation mode (`Esc` first): `s` opens the guided scan
  form (in-scope target; Tab cycles tool toggles for
  subfinder/httpx/nuclei/nmap/katana/ffuf/whatweb/dalfox — none
  selected = default pipeline — then an optional auth-profile
  label field; dalfox remains intrusive approve-each through the
  gate) and `a` the guided audit form (local path;
  gitleaks/semgrep/trivy toggles).
  Both run the deterministic pinned-tool paths of `scan --tool` /
  `audit --tool` (decision 0007): tools execute in Rust through the
  policy gate, then one synthesis call. Scope is enforcement, not
  legal permission — only scan targets you are authorized to test.
- Streaming assistant text is coalesced before redraw; tool
  proposals/results appear as compact envelope cards (tool, target,
  status, summary/counts, evidence ID, cache age, approval
  decision). Raw tool output never reaches the TUI.
- Budget gauges (task/session) update from usage events; the
  termination line reports reason, exit code, tokens, tool/blocked
  counts, and cache hits.
- Cancellation: first `Esc`/`Ctrl-C` cancels the running task
  (provider stream, guided pins, and tool subprocesses via the gate
  cancel flag), second exits. `q` does not quit mid-task.
- Resume: `R` on Sessions pre-checks offline (session exists,
  scope-hash vs supplied scope, prior tokens), lands on the Agent
  screen, and full resume validation repeats on submit before any
  provider call. Approvals never carry over; a scoped session
  resumed without its scope file is local-only (network-active
  tools blocked), exactly as `session resume`.
- Transcript policy is unchanged (summary by default, full opt-in
  per session); TUI scrollback is in-memory only, capped by
  `[tui] scrollback_lines`, and is not a second transcript store.

## Keys

| Key | Action |
|-----|--------|
| `1`–`9`, `Tab`/`Shift-Tab` | Switch screen (8 = Auth, 9 = Engage) |
| `j`/`k`, arrows | Move / scroll |
| `d`/`u`, `PgUp`/`PgDn` | Page down/up |
| `g`/`G`, `Home`/`End` | Top/bottom |
| `/` | Filter current list (Sessions/Findings/Tools) |
| `Enter` | Open detail / focus input / send prompt (Agent) / apply form |
| `Esc` | Back one level; cancel running task (again to exit); deny modal |
| `r` | Refresh current screen |
| `t` / `f` / `x` | Report type / format / export (Report screen) |
| `R` / `e` / `A` / `D` / `x` | Sessions: resume / rename / archive / delete / export |
| `s` / `v` / `x` | Findings: status / validate (confirm) / export · Agent (nav): scan form / — / — |
| `D` | Auth: forget profile (confirm) |
| `A` / `S` / `[` `]` | Engage: approve intent / skip intent (confirm) / switch engagement; `Enter` proof viewer |
| `a` | Agent (nav): guided audit form |
| `?` | Help overlay |
| `q` | Quit (idle, navigation mode) |
| `Ctrl-C` | Quit when idle; cancel running task (again to exit); deny in modal |

On the Agent screen the prompt has focus first (typing goes to the
prompt, including `q`); `Esc` returns to navigation, `Enter`/`i`
refocuses. The same applies to the scope test input and forms
(`Esc` cancels a form; Tab cycles status or moves to tool toggles,
`j`/`k` + `Space` toggles).

### Approval modal (fixed keys)

Approvals are the safety-critical surface (SEC-5, NFR-USE-1). The
modal shows tool, risk class with plain-language meaning, target,
exact redacted parameters, scope verdict, cache status, and
session/budget figures. Interaction rules are not configurable:

- Focus starts on **Deny**; there is no default-approve path.
- Decision keys arm **300 ms** after the modal opens; earlier
  keystrokes (type-ahead, repeats) are discarded.
- `y` approve once · `s` approve class+target for the session
  (only when offered; intrusive/filesystem-write never offer it) ·
  `n`/`Esc` deny · `a` abort task · `v` full-args view (`j`/`k`
  scroll; long args are never silently elided).
- `Enter`/`Space` never approve, whatever has focus.
- Paste events are discarded while a modal is open; mouse clicks
  cannot approve even when mouse capture is enabled.
- One modal at a time; queued requests serialize with a count.
- `[tui] approval_timeout_secs` (default 0 = wait) auto-**denies**
  on timeout. Auto-approve on timeout is never an option. If the
  UI channel closes, the gate denies (fail-closed).
- Audit events are the gate's, identical to the CLI prompt path
  (asserted by test against a direct handler).

## Config

```toml
[tui]
theme = "default"          # default | high-contrast | mono
mouse = false              # off preserves terminal text selection
approval_timeout_secs = 0  # 0 = wait; timeout always denies
scrollback_lines = 2000    # in-memory cap, not a transcript store

[tui.keys]
quit = "q"
help = "?"
refresh = "r"
filter = "/"
down = "j"
up = "k"
page_down = "d"
page_up = "u"
top = "g"
bottom = "G"
```

Navigation keys may be rebound; approval keys (`y`/`s`/`n`/`a`,
`Esc`) cannot — config validation rejects approval actions and
approval/digit key values. Screen action keys (`R`/`e`/`A`/`D`/
`x`/`s`/`a`/`t`/`f`/`v`) are fixed screen-local keys. Unknown
`[tui]` keys warn like other config sections. `NO_COLOR` (any
value) and `TERM=dumb` force the mono theme; severity/status are
always text labels, never color alone.

## Terminal behavior

- Raw mode + alternate screen + bracketed paste; mouse capture
  only with `[tui] mouse = true`.
- The terminal is restored on normal exit, error, panic (panic
  hook), SIGINT, and SIGTERM (a pending approval is denied and a
  running task cancelled first). A crash must never leave your
  shell in raw mode.
- Minimum viable layout is 80×24; below that screens collapse to a
  single pane, and under 60×15 a too-small notice replaces the UI.
  Resize preserves state, including approval arming.
- Untrusted text (finding titles, hostnames, model output) is
  sanitized before rendering: ANSI/control sequences stripped,
  bidi/zero-width spoofing removed, lengths capped. Model output
  is plain text, never interpreted.
- Screen-reader support in raw-mode TUIs is inherently limited;
  the CLI remains the accessible interface and loses no capability
  (every TUI screen names its CLI equivalent above).
- SSH/tmux: the TUI is a byte stream with no animation timers and
  coalesced streaming redraws, so slow links stay usable; mouse
  off by default preserves tmux copy mode and text selection.
  Manual checklist: `docs/live-smoke-phase-9.md`.

## Not in the TUI (CLI-only, by design)

Scope/config editing, skill/memory authoring, `data` destructive
ops (wipe/prune-apply/restore), report narrative generation
(spends tokens; needs its own confirmation UX), findings
merge/delete/cvss/cite, session import, and any shell. If a
feature cannot be expressed as a CLI/core call, it does not ship
in the TUI either.
