# Live smoke — Phase 9 TUI

Status: **automated PTY smoke run 2026-12-10** (see "Actually run"
below); **live-LLM + SSH/tmux manual checklist pending** a fresh
provider key and a real terminal session. Never paste a key in
chat/config; never reuse an exposed key — export a fresh key via
environment only. Lab/fixture targets only.

## Prerequisites

- Release binary: `cargo build --release -j 2`
- Provider config at `~/.config/rustysec/config.toml` (endpoint +
  model names; no key stored).
- For the live part: `export RUSTYSEC_API_KEY=…` (fresh key).
- Scope file for guided scan checks (localhost lab only).

## Automated part

```sh
./scripts/live-smoke-phase-9.sh
```

Checks no-TTY exit 2 with CLI pointer, then a PTY session
(`script(1)`, 80×24, isolated HOME, no API key): dashboard
renders, `3` navigates to Sessions, `2` to Agent, submitting a
prompt shows the clean no-API-key error in scrollback (zero
tokens), `Esc` + `q` quits and the terminal is restored.

## Manual checklist (record date/terminal/results here)

Terminal / SSH / tmux:

- [ ] Real terminal (name/version): launch, all 7 screens, `?`
      help, resize storm (drag corner repeatedly) — no garble,
      state preserved, approval arming survives resize.
- [ ] SSH session: same, note latency; streaming chat redraws
      stay usable (coalesced, no animation timers).
- [ ] tmux: launch inside tmux, copy mode still works (mouse
      off), resize pane, detach/reattach.
- [ ] Small window: 70×20 single pane; <60×15 too-small notice;
      restore size recovers.
- [ ] `NO_COLOR=1` and `TERM=dumb`: mono theme, severity/status
      still text labels.
- [ ] Ctrl-Z suspend/resume (where supported); terminal sane
      after `fg`.
- [ ] Kill -TERM the process mid-modal: terminal restored,
      approval denied in audit log.

Live agent (fresh key, lab only):

- [ ] Chat prompt streams; classification/routing line, envelope
      cards, budget gauges, termination summary all render;
      `rustysec usage` matches the TUI figures.
- [ ] Guided audit form on a fixture repo (gitleaks/semgrep):
      approval modal if prompted; `v` full args; deny once and
      confirm the tool did not run (audit log); approve once and
      confirm synthesis cites evidence IDs, secret never shown.
- [ ] Guided scan form against localhost lab target with scope
      file: out-of-scope target blocked before any traffic;
      in-scope run respects rate cap; cache hit disclosed on
      repeat.
- [ ] Esc cancels a running task (termination user-cancelled,
      exit 130 in summary); second Esc/Ctrl-C exits; session is
      idle/resumable afterwards (`session list`).
- [ ] Resume a session from Sessions (`R`): prior tokens shown,
      approvals fresh, scope-hash mismatch blocked with zero
      provider calls.
- [ ] Actions: rename/archive/export session, finding status
      (validated without evidence refused by storage), report
      export 0600 + `data audit-verify` passes.
- [ ] Approval safety spot-checks: hold Enter before modal opens
      (type-ahead discarded), paste `y` into modal (discarded),
      intrusive class offers no `s`.

## Actually run

- 2026-12-10 (this VM, release binary): automated PTY smoke via
  `scripts/live-smoke-phase-9.sh` — results recorded in
  `docs/decisions/0010-phase-9-decisions.md` (measurements).
  Mock-provider parity (TUI backend vs CLI usage) and real-gate
  approval safety are covered by offline tests, not live calls.
- Live LLM verification: **pending fresh key** (the exposed Groq
  key from Phase 1 is not reused). SSH/tmux manual items pending
  a real terminal session; the PTY smoke covers launch/navigate/
  submit-without-key/quit/restore only.
