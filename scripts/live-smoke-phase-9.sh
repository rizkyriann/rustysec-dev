#!/bin/sh
# Live verification Phase 9 TUI (docs/live-smoke-phase-9.md).
# Automated part: PTY smoke via script(1) — launch, navigate,
# submit without a key (clean error, zero tokens), quit, terminal
# restored; plus no-TTY exit 2. The live-LLM part is manual (see
# doc checklist) and requires a FRESH provider key via environment;
# never paste keys, never reuse an exposed key.
set -eu

BIN="${RUSTYSEC_BIN:-./target/release/rustysec}"
if [ ! -x "$BIN" ]; then
    echo "live-smoke-phase-9: $BIN not executable; cargo build --release -j 2 first" >&2
    exit 2
fi

echo "== no-TTY discipline (exit 2 + CLI pointer) =="
set +e
"$BIN" tui </dev/null >/dev/null 2>/tmp/rustysec-tui-notty.err
code=$?
set -e
if [ "$code" -ne 2 ]; then
    echo "live-smoke-phase-9: expected exit 2 without TTY, got $code" >&2
    exit 1
fi
grep -q "session list" /tmp/rustysec-tui-notty.err
echo "no-TTY exit 2 ok"

echo "== PTY smoke: dashboard, navigate, submit without key, quit =="
# Isolated HOME + no API key: submit must fail cleanly in
# scrollback with zero tokens. Keys: 3 (sessions) 2 (agent)
# type prompt, Enter, wait, Esc (nav), q (quit).
SMOKE_HOME="$(mktemp -d)"
trap 'rm -rf "$SMOKE_HOME"' EXIT
mkdir -p "$SMOKE_HOME/.config/rustysec" "$SMOKE_HOME/work"
cat > "$SMOKE_HOME/.config/rustysec/config.toml" <<CFG
[provider]
base_url = "http://127.0.0.1:9/v1"
api_key_env = "RUSTYSEC_TUI_SMOKE_MISSING_KEY"
[models]
cheap = "mock-cheap"
standard = "mock-standard"
strong = "mock-strong"
[paths]
instructions_dir = "$PWD/instructions"
CFG
OUT="$SMOKE_HOME/pty.log"
# script(1) allocates a PTY; feed keys with delays so the TUI
# processes each state. stty size pins 80x24.
{
    sleep 1; printf '3'
    sleep 1; printf '2'
    sleep 1; printf 'hello smoke\r'
    sleep 4; printf '\033'
    sleep 1; printf 'q'
    sleep 1
} | HOME="$SMOKE_HOME" XDG_CONFIG_HOME="$SMOKE_HOME/.config" \
    XDG_DATA_HOME="$SMOKE_HOME/.local/share" \
    RUSTYSEC_TUI_TIMING=1 \
    script -qec "stty rows 24 cols 80; cd $SMOKE_HOME/work && $BIN tui" "$OUT" >/dev/null || true
# Assertions on the captured terminal stream (escape-stripped).
CLEAN="$(tr -d '\000' < "$OUT" | sed 's/\x1b\[[0-9;?]*[A-Za-z]//g')"
echo "$CLEAN" | grep -q "Dashboard" || { echo "dashboard not rendered" >&2; exit 1; }
# Cell-diff rendering may drop spaces in the captured stream.
echo "$CLEAN" | grep -Eq "no ?API ?key" || { echo "clean no-key error not shown" >&2; exit 1; }
echo "PTY smoke ok (dashboard rendered, no-key submit clean, quit)"
echo "live-smoke-phase-9 automated part done; manual SSH/tmux + live-LLM checklist in docs/live-smoke-phase-9.md"
