#!/bin/sh
# Live verification Phase 6 (docs/live-smoke-phase-6.md).
# Lab fixture only: planted-secret repo, isolated throwaway HOME.
# Requires a FRESH provider key via environment; never paste keys,
# never reuse an exposed key. Only RUSTYSEC_API_KEY + tools on PATH
# are required from the operator environment: the isolated HOME is
# seeded with a minimal generated config (no secrets) below.
# Provider/model overrides: RUSTYSEC_SMOKE_BASE_URL,
# RUSTYSEC_SMOKE_MODEL_CHEAP/STANDARD/STRONG.
set -eu

if [ -z "${RUSTYSEC_API_KEY:-}" ]; then
    echo "live-smoke-phase-6: RUSTYSEC_API_KEY not set (fresh key via env only)" >&2
    exit 2
fi
BIN="${RUSTYSEC_BIN:-./target/release/rustysec}"
if [ ! -x "$BIN" ]; then
    echo "live-smoke-phase-6: $BIN not executable; cargo build --release -j 2 first" >&2
    exit 2
fi
# Absolute paths before HOME changes below.
BIN="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(dirname "$SCRIPT_DIR")"
OPERATOR_HOME="$HOME"
GITLEAKS_PATH="$(command -v gitleaks || true)"
SEMGREP_PATH="$(command -v semgrep || true)"
SUBFINDER_PATH="$(command -v subfinder || true)"
HTTPX_PATH="$(command -v httpx || true)"
NUCLEI_PATH="$(command -v nuclei || true)"

FIXTURE="$(mktemp -d)"
cleanup() {
    status=$?
    if [ "$status" -ne 0 ]; then
        echo "live-smoke-phase-6 FAILED (exit $status); fixture preserved at $FIXTURE" >&2
        for log in "$FIXTURE"/*.log; do
            [ -f "$log" ] || continue
            echo "----- $log -----" >&2
            cat "$log" >&2
        done
    else
        rm -rf "$FIXTURE"
    fi
    exit "$status"
}
trap cleanup EXIT
export HOME="$FIXTURE/home"
export XDG_CONFIG_HOME="$HOME/.config"
export XDG_DATA_HOME="$HOME/.local/share"
mkdir -p "$HOME/.config/rustysec" "$FIXTURE/repo/src"
printf 'fn main() { println!("hello"); }\n' > "$FIXTURE/repo/src/main.rs"
printf 'api_key = "aB3dF6hJ9kL2mN5pQ8rS4tV7wX1yZ0c"\n' > "$FIXTURE/repo/config.txt"

# Seed minimal config: isolated HOME has no operator config, so
# provider defaults are placeholders and audit would exit 2.
# Generated here (endpoint/models/pricing/instructions/tools),
# never copied wholesale and never containing secrets.
{
    cat <<EOF
[provider]
kind = "openai-compatible"
base_url = "${RUSTYSEC_SMOKE_BASE_URL:-https://api.groq.com/openai/v1}"
api_key_env = "RUSTYSEC_API_KEY"

[models]
cheap = "${RUSTYSEC_SMOKE_MODEL_CHEAP:-openai/gpt-oss-20b}"
standard = "${RUSTYSEC_SMOKE_MODEL_STANDARD:-openai/gpt-oss-20b}"
strong = "${RUSTYSEC_SMOKE_MODEL_STRONG:-openai/gpt-oss-120b}"
default_tier = "standard"

[models.pricing]
cheap_input = 0.075
cheap_output = 0.30
standard_input = 0.075
standard_output = 0.30
strong_input = 0.15
strong_output = 0.60

[paths]
instructions_dir = "$REPO_ROOT/instructions"

[tools]
EOF
    [ -n "$GITLEAKS_PATH" ] && echo "gitleaks_path = \"$GITLEAKS_PATH\""
    [ -n "$SEMGREP_PATH" ] && echo "semgrep_path = \"$SEMGREP_PATH\""
    [ -n "$SUBFINDER_PATH" ] && echo "subfinder_path = \"$SUBFINDER_PATH\""
    [ -n "$HTTPX_PATH" ] && echo "httpx_path = \"$HTTPX_PATH\""
    [ -n "$NUCLEI_PATH" ] && echo "nuclei_path = \"$NUCLEI_PATH\""
    if [ -d "$OPERATOR_HOME/.config/rustysec/semgrep-rules" ]; then
        echo "semgrep_rules_dir = \"$OPERATOR_HOME/.config/rustysec/semgrep-rules\""
    fi
    if [ -d "$OPERATOR_HOME/nuclei-templates" ]; then
        echo "nuclei_templates_dir = \"$OPERATOR_HOME/nuclei-templates\""
    fi
    true
} > "$HOME/.config/rustysec/config.toml"
cd "$FIXTURE"

check_secret_absent() {
    if grep -q "aB3dF6hJ9kL2mN5pQ8rS4tV7wX1yZ0c" "$1"; then
        echo "FAIL: planted secret value printed in $1" >&2
        exit 1
    fi
}

# Run, always printing the log; propagate the real exit code.
run_logged() {
    log="$1"; shift
    if "$@" >"$log" 2>&1; then
        cat "$log"
    else
        status=$?
        cat "$log" >&2
        echo "FAIL: $* exited $status (log above, fixture preserved)" >&2
        exit "$status"
    fi
}

echo "== audit with pinned gitleaks (deterministic, one synthesis call) =="
run_logged audit1.log "$BIN" audit "$FIXTURE/repo" --tool gitleaks_scan
check_secret_absent audit1.log

echo "== session + findings (offline) =="
"$BIN" session list | tee sessions.log
"$BIN" findings list | tee findings1.log
check_secret_absent findings1.log
SESSION_ID="$(awk 'NR==2 {print $1}' sessions.log)"
if [ -z "$SESSION_ID" ]; then
    echo "FAIL: no session recorded" >&2
    exit 1
fi

echo "== memory add (explicit operator write) =="
"$BIN" memory add --global --kind false-positive-note \
    "generic-api-key in the fixture config.txt is a synthetic planted value"

echo "== resume session (approvals not carried; memory injected) =="
run_logged resume.log "$BIN" session resume "$SESSION_ID" \
    "follow up: which generic-api-key findings remain unverified?"
check_secret_absent resume.log
if ! grep -q "resumed session" resume.log; then
    echo "FAIL: resume not disclosed" >&2
    exit 1
fi

echo "== repeat audit (findings dedup: seen x2, same durable ID) =="
run_logged audit2.log "$BIN" audit "$FIXTURE/repo" --tool gitleaks_scan
check_secret_absent audit2.log
"$BIN" findings list | tee findings2.log
if ! grep -q "seen x2\| 2  unverified" findings2.log && ! grep -Eq "[[:space:]]2[[:space:]]+unverified" findings2.log; then
    echo "FAIL: findings dedup (seen x2) not visible" >&2
    exit 1
fi

echo "== findings export + data status/audit-verify + usage =="
"$BIN" findings export --format md | tee findings.md
check_secret_absent findings.md
"$BIN" data status
"$BIN" data audit-verify
"$BIN" usage
echo "live-smoke-phase-6 done: secret absent, resume + dedup + audit chain verified"
