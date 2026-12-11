#!/bin/sh
# Live verification Phase 5 (docs/live-smoke-phase-5.md).
# Lab fixture only: planted-secret repo + localhost scope.
# Requires a FRESH provider key via environment; never paste keys.
set -eu

if [ -z "${RUSTYSEC_API_KEY:-}" ]; then
    echo "live-smoke-phase-5: RUSTYSEC_API_KEY not set (fresh key via env only)" >&2
    exit 2
fi
BIN="${RUSTYSEC_BIN:-./target/release/rustysec}"
if [ ! -x "$BIN" ]; then
    echo "live-smoke-phase-5: $BIN not executable; cargo build --release -j 2 first" >&2
    exit 2
fi

FIXTURE="$(mktemp -d)"
trap 'rm -rf "$FIXTURE"' EXIT
mkdir -p "$FIXTURE/repo/src"
printf 'fn main() { println!("hello"); }\n' > "$FIXTURE/repo/src/main.rs"
printf 'api_key = "synthetic-secret-value-0000"\n' > "$FIXTURE/repo/config.txt"
cat > "$FIXTURE/scope.toml" <<'EOF'
name = "lab-localhost"
allowlist = ["127.0.0.1", "localhost"]
exclusions = []
rate_limit_per_target_per_minute = 300
EOF

echo "== tools doctor =="
"$BIN" tools doctor

echo "== audit with pinned local scanners (deterministic, one synthesis call) =="
"$BIN" audit "$FIXTURE/repo" --tool gitleaks_scan --tool semgrep_scan \
    >"$FIXTURE/audit.log" 2>&1
cat "$FIXTURE/audit.log"
if grep -q "synthetic-secret-value-0000" "$FIXTURE/audit.log"; then
    echo "FAIL: planted secret value printed" >&2; exit 1
fi

echo "== scan lab target (httpx, deterministic) =="
"$BIN" --scope "$FIXTURE/scope.toml" scan 127.0.0.1 \
    --tool httpx_probe --approve-class network-active \
    >"$FIXTURE/scan1.log" 2>&1
cat "$FIXTURE/scan1.log"
echo "== repeat scan (cache hit + age required) =="
"$BIN" --scope "$FIXTURE/scope.toml" scan 127.0.0.1 \
    --tool httpx_probe --approve-class network-active \
    >"$FIXTURE/scan2.log" 2>&1
cat "$FIXTURE/scan2.log"
# Decision 0007 regression: the repeat scan must actually execute
# the pinned step (from cache) — model-mediated skipping fails here.
if ! grep -q "cache hits=1" "$FIXTURE/scan2.log"; then
    echo "FAIL: repeat scan did not disclose a cache hit" >&2; exit 1
fi
echo "== usage =="
"$BIN" usage
echo "live-smoke-phase-5 done: secret absent, repeat scan cache-hit verified"
