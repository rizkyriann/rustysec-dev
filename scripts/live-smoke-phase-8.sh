#!/bin/sh
# Live verification Phase 8 (docs/live-smoke-phase-8.md).
# Deterministic reports first (no key), then one narrative call.
# Requires a FRESH provider key via environment; never paste keys.
set -eu

if [ -z "${RUSTYSEC_API_KEY:-}" ]; then
    echo "live-smoke-phase-8: RUSTYSEC_API_KEY not set (fresh key via env only)" >&2
    exit 2
fi
BIN="${RUSTYSEC_BIN:-./target/release/rustysec}"
if [ ! -x "$BIN" ]; then
    echo "live-smoke-phase-8: $BIN not executable; cargo build --release -j 2 first" >&2
    exit 2
fi
export PATH="$HOME/.local/bin:$PATH"

OUT="$(mktemp -d)"
trap 'rm -rf "$OUT"' EXIT

echo "== deterministic reports (zero LLM calls) =="
"$BIN" report --type audit --out "$OUT/audit.md" --force
"$BIN" report --type executive --format html --out "$OUT/exec.html" --force
"$BIN" report --format json --out "$OUT/report.json" --force
"$BIN" report check

echo "== narrative executive (reporting budget) =="
"$BIN" report --type audit --narrative executive --yes \
    --out "$OUT/audit-narrative.md" --force
ls -la "$OUT"

echo "== usage + audit chain =="
"$BIN" usage
"$BIN" data audit-verify
echo "live-smoke-phase-8 done: verify no secret values in reports above"
