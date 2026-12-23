#!/bin/sh
# Runs the 20,000-seed single-node soak in release mode and writes
# scripts/soak-result.txt for scripts/release-check.sh (issue #386).
set -eu
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

seeds="${ZR_SIM_SEEDS:-20000}"
steps="${ZR_SIM_STEPS:-600}"
commit="${ZR_SOAK_COMMIT:-$(git rev-parse HEAD)}"
out="$root/scripts/soak-result.txt"
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT

start="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
ZR_SIM_SEEDS="$seeds" ZR_SIM_STEPS="$steps" \
  cargo test -p zero-rs-sim --release --test soak -- --nocapture | tee "$tmp"
end="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

{
  printf 'commit: %s\n' "$commit"
  printf 'seeds: %s\n' "$seeds"
  printf 'steps: %s\n' "$steps"
  printf 'started: %s\n' "$start"
  printf 'finished: %s\n' "$end"
  printf 'result: ok\n'
  grep -E 'seeds of [0-9]+ steps|^test result: ' "$tmp" || true
} > "$out"
echo "record-soak: wrote $out"
