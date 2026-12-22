#!/bin/sh
# Builds the v0.3.1 group node fixture offline alongside HEAD's zr-ledger and
# zr-ctl binaries, then runs the ignored multi-process chaos and rolling
# upgrade tests in bench/tests/ledger_group.rs.
#
# Requires tag v0.3.1 in git and every crate of v0.3.1's Cargo.lock (plus
# HEAD's Cargo.lock) in cargo's offline cache.
# Optional: ZR_V031_ARCHIVE=/path/to/v0.3.1.tar when running outside a git clone.
set -eu

root="$(cd "$(dirname "$0")/.." && pwd)"
work="${ZR_MULTIPROCESS_WORK:-$root/target/multiprocess}"
rounds="${NIGHTLY_MULTIPROCESS_ROUNDS:-6}"
target_dir="${CARGO_TARGET_DIR:-$root/target}"

v031_src="$work/v0.3.1"
v031_target="$work/target-v0.3.1"

rm -rf "$v031_src"
mkdir -p "$v031_src" "$v031_target"

if [ -n "${ZR_V031_ARCHIVE:-}" ]; then
  tar -xf "$ZR_V031_ARCHIVE" -C "$v031_src"
else
  git -C "$root" archive v0.3.1 | tar -x -C "$v031_src"
fi
mkdir -p "$v031_src/bench/examples"
cp "$root/crates/zero-rs/tests/fixtures/0.3.1/node_v0_3.rs" \
  "$v031_src/bench/examples/group_node.rs"

(
  cd "$v031_src"
  CARGO_TARGET_DIR="$v031_target" \
    cargo build --release --locked --offline -p zero-rs-bench --example group_node
)

(
  cd "$root"
  cargo build --release --locked --offline -p zero-rs-bench --bin zr-ledger
  cargo build --release --locked --offline -p zero-rs-client --features dir,archive --bin zr-ctl
  ZR_LEDGER_BIN="$target_dir/release/zr-ledger" \
  ZR_CTL_BIN="$target_dir/release/zr-ctl" \
  ZR_V031_NODE_BIN="$v031_target/release/examples/group_node" \
  ZR_MULTIPROCESS_ROUNDS="$rounds" \
    cargo test --release --locked --offline -p zero-rs-bench --test ledger_group \
      -- --ignored --test-threads=1 --nocapture
)

echo "multiprocess: ok, chaos rounds=${rounds} + rolling upgrade v0.3.1 -> HEAD passed"
