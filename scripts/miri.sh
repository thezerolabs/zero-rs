#!/bin/sh
# Runs zero-rs-base's tests under Miri (DX0890), in three passes:
#   1. the whole crate;
#   2. the CRC-32C tests through the SSE4.2 path;
#   3. the same tests through the AArch64 path.
# Miri takes a hardware path only when the build enables its feature, so passes 2 and 3 enable it.
#
# Needs the pinned nightly with Miri, and the two targets for passes 2 and 3:
#   rustup toolchain install nightly-2026-11-29 --component miri,rust-src
#   rustup target add --toolchain nightly-2026-11-29 x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu
set -eu
nightly="${MIRI_TOOLCHAIN:-nightly-2026-11-29}"
export MIRIFLAGS="${MIRIFLAGS:--Zmiri-strict-provenance -Zmiri-preemption-rate=0.01}"

cargo "+$nightly" miri test -p zero-rs-base
RUSTFLAGS="-C target-feature=+sse4.2" \
  cargo "+$nightly" miri test -p zero-rs-base --target x86_64-unknown-linux-gnu crc
RUSTFLAGS="-C target-feature=+crc" \
  cargo "+$nightly" miri test -p zero-rs-base --target aarch64-unknown-linux-gnu crc
