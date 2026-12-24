#!/bin/sh
# The long checks, for a run every night: what takes too long for the gate of every commit
# (scripts/gate.sh). Runs each step below whatever the ones before it did, prints one line for
# each with what it counted, and exits 1 if any of them failed.
#
#   scripts/nightly.sh [<step>...]
#       Runs the steps named. With none named, runs those of NIGHTLY_STEPS, or all of them in the
#       order of the list.
#
# A step is one line of `steps`: its name, then its command, which runs from the root of the
# repository. A new step is a new line.
#
# How much each step does is set by these, so that a short run can show that the script works:
#   NIGHTLY_FUZZ_SECONDS    how long each fuzz target runs, on the corpus kept from earlier runs
#                           (default 300)
#   NIGHTLY_SOAK_SEEDS      the seeds of the soak of one node (default 20000)
#   NIGHTLY_SOAK_STEPS      the steps each of them takes (default 600)
#   NIGHTLY_CLUSTER_SEEDS   the seeds of each chaos scenario of a replicated group, on its own and
#                           serving an application (default 240)
#   NIGHTLY_LOOM_BOUND      how often a schedule of a model of the queues may take a thread off
#                           the processor while it could still run (default 3)
#   NIGHTLY_DVIEW_SEEDS     the seeds of the crashes of the store's view under its default
#                           settings, of which the gate runs 30 (default 300, all there are)
#   NIGHTLY_HOPS_REQUESTS   the requests of the count of a group client's hops, of which the gate
#                           sends 200 (default 1000)
#   NIGHTLY_CONFORMANCE_REQUIRE  the protocols whose missing conformance tool fails the night
#                           (CONFORMANCE_REQUIRE; default all, so a missing tool turns the
#                           nightly red, issue #242)
#   NIGHTLY_FAULT_SEEDS     the seeds of each every-fault, writes-in-flight and failing-calls test
#                           (default 2000); the first NIGHTLY_FAULT_SEEDS x the day of the year
#                           are skipped (ZR_SIM_SKIP), so each night runs seeds of its own
#                           (issue #230)
#   NIGHTLY_STATE_SEEDS     the seeds of the DiskStore differential crash-recovery suite
#                           (default 2000)
#   NIGHTLY_DISK_STORE_SEEDS the seeds of each DiskStore simulation test (default 500)
#   NIGHTLY_DRIVER_SEEDS    the seeds of the shipped cluster driver simulation test
#                           (default 2000)
#   NIGHTLY_DRIVER_STEPS    the steps each driver seed takes (default 300)
#   NIGHTLY_MULTIPROCESS_ROUNDS  the chaos and membership rounds of scripts/multiprocess.sh
#                           (default 6)
#
# The membership step runs the chaos plans with online membership changes at
# NIGHTLY_CLUSTER_SEEDS each (issue #229). The segments step runs the group plans on
# segment-backed replica logs with production's defaults, four reused segments and grouped
# appends (ZR_SIM_SEG_REUSE, ZR_SIM_SEG_GROUP; issue #223). The damage step runs the group chaos
# plans with damaged disks, damaged snapshots and reconfiguration at NIGHTLY_CLUSTER_SEEDS (issue
# #227). The loom-io, loom-state and loom-runtime steps run the models of zero-rs-io, zero-rs-state
# and zero-rs-runtime as loom runs zero-rs-base's (issue #221). The minver step stages a clean copy of
# HEAD under target/nightly/minver/src and verifies `cargo +<nightly> update -Z
# direct-minimal-versions` followed by `cargo +<nightly> check --workspace --all-features` without
# touching the repository's Cargo.lock (issue #389).
#
# The dview and hops steps are the full sets of two tests whose gate runs a part. They keep the
# debug assertions and overflow checks of the gate's build. dview builds the workspace's crates at
# opt-level 1, so that its 300 seeds take minutes rather than most of an hour.
#
# The output of each step goes to target/nightly/<step>.log (NIGHTLY_LOGS). A step that fails
# prints the lines of its log that say what failed, what each test that failed printed (its panic
# message included), and then the end of the log. The next run overwrites the log, so a failure
# that comes now and then is known only from what this script printed. A fuzz target that fails
# prints its input in the log in base64 (scripts/fuzz.sh); the input goes into the repository as
# a regression test together with the fix.
#
# Needs what scripts/miri.sh and scripts/fuzz.sh need: the pinned nightly toolchain with Miri and
# rust-src, and cargo-fuzz. The models of the queues need nothing but the stable toolchain: the
# flag in the step's line is what builds them. It changes how every crate is built, so they are
# built into a directory of their own (target/loom), apart from every other build. The step upgrade
# needs the tag v0.2.0 in the repository's git and every crate of the tag's Cargo.lock in cargo's
# cache: it builds 0.2.0 offline (crates/zero-rs/tests/fixtures/0.2.0/make.sh), and fails if a crate
# is missing. The step multiprocess likewise needs the tag v0.3.1 in git and every crate of
# v0.3.1's Cargo.lock in cargo's cache.
set -u
root="$(cd "$(dirname "$0")/.." && pwd)"
logs="${NIGHTLY_LOGS:-$root/target/nightly}"
fuzz_seconds="${NIGHTLY_FUZZ_SECONDS:-300}"
fuzz_jobs="${NIGHTLY_FUZZ_JOBS:-4}"
soak_seeds="${NIGHTLY_SOAK_SEEDS:-20000}"
soak_steps="${NIGHTLY_SOAK_STEPS:-600}"
cluster_seeds="${NIGHTLY_CLUSTER_SEEDS:-240}"
loom_bound="${NIGHTLY_LOOM_BOUND:-3}"
dview_seeds="${NIGHTLY_DVIEW_SEEDS:-300}"
hops_requests="${NIGHTLY_HOPS_REQUESTS:-1000}"
fault_seeds="${NIGHTLY_FAULT_SEEDS:-2000}"
state_seeds="${NIGHTLY_STATE_SEEDS:-2000}"
disk_store_seeds="${NIGHTLY_DISK_STORE_SEEDS:-500}"
driver_seeds="${NIGHTLY_DRIVER_SEEDS:-2000}"
driver_steps="${NIGHTLY_DRIVER_STEPS:-300}"
multiprocess_rounds="${NIGHTLY_MULTIPROCESS_ROUNDS:-6}"
minver_toolchain="${MIRI_TOOLCHAIN:-nightly-2026-11-29}"
day_of_year="$(date -u +%j | sed 's/^0*//')"
fault_skip=$((${day_of_year:-0} * fault_seeds))

steps() {
  cat << EOF
miri     scripts/miri.sh
minver   rm -rf target/nightly/minver && mkdir -p target/nightly/minver/src && git archive HEAD | tar -x -C target/nightly/minver/src && (cd target/nightly/minver/src && CARGO_TARGET_DIR="\$root/target/nightly/minver/target" cargo +$minver_toolchain update -Z direct-minimal-versions && CARGO_TARGET_DIR="\$root/target/nightly/minver/target" cargo +$minver_toolchain check --workspace --all-features) && rm -rf target/nightly/minver
loom     RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS="$loom_bound" cargo test -p zero-rs-base --lib --release --target-dir target/loom -- model::
loom-io     RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS="$loom_bound" cargo test -p zero-rs-io --lib --release --target-dir target/loom -- model::
loom-state  RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS="$loom_bound" cargo test -p zero-rs-state --lib --release --target-dir target/loom -- model::
loom-runtime  RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS="$loom_bound" cargo test -p zero-rs-runtime --lib --release --target-dir target/loom -- model::
fuzz     FUZZ_JOBS="$fuzz_jobs" scripts/fuzz.sh run all "$fuzz_seconds"
soak     ZR_SIM_SEEDS="$soak_seeds" ZR_SIM_STEPS="$soak_steps" cargo test -p zero-rs-sim --release --test soak -- --nocapture
cluster  ZR_SIM_SEEDS="$cluster_seeds" cargo test -p zero-rs-sim --release --test cluster -- --nocapture
served   ZR_SIM_SEEDS="$cluster_seeds" cargo test -p zero-rs-sim --release --test served -- --nocapture
membership  ZR_SIM_SEEDS="$cluster_seeds" cargo test -p zero-rs-sim --release --test cluster_membership -- --nocapture
segments ZR_SIM_STORE=segments ZR_SIM_SEEDS="$cluster_seeds" ZR_SIM_SEG_REUSE=4 ZR_SIM_SEG_GROUP=1 cargo test -p zero-rs-sim --release --test cluster --test cluster_membership -- --nocapture
driver   ZR_SIM_SEEDS="$driver_seeds" ZR_SIM_STEPS="$driver_steps" cargo test -p zero-rs-sim --release --test cluster_shipped_driver -- --nocapture
faults   ZR_SIM_SEEDS="$fault_seeds" ZR_SIM_SKIP="$fault_skip" cargo test -p zero-rs-sim --release --test every_fault --test writes_in_flight --test failing_calls -- --nocapture
damage   ZR_SIM_SEEDS="$cluster_seeds" cargo test -p zero-rs-sim --release --test cluster_transfer_and_damage -- --nocapture
state    ZR_SIM_SEEDS="$state_seeds" cargo test -p zero-rs-state --release --test state_store_diff -- --nocapture
disk-store  ZR_SIM_SEEDS="$disk_store_seeds" cargo test -p zero-rs-sim --release --test disk_store_sim -- --nocapture
dview    ZR_SIM_SEEDS="$dview_seeds" CARGO_PROFILE_TEST_OPT_LEVEL=1 cargo test -p zero-rs-store --features simulator --test dview_faults
hops     ZR_GROUP_HOPS_REQUESTS="$hops_requests" cargo test -p zero-rs-server --test group_hops -- --nocapture
conformance  scripts/conformance/run.sh selftest && CONFORMANCE_REQUIRE="${NIGHTLY_CONFORMANCE_REQUIRE:-all}" scripts/conformance/run.sh
connections  scripts/connections.sh
upgrade  rm -rf target/nightly/upgrade/tag && mkdir -p target/nightly/upgrade/tag && git archive v0.2.0 | tar -x -C target/nightly/upgrade/tag && sh crates/zero-rs/tests/fixtures/0.2.0/make.sh against target/nightly/upgrade/tag target/nightly/upgrade .
multiprocess  NIGHTLY_MULTIPROCESS_ROUNDS="$multiprocess_rounds" scripts/multiprocess.sh
EOF
}
# Steps that wait for what they would run: none now.
# The dependency audit (cargo deny check) and public API baseline check (scripts/api-check.py)
# are not here: they are the deny and api steps of the gate.

# command_of <step>: the command of a step, or nothing if there is no such step.
command_of() {
  steps | awk -v name="$1" '$1 == name { sub(/^[^ ]+ +/, ""); print; exit }'
}

# raise_open_files: on Linux, raise the soft open-files limit to at least 524288 when the hard
# limit allows it, so server checks using the default 100,000 connections per edge pass without
# lowering a higher soft limit.
raise_open_files() {
  [ "$(uname -s 2> /dev/null || true)" = Linux ] || return 0
  _fd_want=524288
  _fd_soft="$(ulimit -S -n 2> /dev/null || true)"
  _fd_hard="$(ulimit -H -n 2> /dev/null || true)"
  case "$_fd_soft" in
    unlimited | '' | *[!0-9]*) return 0 ;;
  esac
  if [ "${#_fd_soft}" -gt 9 ] || [ "$_fd_soft" -ge "$_fd_want" ]; then
    return 0
  fi
  _fd_target="$_fd_want"
  case "$_fd_hard" in
    unlimited) ;;
    '' | *[!0-9]*) return 0 ;;
    *)
      if [ "${#_fd_hard}" -le 9 ]; then
        if [ "$_fd_hard" -le "$_fd_soft" ]; then
          return 0
        fi
        if [ "$_fd_hard" -lt "$_fd_target" ]; then
          _fd_target="$_fd_hard"
        fi
      fi
      ;;
  esac
  ulimit -S -n "$_fd_target" 2> /dev/null || true
}

# run <step>: one step, its line, and what its log counted.
run() {
  log="$logs/$1.log"
  command="$(command_of "$1")"
  start="$(date +%s)"
  (cd "$root" && raise_open_files && eval "$command") > "$log" 2>&1
  code=$?
  took=$(($(date +%s) - start))
  if [ "$code" -eq 0 ]; then
    echo "nightly: $1: ok, ${took}s"
  else
    echo "nightly: $1: FAILED with exit $code, ${took}s"
    failed="$failed $1"
  fi
  grep -E '^fuzz: |^conformance: |^connections: |^multiprocess: |^test result: | seeds of [0-9]+ steps|^test .* FAILED$|panicked at|^error' "$log" |
    head -n 60
  if [ "$code" -ne 0 ]; then
    # The test harness gives back what a failed test printed between `---- <name> stdout ----`
    # and the list that starts with `failures:`. A step whose tests run with --nocapture has no
    # such block, since what they print goes straight to the log: for it, the log from the first
    # panic on.
    awk '/^---- .* stdout ----$/ { block = 1; blocks = 1 }
      /^failures:$/ { block = 0 }
      block { print; next }
      / panicked at / { after = 1 }
      after && !blocks' "$log" | head -n 200
    echo "nightly: $1: the end of $log:"
    tail -n 40 "$log"
  fi
}

names="$(steps | awk '{ print $1 }' | tr '\n' ' ')"
[ "$#" -gt 0 ] || set -- ${NIGHTLY_STEPS:-$names}
for step in "$@"; do
  if [ -z "$(command_of "$step")" ]; then
    echo "nightly: no step named $step; the steps are: $names" >&2
    exit 2
  fi
done
mkdir -p "$logs"
failed=""
for step in "$@"; do
  run "$step"
done
if [ -n "$failed" ]; then
  echo "nightly: FAILED:$failed"
  exit 1
fi
echo "nightly: passed"
