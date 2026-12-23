#!/bin/sh
# The gate: what every commit has to pass. Runs each step below whatever the ones before it did,
# prints one line for each, and exits 1 if any of them failed.
#
#   lock    Cargo.lock and fuzz/Cargo.lock are what the manifests ask for
#   fmt     the workspace and the fuzz workspace are formatted
#   readme  scripts/readme-check.py: README.md names the workspace's release, and its links work
#           on crates.io, which shows it as the zero-rs crate's README
#   api     docs/API.md covers every published public item and CHANGELOG.md lists every break
#   clippy  no lint, in any target, with every feature, and for zero-rs-store, zero-rs-client,
#           zero-rs-runtime and zero-rs-server with their default features too
#   test    the tests of the whole workspace, with every feature, then those of zero-rs-store,
#           zero-rs-client, zero-rs-runtime and zero-rs-server with their default features
#   doc     the documentation builds with no warning
#   fuzz    scripts/fuzz.sh check: the fuzz workspace's lints and tests, and every seed run once
#   msrv    the tests of the whole workspace, with every feature, under the toolchain that is the
#           rust-version of Cargo.toml (see step_msrv below). When the test step ran before it in
#           the same run, passed, and ran under that very release, msrv says so and does not run
#           the tests again.
#   deny    cargo deny check with deny.toml, for the workspace and for the fuzz workspace: the
#           advisories, the yanked versions, the licences, the banned crates and the sources
#   loom    the loom models of zero-rs-base, zero-rs-io, zero-rs-state and zero-rs-runtime compile
#           (the nightly runs them)
#   interop scripts/interop.sh: third-party clients (OpenSSL, curl, quiche-client, aioquic, Node,
#           Python, and Paho when present) against one live zr-ledger across all 10 protocols
#
#   scripts/gate.sh [<step>...]
#       Runs the steps named. With none named, runs those of GATE_STEPS, or all of them in the
#       order above.
#
# The test step (and the msrv step when it runs the tests) has a time limit, GATE_TEST_LIMIT
# seconds (default 2700, which is 45 minutes; 0 sets none; it needs the `timeout` command, and
# without one no limit is set). When the limit is hit the step fails, and the gate prints a line
# that says so and the last lines of the step's output: a test that hangs shows there.
#
# When every step has run the gate prints one line for each step with its exit code, a line
# "gate: tests: binaries N passed M failed F ignored I" summed over the test step's log, a line
# "gate: tests: self-skipped K" counting the tests that passed after printing that they skipped
# themselves (no device, no io_uring, no /dev/shm), and
# then "gate: passed" or "gate: FAILED:" with the names of the steps that failed. The exit is 0
# only when all steps passed.
#
# The output of each step goes to target/gate/<step>.log (GATE_LOGS). A step that fails prints
# the lines of its log that say what failed, what each test that failed printed (its panic
# message included), and then the end of the log. The next run overwrites the log, so a failure
# that comes now and then is known only from what the gate printed.
#
# Needs the stable toolchain with rustfmt and clippy. The msrv step also needs an installed
# toolchain whose version is the rust-version of Cargo.toml; it never installs one, and fails,
# naming the toolchains it found, when there is none. (ZR_MSRV replaces the version it reads, for
# trying that failure.) The script says nothing about the machine it runs on and sets nothing for
# it: what a runner has to declare is set where the runner is defined, under scripts/ci/, or in
# the environment of the call. ZR_EXPECT_URING=1 says that io_uring must be there, so that a run
# in which the log fell back to plain writes fails instead of passing on the slower path; the
# tests read it, and the script passes it through as it is. Set it only on a machine whose kernel
# allows io_uring.
#
# The deny step needs cargo-deny installed (`cargo install --locked cargo-deny`); it never
# installs it, and fails, saying so, when there is none. It also needs the network: its check of
# the advisories downloads the advisory database (RustSec) each time it runs, and fails when it
# cannot. Every other step works from what a build has already fetched.
#
# Steps that wait for what they would run: none now. Each becomes a name in `steps` and a function
# below once what it runs is there.
set -u
root="$(cd "$(dirname "$0")/.." && pwd)"
logs="${GATE_LOGS:-$root/target/gate}"
steps="lock fmt readme api clippy test doc fuzz msrv deny loom interop"
limit="${GATE_TEST_LIMIT:-2700}"

# raise_open_files: on Linux, raise the soft open-files limit to at least 524288 when the hard
# limit allows it, so tests using the default 100,000 connections per edge pass without lowering a
# higher soft limit.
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

# limited <command>...: the command, under the time limit of the tests when there is one. Exit 124
# (or 137, when it had to be killed) means the limit was hit.
limited() {
  if [ "$limit" -gt 0 ] && command -v timeout > /dev/null; then
    timeout -k 30 "$limit" "$@"
  else
    "$@"
  fi
}

step_lock() {
  cargo metadata --locked --format-version 1 > /dev/null &&
    cargo metadata --locked --format-version 1 --manifest-path fuzz/Cargo.toml > /dev/null
}

step_fmt() {
  cargo fmt --all -- --check &&
    cargo fmt --all --manifest-path fuzz/Cargo.toml -- --check
}

step_readme() {
  command -v python3 > /dev/null || {
    echo "error: python3 is required for the readme step" >&2
    return 1
  }
  python3 -B scripts/readme-check.py --self-test &&
    python3 -B scripts/readme-check.py
}

step_api() {
  command -v python3 > /dev/null || {
    echo "error: python3 is required for the api step" >&2
    return 1
  }
  python3 -B scripts/api-check.py --self-test &&
    python3 -B scripts/api-check.py --check
}

step_clippy() {
  cargo clippy --workspace --all-targets --all-features -- -D warnings &&
    # The crates with code under cfg(not(feature = ...)) are linted as built by default too, so
    # the request path an application gets without features is linted (issue #191).
    cargo clippy -p zero-rs-store -p zero-rs-client -p zero-rs-runtime -p zero-rs-server --all-targets -- -D warnings
}

# run_tests [env-args...]: runs the workspace test suite using cargo-nextest when installed
# (falling back to cargo test, or when GATE_USE_CARGO_TEST=1), plus doc-tests.
run_tests() {
  raise_open_files
  if [ "${GATE_USE_CARGO_TEST:-0}" != 1 ] && command -v cargo-nextest > /dev/null 2>&1; then
    _rt_rc=0
    limited "$@" cargo nextest run --workspace --all-features --no-fail-fast --color=never \
      --status-level=fail --final-status-level=slow --success-output=final || _rt_rc=$?
    limited "$@" cargo test --workspace --all-features --doc --no-fail-fast || _rt_rc=$?
    return "$_rt_rc"
  fi
  limited "$@" cargo test --workspace --all-features --no-fail-fast
}

step_test() {
  _st_rc=0
  run_tests env || _st_rc=$?
  # The default build of the crates with code under cfg(not(feature = ...)) is tested too: it is
  # the request path an application gets without features (issue #191).
  if [ "${GATE_USE_CARGO_TEST:-0}" != 1 ] && command -v cargo-nextest > /dev/null 2>&1; then
    limited cargo nextest run -p zero-rs-store -p zero-rs-client -p zero-rs-runtime -p zero-rs-server --no-fail-fast --color=never \
      --status-level=fail --final-status-level=slow --success-output=final || _st_rc=$?
    limited cargo test -p zero-rs-store -p zero-rs-client --doc --no-fail-fast || _st_rc=$?
  else
    limited cargo test -p zero-rs-store -p zero-rs-client -p zero-rs-runtime -p zero-rs-server --no-fail-fast || _st_rc=$?
  fi
  return "$_st_rc"
}

# step_loom: the loom models of zero-rs-base, zero-rs-io, zero-rs-state and zero-rs-runtime still
# compile. The nightly runs them (scripts/nightly.sh loom, loom-io, loom-state, loom-runtime); this
# step only builds them, into a directory of their own, so that a model that stops compiling fails
# the commit that broke it (issue #221).
step_loom() {
  RUSTFLAGS="--cfg loom" cargo test -p zero-rs-base -p zero-rs-io -p zero-rs-state -p zero-rs-runtime --lib \
    --release --no-run --target-dir target/loom
}

step_interop() {
  raise_open_files
  limited scripts/interop.sh
}

step_doc() {
  RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
}

step_fuzz() {
  scripts/fuzz.sh check
}

# step_msrv: the tests of the whole workspace under the toolchain that is the rust-version of
# Cargo.toml. A version of two parts ("1.100") matches any installed 1.100.x release; one of three
# parts matches only itself. The installed toolchains come from `rustup toolchain list`, each is
# asked for its rustc --version, and a pre-release or nightly never matches. Only a toolchain found
# this way is ever named, and RUSTUP_AUTO_INSTALL=0 keeps rustup from fetching anything. ZR_MSRV
# replaces the version read from Cargo.toml, to try the case where no toolchain matches.
# The tests are not run a second time when the toolchain found is the release that cargo runs
# without an override (the active one) and the test step has already passed in this same run (the
# loop below sets test_passed): that run was under the same compiler. In every other case, such as
# msrv named alone, test failed or not among the steps, or an active toolchain that is another
# release, the tests run under the toolchain found.
step_msrv() {
  want="${ZR_MSRV:-$(sed -n '/^\[workspace\.package\]/,/^\[/s/^rust-version *= *"\([^"]*\)".*/\1/p' Cargo.toml)}"
  if [ -z "$want" ]; then
    echo "msrv: no rust-version in the [workspace.package] table of Cargo.toml" >&2
    return 1
  fi
  if ! command -v rustup > /dev/null; then
    echo "msrv: rustup is not installed, so the toolchains cannot be listed; wanted $want" >&2
    return 1
  fi
  found=""
  use=""
  for tc in $(rustup toolchain list 2> /dev/null | awk '$1 != "no" { print $1 }'); do
    have="$(RUSTUP_AUTO_INSTALL=0 RUSTUP_TOOLCHAIN="$tc" rustc --version 2> /dev/null | awk '{ print $2 }')"
    [ -n "$have" ] || continue
    found="$found $tc (rustc $have)"
    case "$have" in *-*) continue ;; esac
    case "$want" in
      *.*.*) [ "$have" = "$want" ] || continue ;;
      *) case "$have" in "$want".*) ;; *) continue ;; esac ;;
    esac
    use="$tc"
    break
  done
  if [ -z "$use" ]; then
    echo "msrv: no installed toolchain is $want, the rust-version; the installed ones are:${found:- none}" >&2
    return 1
  fi
  active="$(rustc --version 2> /dev/null | awk '{ print $2 }')"
  if [ "$test_ran" = yes ] && [ "$active" = "$have" ]; then
    if [ "$test_passed" = yes ]; then
      echo "msrv: the test step ran under rustc $have, which is the rust-version: not run again"
    else
      echo "msrv: the test step already ran and failed under rustc $have, which is the rust-version: not run again"
    fi
    return 0
  fi
  echo "msrv: testing with the toolchain $use ($have), for rust-version $want"
  run_tests env RUSTUP_AUTO_INSTALL=0 RUSTUP_TOOLCHAIN="$use"
}

# step_deny: cargo-deny with deny.toml, on the workspace and then on the fuzz workspace, which has
# a lock file of its own. Both runs read the one deny.toml at the root.
step_deny() {
  command -v cargo-deny > /dev/null || {
    echo "error: cargo-deny is required for the deny step (cargo install --locked cargo-deny)" >&2
    return 1
  }
  _dn_rc=0
  cargo deny check || _dn_rc=$?
  cargo deny --manifest-path fuzz/Cargo.toml check || _dn_rc=$?
  return "$_dn_rc"
}

# counts <log>: the tests a log reports, summed over its test binaries, if it reports any.
counts() {
  awk '
    /^test result:/ { p += $4; f += $6; i += $8; n += 1 }
    /^[[:space:]]*Starting [0-9]+ tests? across [0-9]+ binar/ { n += $5 }
    /^[[:space:]]*Summary \[/ {
      s = $0
      if (match(s, /[0-9]+ passed/)) { p += substr(s, RSTART, RLENGTH) + 0; seen = 1 }
      if (match(s, /[0-9]+ failed/)) { f += substr(s, RSTART, RLENGTH) + 0; seen = 1 }
      if (match(s, /[0-9]+ timed out/)) { f += substr(s, RSTART, RLENGTH) + 0; seen = 1 }
      if (match(s, /[0-9]+ skipped/)) { i += substr(s, RSTART, RLENGTH) + 0; seen = 1 }
    }
    END { if (n || seen) printf ", %d passed, %d failed, %d ignored in %d binaries", p, f, i, n }
  ' "$1"
}

# run <step>: one step, and its line.
run() {
  log="$logs/$1.log"
  start="$(date +%s)"
  (cd "$root" && "step_$1") > "$log" 2>&1
  code=$?
  if [ "$1" = test ]; then
    test_ran=yes
    [ "$code" -eq 0 ] && test_passed=yes
  fi
  took=$(($(date +%s) - start))
  if [ "$code" -eq 0 ]; then
    echo "gate: $1: ok, ${took}s$(counts "$log")"
    [ "$1" = interop ] && grep '^interop: ' "$log" || true
    return
  fi
  echo "gate: $1: FAILED with exit $code, ${took}s$(counts "$log")"
  [ "$1" = interop ] && grep '^interop: ' "$log" || true
  case "$1:$code" in
    test:124 | test:137 | msrv:124 | msrv:137)
      echo "gate: $1: HIT ITS TIME LIMIT OF ${limit}s (GATE_TEST_LIMIT): a test hung; the last lines of its output:"
      tail -n 6 "$log" | cut -c1-300
      ;;
  esac
  grep -E '^(error|warning)|^test .* FAILED$|^[[:space:]]*(FAIL|TIMEOUT) \[|panicked at|^Diff in ' "$log" | head -n 40
  # The test harness gives back what a failed test printed between `---- <name> stdout ----`
  # and the list that starts with `failures:`.
  awk '/^---- .* stdout ----$/ { p = 1 } /^failures:$/ { p = 0 } p' "$log" | head -n 200
  echo "gate: $1: the end of $log:"
  tail -n 25 "$log"
  failed="$failed $1"
}

# tests <log>: the one line of totals the coordinator reads.
tests() {
  awk '
    /^test result:/ { p += $4; f += $6; i += $8; n += 1 }
    /^[[:space:]]*Starting [0-9]+ tests? across [0-9]+ binar/ { n += $5 }
    /^[[:space:]]*Summary \[/ {
      s = $0
      if (match(s, /[0-9]+ passed/)) { p += substr(s, RSTART, RLENGTH) + 0; seen = 1 }
      if (match(s, /[0-9]+ failed/)) { f += substr(s, RSTART, RLENGTH) + 0; seen = 1 }
      if (match(s, /[0-9]+ timed out/)) { f += substr(s, RSTART, RLENGTH) + 0; seen = 1 }
      if (match(s, /[0-9]+ skipped/)) { i += substr(s, RSTART, RLENGTH) + 0; seen = 1 }
    }
    END { if (n || seen) printf "gate: tests: binaries %d passed %d failed %d ignored %d\n", n, p, f, i }
  ' "$1"
}

# self_skipped <log>: how many tests that passed said they skipped themselves (a test that finds no
# device, no io_uring or no /dev/shm prints a line starting "skipped" and passes), so that a run
# where they did not run is told apart from one where they ran (issue #191).
self_skipped() {
  printf 'gate: tests: self-skipped %d\n' "$(grep -cE '^[[:space:]]*skipped( [^:]*)?: ' "$1" || true)"
}

[ "$#" -gt 0 ] || set -- ${GATE_STEPS:-$steps}
for step in "$@"; do
  case " $steps " in
    *" $step "*) ;;
    *)
      echo "gate: no step named $step; the steps are: $steps" >&2
      exit 2
      ;;
  esac
done
mkdir -p "$logs"
failed=""
report=""
test_ran=no
test_passed=no
rm -f "$logs/test.counts"
for step in "$@"; do
  run "$step"
  report="$report gate: summary: $step exit $code
"
  [ "$step" = test ] && tests "$logs/test.log" > "$logs/test.counts" &&
    self_skipped "$logs/test.log" >> "$logs/test.counts"
done
[ -s "$logs/test.counts" ] && cat "$logs/test.counts"
printf '%s' "$report" | sed 's/^ //'
if [ -n "$failed" ]; then
  echo "gate: FAILED:$failed"
  exit 1
fi
echo "gate: passed"
