#!/bin/sh
# The gate: what every commit has to pass. Runs each step below whatever the ones before it did,
# prints one line for each, and exits 1 if any of them failed.
#
#   lock    Cargo.lock and fuzz/Cargo.lock are what the manifests ask for
#   fmt     the workspace and the fuzz workspace are formatted
#   clippy  no lint, in any target, with every feature
#   test    the tests of the whole workspace, with every feature
#   doc     the documentation builds with no warning
#   fuzz    scripts/fuzz.sh check: the fuzz workspace's lints and tests, and every seed run once
#   msrv    the tests of the whole workspace, with every feature, under the toolchain that is the
#           rust-version of Cargo.toml (see step_msrv below)
#
#   scripts/gate.sh [<step>...]
#       Runs the steps named. With none named, runs those of GATE_STEPS, or all of them in the
#       order above.
#
# The output of each step goes to target/gate/<step>.log (GATE_LOGS). A step that fails prints
# the lines of its log that say what failed, what each test that failed printed (its panic
# message included), and then the end of the log. The next run overwrites the log, so a failure
# that comes now and then is known only from what the gate printed.
#
# Needs the stable toolchain with rustfmt and clippy. The msrv step also needs an installed
# toolchain whose version is the rust-version of Cargo.toml; it never installs one, and fails,
# naming the toolchains it found, when there is none. (ZR_MSRV replaces the version it reads, for
# trying that failure.) The script says nothing about the machine it runs on: what a runner has to
# declare, such as ZR_EXPECT_URING=1 where io_uring must be there, is set where the runner is
# defined, under scripts/ci/.
#
# Steps that wait for what they would run. Each becomes a name in `steps` and a function below:
#   deny    cargo deny check with deny.toml, once cargo-deny is installed
#   api     the public API compared with the last release's
set -u
root="$(cd "$(dirname "$0")/.." && pwd)"
logs="${GATE_LOGS:-$root/target/gate}"
steps="lock fmt clippy test doc fuzz msrv"

step_lock() {
  cargo metadata --locked --format-version 1 > /dev/null &&
    cargo metadata --locked --format-version 1 --manifest-path fuzz/Cargo.toml > /dev/null
}

step_fmt() {
  cargo fmt --all -- --check &&
    cargo fmt --all --manifest-path fuzz/Cargo.toml -- --check
}

step_clippy() {
  cargo clippy --workspace --all-targets --all-features -- -D warnings
}

step_test() {
  cargo test --workspace --all-features --no-fail-fast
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
  echo "msrv: testing with the toolchain $use ($have), for rust-version $want"
  RUSTUP_AUTO_INSTALL=0 RUSTUP_TOOLCHAIN="$use" cargo test --workspace --all-features --no-fail-fast
}

# counts <log>: the tests a log reports, summed over its test binaries, if it reports any.
counts() {
  awk '/^test result:/ { p += $4; f += $6; i += $8; n += 1 }
    END { if (n) printf ", %d passed, %d failed, %d ignored in %d binaries", p, f, i, n }' "$1"
}

# run <step>: one step, and its line.
run() {
  log="$logs/$1.log"
  start="$(date +%s)"
  (cd "$root" && "step_$1") > "$log" 2>&1
  code=$?
  took=$(($(date +%s) - start))
  if [ "$code" -eq 0 ]; then
    echo "gate: $1: ok, ${took}s$(counts "$log")"
    return
  fi
  echo "gate: $1: FAILED with exit $code, ${took}s$(counts "$log")"
  grep -E '^(error|warning)|^test .* FAILED$|panicked at|^Diff in ' "$log" | head -n 40
  # The test harness gives back what a failed test printed between `---- <name> stdout ----`
  # and the list that starts with `failures:`.
  awk '/^---- .* stdout ----$/ { p = 1 } /^failures:$/ { p = 0 } p' "$log" | head -n 200
  echo "gate: $1: the end of $log:"
  tail -n 25 "$log"
  failed="$failed $1"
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
for step in "$@"; do
  run "$step"
done
if [ -n "$failed" ]; then
  echo "gate: FAILED:$failed"
  exit 1
fi
echo "gate: passed"
