#!/bin/sh
# Builds the generator and cross-version harnesses beside this script against
# zero-rs 0.2.0 (and the current tree), and runs them.
#
#   make.sh fixtures <tree> <work> [<out>]
#   make.sh read <tree> <work> <data directory> [<what its writer read>]
#   make.sh cross <tree> <work> <tree of this build>
#   make.sh against <tree> <work> <tree of this build>
#
# <tree> is a source tree of the tag v0.2.0: a checkout of it, or the files
# of `git archive v0.2.0`. It is only read. <work> is a directory for the
# script's own files: the copy of the tag it builds in (<work>/v0.2.0, which
# may itself be given as <tree> to build again without copying), the scratch
# copy of <tree of this build> (<work>/current), the build target directories
# kept between runs, and what each mode writes.
#
# fixtures  writes the data directory with 0.2.0 and copies it, with its
#           records (commands.txt, expected.txt, read-by-0.2.0.txt), to <out>,
#           by default the directory of this script, replacing what is there.
# read      has 0.2.0 read a copy of <data directory>, each store on its own,
#           and prints a line for each store: what it read, or how it
#           refused. Given the lines in which the build that wrote the
#           directory says what it read from it, it compares each store
#           0.2.0 read with them, and fails if one differs. The directory
#           itself is left as it is.
# cross     builds cross_v0_2.rs against 0.2.0 and cross_current.rs against
#           a scratch copy of <tree of this build> (leaving <tree of this
#           build> untouched), and runs both directions over loopback with an
#           ephemeral port: 0.2.0 client against current server, and current
#           client against 0.2.0 server.
# against   runs, in <tree of this build>, the upgrade test of the zero-rs
#           crate, which leaves in <work>/against a directory it upgraded
#           from the fixtures (upgraded), the fixtures as it leaves them
#           when it opens them and stops with nothing appended (opened),
#           and one it wrote from nothing (fresh), each with what this build
#           read from it; then has 0.2.0 read and compare each, as read
#           does; and then runs the cross-version client/server checks, as
#           cross does. It fails if 0.2.0 misreads a store it does not refuse
#           or if either cross-version client/server direction fails.
#
# The steps:
#   1. Copy <tree> to <work>/v0.2.0, leaving out its target directory and
#      its git files, and check that it is the tree of 0.2.0.
#   2. Add generator.rs (and/or cross_v0_2.rs) as examples of the zero-rs
#      crate there, and for cross/against copy <tree of this build> to
#      <work>/current and add cross_current.rs there.
#   3. Build with each tree's own Cargo.lock and nothing fetched (--locked
#      --offline) into <work>/target and <work>/target-current. Every crate
#      of each lock file must already be in cargo's cache; if one is not,
#      cargo names it and the script stops.
#   4. Run the requested mode.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
usage() {
  echo "usage: make.sh fixtures <tree> <work> [<out>]" >&2
  echo "       make.sh read <tree> <work> <data directory> [<what its writer read>]" >&2
  echo "       make.sh cross <tree> <work> <tree of this build>" >&2
  echo "       make.sh against <tree> <work> <tree of this build>" >&2
  exit 2
}
[ $# -ge 3 ] || usage
mode=$1
tree=$(cd "$2" && pwd)
mkdir -p "$3"
work=$(cd "$3" && pwd)
case $mode in
  fixtures) [ $# -le 4 ] || usage; out=${4:-$here} ;;
  read) [ $# -eq 4 ] || [ $# -eq 5 ] || usage; data=$(cd "$4" && pwd); wrote=${5:-} ;;
  cross|against) [ $# -eq 4 ] || usage; this=$(cd "$4" && pwd) ;;
  *) usage ;;
esac

cross_pid=""
cleanup_cross() {
  if [ -n "$cross_pid" ]; then
    kill "$cross_pid" 2>/dev/null || true
    kill_wait=0
    while kill -0 "$cross_pid" 2>/dev/null && [ "$kill_wait" -lt 20 ]; do
      sleep 0.1 2>/dev/null || sleep 1
      kill_wait=$((kill_wait + 1))
    done
    if kill -0 "$cross_pid" 2>/dev/null; then
      kill -9 "$cross_pid" 2>/dev/null || true
    fi
    wait "$cross_pid" 2>/dev/null || true
    cross_pid=""
  fi
}
trap cleanup_cross EXIT
trap 'cleanup_cross; exit 130' INT
trap 'cleanup_cross; exit 143' TERM

# 1. The scratch copy of the tag.
src="$work/v0.2.0"
if [ "$tree" != "$src" ]; then
  rm -rf "$src"
  mkdir -p "$src"
  (cd "$tree" && tar --exclude=./target --exclude=./.git -cf - .) | (cd "$src" && tar -xf -)
fi
if ! grep -q '^version = "0.2.0"$' "$src/Cargo.toml" || [ ! -f "$src/Cargo.lock" ]; then
  echo "make.sh: $tree is not a tree of zero-rs 0.2.0 with its Cargo.lock" >&2
  exit 1
fi

build_generator() {
  mkdir -p "$src/crates/zero-rs/examples" || return 1
  cp "$here/generator.rs" "$src/crates/zero-rs/examples/upgrade_fixtures.rs" || return 1
  (cd "$src" && CARGO_TARGET_DIR="$work/target" cargo build --locked --offline \
    -p zero-rs --example upgrade_fixtures --features sinks,testkit) || return 1
  generator="$work/target/debug/examples/upgrade_fixtures"
}

build_cross() {
  mkdir -p "$src/crates/zero-rs/examples" || return 1
  cp "$here/cross_v0_2.rs" "$src/crates/zero-rs/examples/cross_version.rs" || return 1
  (cd "$src" && CARGO_TARGET_DIR="$work/target" cargo build --locked --offline \
    -p zero-rs --example cross_version --features server,client,testkit) || return 1
  old_cross="$work/target/debug/examples/cross_version"

  cur="$work/current"
  if [ "$this" != "$cur" ]; then
    if [ ! -f "$this/Cargo.toml" ] || [ ! -f "$this/Cargo.lock" ]; then
      echo "make.sh: $this is not a workspace tree with Cargo.toml and Cargo.lock" >&2
      return 1
    fi
    rm -rf "$cur" || return 1
    mkdir -p "$cur" || return 1
    case "$work" in
      "$this"/*)
        rel_work=${work#"$this"/}
        (cd "$this" && tar --exclude="$rel_work" -cf - \
          Cargo.toml Cargo.lock README.md crates protocols ext bench) \
          | (cd "$cur" && tar -xf -) || return 1
        ;;
      *)
        (cd "$this" && tar -cf - \
          Cargo.toml Cargo.lock README.md crates protocols ext bench) \
          | (cd "$cur" && tar -xf -) || return 1
        ;;
    esac
    if [ ! -f "$cur/Cargo.toml" ] || [ ! -f "$cur/Cargo.lock" ]; then
      echo "make.sh: failed to copy $this into $cur" >&2
      return 1
    fi
  fi
  mkdir -p "$cur/crates/zero-rs/examples" || return 1
  cp "$here/cross_current.rs" "$cur/crates/zero-rs/examples/cross_version.rs" || return 1
  (cd "$cur" && CARGO_TARGET_DIR="$work/target-current" cargo build --locked --offline \
    -p zero-rs --example cross_version --features server,client,testkit) || return 1
  cur_cross="$work/target-current/debug/examples/cross_version"
}

run_cross_pair() {
  label=$1
  subdir=$2
  srv_bin=$3
  cli_bin=$4
  peer=$5

  run_dir="$work/cross/$subdir"
  rm -rf "$run_dir" || return 1
  mkdir -p "$run_dir" || return 1
  addr_file="$run_dir/addr"
  stop_file="$run_dir/stop"
  log_file="$run_dir/server.log"

  echo "make.sh: cross-version $label"
  "$srv_bin" serve "$addr_file" "$stop_file" >"$log_file" 2>&1 &
  cross_pid=$!

  waited=0
  while [ ! -s "$addr_file" ]; do
    if ! kill -0 "$cross_pid" 2>/dev/null; then
      echo "make.sh: $label server exited before binding an address" >&2
      cat "$log_file" >&2 || true
      wait "$cross_pid" 2>/dev/null || true
      cross_pid=""
      return 1
    fi
    if [ "$waited" -ge 300 ]; then
      echo "make.sh: $label server did not publish its address in time" >&2
      cat "$log_file" >&2 || true
      cleanup_cross
      return 1
    fi
    sleep 0.1 2>/dev/null || sleep 1
    waited=$((waited + 1))
  done

  addr=$(cat "$addr_file")
  rc=0
  "$cli_bin" client "$addr" "$peer" || rc=$?

  : > "$stop_file"
  stop_wait=0
  while kill -0 "$cross_pid" 2>/dev/null && [ "$stop_wait" -lt 100 ]; do
    sleep 0.1 2>/dev/null || sleep 1
    stop_wait=$((stop_wait + 1))
  done
  if kill -0 "$cross_pid" 2>/dev/null; then
    echo "make.sh: $label server did not stop cleanly; killing it" >&2
    kill "$cross_pid" 2>/dev/null || true
    kill_wait=0
    while kill -0 "$cross_pid" 2>/dev/null && [ "$kill_wait" -lt 20 ]; do
      sleep 0.1 2>/dev/null || sleep 1
      kill_wait=$((kill_wait + 1))
    done
    if kill -0 "$cross_pid" 2>/dev/null; then
      kill -9 "$cross_pid" 2>/dev/null || true
    fi
    rc=1
  fi
  srv_rc=0
  wait "$cross_pid" || srv_rc=$?
  cross_pid=""
  if [ "$srv_rc" -ne 0 ]; then
    echo "make.sh: $label server exited with status $srv_rc" >&2
    cat "$log_file" >&2 || true
    rc=1
  elif [ "$rc" -ne 0 ]; then
    cat "$log_file" >&2 || true
  fi
  return "$rc"
}

run_cross() {
  build_cross || return 1
  cross_failed=0
  run_cross_pair "0.2.0 client -> current server" v0_2-to-cur "$cur_cross" "$old_cross" current || cross_failed=1
  run_cross_pair "current client -> 0.2.0 server" cur-to-v0_2 "$old_cross" "$cur_cross" 0.2.0 || cross_failed=1
  return "$cross_failed"
}

# 0.2.0 reads a copy of a directory, and compares it with what its writer
# read if that is given.
read_copy() {
  rm -rf "$work/read"
  mkdir -p "$work/read"
  cp -R "$1" "$work/read/data"
  if [ -n "$2" ]; then
    "$generator" read "$work/read/data" "$2"
  else
    "$generator" read "$work/read/data"
  fi
}

# 4. Run the requested mode.
case $mode in
  fixtures)
    build_generator
    rm -rf "$work/out"
    mkdir -p "$work/out"
    "$generator" write "$work/out/data" "$work/out"
    mkdir -p "$out"
    rm -rf "$out/data"
    cp -R "$work/out/data" "$out/data"
    cp "$work/out/commands.txt" "$work/out/expected.txt" "$work/out/read-by-0.2.0.txt" "$out/"
    echo "make.sh: the fixtures are in $out"
    ;;
  read)
    build_generator
    read_copy "$data" "$wrote"
    ;;
  cross)
    run_cross
    ;;
  against)
    build_generator
    rm -rf "$work/against"
    (cd "$this" && ZR_UPGRADE_KEEP="$work/against" cargo test --locked --offline \
      -p zero-rs --test upgrade_0_2 a_data_directory_of_0_2_0)
    failed=0
    for name in upgraded opened fresh; do
      echo "make.sh: 0.2.0 reads the directory $name"
      read_copy "$work/against/$name" "$work/against/$name.txt" || failed=1
    done
    run_cross || failed=1
    exit "$failed"
    ;;
esac
