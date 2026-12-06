#!/bin/sh
# Builds the generator beside this script against zero-rs 0.2.0, and runs it.
#
#   make.sh fixtures <tree> <work> [<out>]
#   make.sh read <tree> <work> <data directory> [<what its writer read>]
#   make.sh against <tree> <work> <tree of this build>
#
# <tree> is a source tree of the tag v0.2.0: a checkout of it, or the files
# of `git archive v0.2.0`. It is only read. <work> is a directory for the
# script's own files: the copy of the tag it builds in (<work>/v0.2.0, which
# may itself be given as <tree> to build again without copying), the
# build's target directory, kept between runs, and what each mode writes.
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
# against   runs, in <tree of this build>, the upgrade test of the zero-rs
#           crate, which leaves in <work>/against a directory it upgraded
#           from the fixtures (upgraded), the fixtures as it leaves them
#           when it opens them and stops with nothing appended (opened),
#           and one it wrote from nothing (fresh), each with what this build
#           read from it; then has 0.2.0 read and compare each, as read
#           does. It fails if 0.2.0 misreads a store it does not refuse.
#
# The steps:
#   1. Copy <tree> to <work>/v0.2.0, leaving out its target directory and
#      its git files, and check that it is the tree of 0.2.0.
#   2. Add generator.rs there as the example upgrade_fixtures of the zero-rs
#      crate.
#   3. Build it with the tag's own Cargo.lock and nothing fetched (--locked
#      --offline), with the features sinks and testkit, into
#      <work>/target. Every crate of that lock file must already be in
#      cargo's cache; if one is not, cargo names it and the script stops.
#   4. Run it. Nothing in it draws randomness: the commands, the amounts and
#      the bytes of each blob are fixed (the blobs come from fixed seeds).
#      What is not fixed is the time stamped on each record, and where the
#      batches of the log and the snapshots fall, which depend on threads.
#   5. Copy out (fixtures), or print what 0.2.0 read (read, against).
set -eu

here=$(cd "$(dirname "$0")" && pwd)
usage() {
  echo "usage: make.sh fixtures <tree> <work> [<out>]" >&2
  echo "       make.sh read <tree> <work> <data directory> [<what its writer read>]" >&2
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
  against) [ $# -eq 4 ] || usage; this=$(cd "$4" && pwd) ;;
  *) usage ;;
esac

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

# 2. The generator, as an example of the zero-rs crate there.
cp "$here/generator.rs" "$src/crates/zero-rs/examples/upgrade_fixtures.rs"

# 3. The build.
(cd "$src" && CARGO_TARGET_DIR="$work/target" cargo build --locked --offline \
  -p zero-rs --example upgrade_fixtures --features sinks,testkit)
generator="$work/target/debug/examples/upgrade_fixtures"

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

# 4 and 5.
case $mode in
  fixtures)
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
    read_copy "$data" "$wrote"
    ;;
  against)
    rm -rf "$work/against"
    (cd "$this" && ZR_UPGRADE_KEEP="$work/against" cargo test --locked --offline \
      -p zero-rs --test upgrade_0_2 a_data_directory_of_0_2_0)
    failed=0
    for name in upgraded opened fresh; do
      echo "make.sh: 0.2.0 reads the directory $name"
      read_copy "$work/against/$name" "$work/against/$name.txt" || failed=1
    done
    exit $failed
    ;;
esac
