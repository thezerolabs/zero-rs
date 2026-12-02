#!/bin/sh
# Compiles the code the drivers share and runs its checks (SelfCheck.java), which need no system
# installed: `bench/compare/run.sh --self-check` runs it. It needs a JDK 17 or later (see lib.sh).
# Without one it prints
#
#   compare: self-check: skipped: <what is missing>
#
# and exits 0; with `self-check` or `all` in COMPARE_REQUIRE a missing JDK is a failure, and it exits
# 1. It exits 1 when a check fails, and 0 when every check passed.
set -u
here="$(cd "$(dirname "$0")" && pwd)"
. "$here/lib.sh"

if ! java_find; then
  for r in $(echo "${COMPARE_REQUIRE:-}" | tr ',' ' '); do
    case "$r" in
      all | self-check)
        echo "compare: self-check: failed: $missing, and COMPARE_REQUIRE asks for the self-check"
        exit 1
        ;;
    esac
  done
  echo "compare: self-check: skipped: $missing"
  exit 0
fi

classes="$(mktemp -d "${TMPDIR:-/tmp}/compare-self-check.XXXXXX")" || exit 2
trap 'rm -rf "$classes"' EXIT
echo "compare: self-check: compiling the shared code with $(java_said)"
# The glob is meant: every source of the shared code.
# shellcheck disable=SC2086
if ! "$JAVAC" --release 17 -encoding UTF-8 -Xlint:all,-serial -d "$classes" "$here"/*.java; then
  echo "compare: self-check: failed: the shared code did not compile"
  exit 1
fi
"$JAVA" -Xmx1g -cp "$classes" compare.common.SelfCheck
