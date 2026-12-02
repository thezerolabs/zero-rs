#!/bin/sh
# The driver of the LMAX Disruptor for bench/compare/run.sh: see README.md beside it, and
# common/lib.sh for the five commands.
set -u
here="$(cd "$(dirname "$0")" && pwd)"
. "$here/../common/lib.sh"

need() {
  java_find || {
    echo "$missing"
    exit 1
  }
  jars COMPARE_DISRUPTOR_JARS "the LMAX Disruptor 4.0.0 jar" || {
    echo "$missing"
    exit 1
  }
}

case "${1:-}" in
  find)
    need
    ;;
  version)
    jar_version COMPARE_DISRUPTOR_JARS disruptor
    ;;
  can)
    if [ "${3:-}" != none ]; then
      echo "the Disruptor is a ring in memory, in one process: it has no disk and no replicas"
      exit 1
    fi
    ;;
  build)
    need
    build_java disruptor "$COMPARE_DISRUPTOR_JARS"
    ;;
  run)
    need
    # The shape's options are words to split.
    # shellcheck disable=SC2046
    java_writer disruptor "$COMPARE_DISRUPTOR_JARS" compare.disruptor.Main --level "${3:?}" $(shape_args) \
      --version "$(jar_version COMPARE_DISRUPTOR_JARS disruptor)"
    ;;
  *)
    usage
    ;;
esac
