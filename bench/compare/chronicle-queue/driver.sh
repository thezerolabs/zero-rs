#!/bin/sh
# The driver of Chronicle Queue for bench/compare/run.sh: see README.md beside it, and
# common/lib.sh for the five commands.
set -u
here="$(cd "$(dirname "$0")" && pwd)"
. "$here/../common/lib.sh"

need() {
  java_find || {
    echo "$missing"
    exit 1
  }
  jars COMPARE_CHRONICLE_JARS "Chronicle Queue 5.25 and the jars it needs" || {
    echo "$missing"
    exit 1
  }
}

case "${1:-}" in
  find)
    need
    ;;
  version)
    jar_version COMPARE_CHRONICLE_JARS chronicle-queue
    ;;
  can)
    case "${3:-}" in
      none) ;;
      disk)
        echo "the driver has no flush of each write to the device that it can rely on; whether the open-source builder of 5.25 has one is not checked (README.md)"
        exit 1
        ;;
      *)
        echo "replication is not in the open-source queue"
        exit 1
        ;;
    esac
    ;;
  build)
    need
    build_java chronicle-queue "$COMPARE_CHRONICLE_JARS"
    ;;
  run)
    need
    # The shape's options are words to split.
    # shellcheck disable=SC2046
    java_writer chronicle-queue "$COMPARE_CHRONICLE_JARS" compare.chronicle.Main --level "${3:?}" $(shape_args) \
      --dir "${COMPARE_DATA:?}" --version "$(jar_version COMPARE_CHRONICLE_JARS chronicle-queue)"
    ;;
  *)
    usage
    ;;
esac
