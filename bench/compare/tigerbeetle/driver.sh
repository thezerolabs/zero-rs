#!/bin/sh
# The driver of TigerBeetle for bench/compare/run.sh: see README.md beside it, and common/lib.sh for
# the five commands. A run formats a data file for each replica (one, or three for quorum) in the
# run's data folder, starts the replicas, runs the writer against them, and stops them however it
# ends.
set -u
here="$(cd "$(dirname "$0")" && pwd)"
. "$here/../common/lib.sh"

# The bytes of user data a transfer carries (Main.USER_DATA).
USER_DATA=28

need() {
  java_find || {
    echo "$missing"
    exit 1
  }
  jars COMPARE_TIGERBEETLE_JARS "TigerBeetle's Java client 0.16" || {
    echo "$missing"
    exit 1
  }
  if [ -z "${COMPARE_TIGERBEETLE:-}" ]; then
    echo "TigerBeetle 0.16 (set COMPARE_TIGERBEETLE to its tigerbeetle program)"
    exit 1
  fi
  if [ ! -f "$COMPARE_TIGERBEETLE" ] || [ ! -x "$COMPARE_TIGERBEETLE" ]; then
    echo "TigerBeetle 0.16: $COMPARE_TIGERBEETLE, named in COMPARE_TIGERBEETLE, is not a program"
    exit 1
  fi
}

# tigerbeetle_version: the version the program gives (`TigerBeetle version 0.16.11` gives 0.16.11).
tigerbeetle_version() {
  if [ -z "${COMPARE_TIGERBEETLE:-}" ] || [ ! -x "$COMPARE_TIGERBEETLE" ]; then
    echo unknown
    return
  fi
  "$COMPARE_TIGERBEETLE" version 2> /dev/null | sed -n 's/.*[Vv]ersion[[:space:]]*\([^[:space:]]*\).*/\1/p' |
    head -n 1 | grep . || echo unknown
}

# replicas_of <level>: how many replicas the level runs.
replicas_of() {
  if [ "$1" = quorum ]; then echo 3; else echo 1; fi
}

# start_replicas <count>: formats a data file for each replica and starts the replicas in the
# background, adding each to `daemons`. Sets `addresses`, which every replica and the client are
# given, in the order of the replicas.
start_replicas() {
  count="$1"
  logs="${COMPARE_LOGS:-${COMPARE_DATA:?}}"
  addresses=""
  i=0
  while [ "$i" -lt "$count" ]; do
    addresses="$addresses${addresses:+,}127.0.0.1:$(port $((i + 1)))"
    i=$((i + 1))
  done
  i=0
  while [ "$i" -lt "$count" ]; do
    file="${COMPARE_DATA:?}/0_$i.tigerbeetle"
    echo "replica $i of $count: formatting $file"
    if ! "$COMPARE_TIGERBEETLE" format --cluster=0 --replica="$i" --replica-count="$count" "$file" \
      > "$logs/format$i.log" 2>&1 < /dev/null; then
      echo "tigerbeetle: the data file of replica $i could not be formatted:"
      cat "$logs/format$i.log"
      return 1
    fi
    i=$((i + 1))
  done
  i=0
  while [ "$i" -lt "$count" ]; do
    file="$COMPARE_DATA/0_$i.tigerbeetle"
    cpu="$(cpu_of COMPARE_TIGERBEETLE_CPUS "$i")"
    if [ -n "$cpu" ]; then
      # Its own core, outside the cores the runner may have given the writer.
      set -- taskset -c "$cpu" "$COMPARE_TIGERBEETLE"
      placement="pinned to core $cpu"
    else
      set -- "$COMPARE_TIGERBEETLE"
      placement="not pinned"
    fi
    echo "replica $i of $count: $(port $((i + 1))), $placement"
    "$@" start --addresses="$addresses" "$file" > "$logs/replica$i.log" 2>&1 < /dev/null &
    daemons="$daemons $!"
    i=$((i + 1))
  done
}

case "${1:-}" in
  find)
    need
    ;;
  version)
    tigerbeetle_version
    ;;
  can)
    case "${3:-}" in
      none)
        echo "TigerBeetle answers a request only once it is durable: it has no level without the disk"
        exit 1
        ;;
      disk | quorum) ;;
      *)
        echo "no such level: ${3:-}"
        exit 1
        ;;
    esac
    if [ "${4:-0}" -gt "$USER_DATA" ]; then
      echo "a message of ${4} bytes: a transfer carries $USER_DATA bytes of user data, and the shape is not bent to fit (README.md)"
      exit 1
    fi
    cpus_enough COMPARE_TIGERBEETLE_CPUS "$(replicas_of "$3")" || exit 1
    ;;
  build)
    need
    build_java tigerbeetle "$COMPARE_TIGERBEETLE_JARS"
    ;;
  run)
    need
    level="${3:?}"
    count="$(replicas_of "$level")"
    cpus_enough COMPARE_TIGERBEETLE_CPUS "$count" || exit 1
    trap_daemons
    start_replicas "$count" || exit 1
    # The shape's options are words to split.
    # shellcheck disable=SC2046
    java_writer tigerbeetle "$COMPARE_TIGERBEETLE_JARS" compare.tigerbeetle.Main --level "$level" $(shape_args) \
      --addresses "$addresses" --version "$(tigerbeetle_version)"
    status=$?
    daemons_ended "a tigerbeetle replica" || status=1
    exit "$status"
    ;;
  *)
    usage
    ;;
esac
