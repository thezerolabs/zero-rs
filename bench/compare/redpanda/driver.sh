#!/bin/sh
# The driver of Redpanda for bench/compare/run.sh: see README.md beside it, and common/lib.sh for
# the five commands. A run starts its brokers (one, or three for quorum) from broker.yaml, runs the
# writer against them, and stops them however it ends.
set -u
here="$(cd "$(dirname "$0")" && pwd)"
. "$here/../common/lib.sh"

need() {
  java_find || {
    echo "$missing"
    exit 1
  }
  jars COMPARE_KAFKA_JARS "the Apache Kafka Java client 3.9 and the jars it needs" || {
    echo "$missing"
    exit 1
  }
  if [ -z "${COMPARE_REDPANDA:-}" ]; then
    echo "Redpanda 25.1 (set COMPARE_REDPANDA to its redpanda program)"
    exit 1
  fi
  if [ ! -f "$COMPARE_REDPANDA" ] || [ ! -x "$COMPARE_REDPANDA" ]; then
    echo "Redpanda 25.1: $COMPARE_REDPANDA, named in COMPARE_REDPANDA, is not a program"
    exit 1
  fi
}

# redpanda_version: the version the program gives, without its leading v (v25.1.1 gives 25.1.1).
redpanda_version() {
  if [ -z "${COMPARE_REDPANDA:-}" ] || [ ! -x "$COMPARE_REDPANDA" ]; then
    echo unknown
    return
  fi
  "$COMPARE_REDPANDA" --version 2> /dev/null | head -n 1 | awk '{ print $1 }' | sed 's/^v//' | grep . ||
    echo unknown
}

# brokers_of <level>: how many brokers the level runs.
brokers_of() {
  if [ "$1" = quorum ]; then echo 3; else echo 1; fi
}

# cpu_of <i>: the core COMPARE_REDPANDA_CPUS gives broker i, counted from 0; empty when it gives none.
cpu_of() {
  echo "${COMPARE_REDPANDA_CPUS:-}" | tr ' ' '\n' | grep . | sed -n "$(($1 + 1))p"
}

# cpus_enough <count>: whether COMPARE_REDPANDA_CPUS, when it is set, gives a core to each broker,
# and taskset is there to pin them.
cpus_enough() {
  if [ -z "${COMPARE_REDPANDA_CPUS:-}" ]; then
    return 0
  fi
  if [ -z "$(cpu_of $(($1 - 1)))" ]; then
    echo "COMPARE_REDPANDA_CPUS gives fewer cores than the $1 brokers of this level"
    return 1
  fi
  if ! command -v taskset > /dev/null 2>&1; then
    echo "taskset, to pin the brokers to the cores COMPARE_REDPANDA_CPUS names"
    return 1
  fi
  return 0
}

# alive <pid>: whether the process runs; one that has ended and is not yet reaped does not.
alive() {
  state="$(ps -o stat= -p "$1" 2> /dev/null)"
  case "$state" in
    '' | Z*) return 1 ;;
  esac
  return 0
}

# start_brokers <count>: writes each broker's configuration from broker.yaml into the run's logs,
# and starts the brokers in the background. Sets `pids` and `brokers` (the writer's bootstrap list).
start_brokers() {
  count="$1"
  logs="${COMPARE_LOGS:-${COMPARE_DATA:?}}"
  seeds=""
  empty_seed=true
  if [ "$count" -gt 1 ]; then
    empty_seed=false
    i=0
    while [ "$i" -lt "$count" ]; do
      seeds="$seeds${seeds:+, }{host: {address: 127.0.0.1, port: $(port $((3 * i + 2)))}}"
      i=$((i + 1))
    done
  fi
  i=0
  while [ "$i" -lt "$count" ]; do
    kafka="$(port $((3 * i + 1)))"
    rpc="$(port $((3 * i + 2)))"
    admin="$(port $((3 * i + 3)))"
    data="${COMPARE_DATA:?}/broker$i"
    config="$logs/broker$i.yaml"
    mkdir -p "$data"
    sed -e "s|@DATA@|$data|" -e "s|@NODE@|$i|" -e "s|@EMPTY_SEED@|$empty_seed|" -e "s|@SEEDS@|$seeds|" \
      -e "s|@RPC@|$rpc|g" -e "s|@KAFKA@|$kafka|g" -e "s|@ADMIN@|$admin|" "$here/broker.yaml" > "$config"
    cpu="$(cpu_of "$i")"
    if [ -n "$cpu" ]; then
      # Its own core, outside the cores the runner may have given the writer.
      set -- taskset -c "$cpu" "$COMPARE_REDPANDA" --cpuset "$cpu"
      placement="pinned to core $cpu"
    else
      set -- "$COMPARE_REDPANDA" --overprovisioned
      placement="not pinned, --overprovisioned"
    fi
    echo "broker $i: kafka 127.0.0.1:$kafka, rpc $rpc, admin $admin, data $data, $placement"
    "$@" --redpanda-cfg "$config" --smp 1 --memory "${COMPARE_REDPANDA_MEMORY:-2G}" \
      --unsafe-bypass-fsync=false --default-log-level=info \
      > "$logs/broker$i.log" 2>&1 < /dev/null &
    pids="$pids $!"
    brokers="$brokers${brokers:+,}127.0.0.1:$kafka"
    i=$((i + 1))
  done
}

# stop_brokers: stops the brokers this run started, TERM first and KILL after 60 s, and reaps them.
stop_brokers() {
  if [ -z "${pids:-}" ]; then
    return 0
  fi
  for pid in $pids; do
    kill -TERM "$pid" 2> /dev/null
  done
  n=0
  while [ "$n" -lt 60 ]; do
    left=""
    for pid in $pids; do
      if alive "$pid"; then left="$left $pid"; fi
    done
    if [ -z "$left" ]; then
      break
    fi
    sleep 1
    n=$((n + 1))
  done
  for pid in $pids; do
    if alive "$pid"; then
      echo "redpanda: broker process $pid did not stop on TERM within 60 s; it is killed"
      kill -KILL "$pid" 2> /dev/null
    fi
  done
  # The pids are words to split.
  # shellcheck disable=SC2086
  wait $pids 2> /dev/null
  pids=""
}

case "${1:-}" in
  find)
    need
    ;;
  version)
    redpanda_version
    ;;
  can)
    case "${3:-}" in
      none | disk | quorum)
        cpus_enough "$(brokers_of "$3")" || exit 1
        ;;
      *)
        echo "no such level: ${3:-}"
        exit 1
        ;;
    esac
    ;;
  build)
    need
    build_java redpanda "$COMPARE_KAFKA_JARS"
    ;;
  run)
    need
    level="${3:?}"
    count="$(brokers_of "$level")"
    cpus_enough "$count" || exit 1
    pids=""
    brokers=""
    trap stop_brokers EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
    start_brokers "$count"
    # The shape's options are words to split.
    # shellcheck disable=SC2046
    java_writer redpanda "$COMPARE_KAFKA_JARS" compare.redpanda.Main --level "$level" $(shape_args) \
      --brokers "$brokers" --version "$(redpanda_version)" \
      --client "$(jar_version COMPARE_KAFKA_JARS kafka-clients)"
    status=$?
    for pid in $pids; do
      if ! alive "$pid"; then
        echo "redpanda: broker process $pid ended before the writer did (see the brokers' logs)"
        status=1
      fi
    done
    exit "$status"
    ;;
  *)
    usage
    ;;
esac
