#!/bin/sh
# The driver of Aeron for bench/compare/run.sh: see README.md beside it, and common/lib.sh for the
# five commands. Three systems of the runner are this folder: aeron-ipc (none, and disk as Aeron
# Archive), aeron-udp (none) and aeron-cluster (quorum). A run starts the system's processes, runs
# the writer against them, and stops them however it ends.
set -u
here="$(cd "$(dirname "$0")" && pwd)"
. "$here/../common/lib.sh"

need() {
  java_find || {
    echo "$missing"
    exit 1
  }
  jars COMPARE_AERON_JARS "Aeron 1.47 (its aeron-all jar)" || {
    echo "$missing"
    exit 1
  }
}

# runs <system> <level>: whether the system runs the level; says why not, and returns 1, if not.
runs() {
  case "$1:$2" in
    aeron-ipc:none | aeron-ipc:disk | aeron-udp:none | aeron-cluster:quorum)
      return 0
      ;;
    aeron-ipc:quorum | aeron-udp:quorum)
      echo "quorum is Aeron Cluster, which the system aeron-cluster runs"
      ;;
    aeron-udp:disk)
      echo "a local recording of a UDP stream is made from the publisher's own buffers, so its figures would be those of IPC: aeron-ipc runs disk"
      ;;
    aeron-cluster:*)
      echo "a cluster has three members and a log on each: aeron-cluster runs quorum only"
      ;;
    *)
      echo "no such system and level: $1 $2"
      ;;
  esac
  return 1
}

# processes_of <system> <level>: how many processes of the system a run starts, each with its own
# word of COMPARE_AERON_CPUS: the media driver and the receiver; the media driver with its archive;
# or the writer's media driver and the three members.
processes_of() {
  case "$1:$2" in
    aeron-cluster:*) echo 4 ;;
    *:disk) echo 1 ;;
    *) echo 2 ;;
  esac
}

# stop_all: stops the run's processes, then removes their media drivers' directories.
stop_all() {
  stop_daemons
  for d in $aeron_dirs; do
    rm -rf "$d"
  done
}

case "${1:-}" in
  find)
    need
    ;;
  version)
    jar_version COMPARE_AERON_JARS aeron-all
    ;;
  can)
    runs "${2:-}" "${3:-}" || exit 1
    cpus_enough COMPARE_AERON_CPUS "$(processes_of "$2" "$3")" || exit 1
    ;;
  build)
    need
    build_java aeron "$COMPARE_AERON_JARS"
    ;;
  run)
    need
    system="${2:?}"
    level="${3:?}"
    runs "$system" "$level" || exit 1
    cpus_enough COMPARE_AERON_CPUS "$(processes_of "$system" "$level")" || exit 1
    logs="${COMPARE_LOGS:-${COMPARE_DATA:?}}"
    jars="$COMPARE_AERON_JARS"
    # The media drivers' directories are in memory, as Aeron's documentation says for Linux, where
    # there is /dev/shm; else in the run's data folder. Each is new for the run, and removed after.
    if [ -d /dev/shm ] && [ -w /dev/shm ]; then
      base=/dev/shm
    else
      base="${COMPARE_DATA:?}"
    fi
    client="$base/compare-aeron-$$"
    aeron_dirs="$client"
    # With cores of their own, Aeron's processes take its settings for the least latency, threads
    # that spin (low-latency.properties, appended to each media driver's and archive's properties,
    # and given to each member); without, Aeron's defaults, which park when idle.
    if [ -n "${COMPARE_AERON_CPUS:-}" ]; then
      spin=yes
      extra="$here/low-latency.properties"
      echo "COMPARE_AERON_CPUS is set: every Aeron process spins (low-latency.properties)"
    else
      spin=no
      extra=/dev/null
      echo "COMPARE_AERON_CPUS is not set: every Aeron process keeps the default idle strategies"
    fi
    trap_daemons
    trap stop_all EXIT
    case "$system:$level" in
      aeron-ipc:disk)
        sed -e "s|@AERON@|$client|" -e "s|@ARCHIVE@|${COMPARE_DATA:?}/archive|" -e "s|@CONTROL@|$(port 1)|" \
          "$here/archive.properties" > "$logs/archive.properties"
        cat "$extra" >> "$logs/archive.properties"
        echo "media driver and archive: $client, archive in $COMPARE_DATA/archive," \
          "cores $(cpu_of COMPARE_AERON_CPUS 0 | grep . || echo 'not pinned')"
        java_daemon "$logs/archive.log" "$(cpu_of COMPARE_AERON_CPUS 0)" aeron "$jars" \
          io.aeron.archive.ArchivingMediaDriver "$logs/archive.properties"
        set -- --mode ipc --channel aeron:ipc
        ;;
      aeron-ipc:none | aeron-udp:none)
        sed -e "s|@AERON@|$client|" "$here/media-driver.properties" > "$logs/media-driver.properties"
        cat "$extra" >> "$logs/media-driver.properties"
        if [ "$system" = aeron-ipc ]; then
          mode=ipc
          channel=aeron:ipc
          reply=aeron:ipc
        else
          mode=udp
          channel="aeron:udp?endpoint=127.0.0.1:$(port 1)"
          reply="aeron:udp?endpoint=127.0.0.1:$(port 2)"
        fi
        echo "media driver: $client, cores $(cpu_of COMPARE_AERON_CPUS 0 | grep . || echo 'not pinned')"
        java_daemon "$logs/media-driver.log" "$(cpu_of COMPARE_AERON_CPUS 0)" aeron "$jars" \
          io.aeron.driver.MediaDriver "$logs/media-driver.properties"
        echo "receiver: $channel, answers on $reply, cores $(cpu_of COMPARE_AERON_CPUS 1 | grep . || echo 'not pinned')"
        java_daemon "$logs/receiver.log" "$(cpu_of COMPARE_AERON_CPUS 1)" aeron "$jars" \
          compare.aeron.Receiver --aeron "$client" --channel "$channel" --reply "$reply"
        set -- --mode "$mode" --channel "$channel" --reply "$reply"
        ;;
      aeron-cluster:quorum)
        sed -e "s|@AERON@|$client|" "$here/media-driver.properties" > "$logs/media-driver.properties"
        cat "$extra" >> "$logs/media-driver.properties"
        cat "$extra" > "$logs/member.properties"
        echo "the writer's media driver: $client, cores $(cpu_of COMPARE_AERON_CPUS 0 | grep . || echo 'not pinned')"
        java_daemon "$logs/media-driver.log" "$(cpu_of COMPARE_AERON_CPUS 0)" aeron "$jars" \
          io.aeron.driver.MediaDriver "$logs/media-driver.properties"
        # Member i takes the ports 6i+1 to 6i+6 of the run: ingress, consensus, log, catchup,
        # archive control, log control. The writer's egress is port 19.
        members=""
        ingress=""
        i=0
        while [ "$i" -lt 3 ]; do
          b=$((6 * i))
          members="$members${members:+|}$i,127.0.0.1:$(port $((b + 1))),127.0.0.1:$(port $((b + 2)))"
          members="$members,127.0.0.1:$(port $((b + 3))),127.0.0.1:$(port $((b + 4))),127.0.0.1:$(port $((b + 5)))"
          ingress="$ingress${ingress:+,}$i=127.0.0.1:$(port $((b + 1)))"
          i=$((i + 1))
        done
        i=0
        while [ "$i" -lt 3 ]; do
          b=$((6 * i))
          dir="$base/compare-aeron-$$-member$i"
          aeron_dirs="$aeron_dirs $dir"
          mkdir -p "$COMPARE_DATA/member$i"
          echo "member $i: $dir, data in $COMPARE_DATA/member$i," \
            "cores $(cpu_of COMPARE_AERON_CPUS $((i + 1)) | grep . || echo 'not pinned')"
          java_daemon "$logs/member$i.log" "$(cpu_of COMPARE_AERON_CPUS $((i + 1)))" aeron "$jars" \
            compare.aeron.Member --member "$i" --members "$members" \
            --log-control "127.0.0.1:$(port $((b + 6)))" --archive-control "127.0.0.1:$(port $((b + 5)))" \
            --aeron "$dir" --data "$COMPARE_DATA/member$i" --properties "$logs/member.properties" --spin "$spin"
          i=$((i + 1))
        done
        echo "members: $members"
        set -- --mode cluster --ingress "$ingress" --egress "aeron:udp?endpoint=127.0.0.1:$(port 19)"
        ;;
    esac
    # The shape's options are words to split.
    # shellcheck disable=SC2046
    idle=default
    [ "$spin" = no ] || idle=spin
    java_writer aeron "$jars" compare.aeron.Main "$@" --level "$level" $(shape_args) --aeron "$client" \
      --version "$(jar_version COMPARE_AERON_JARS aeron-all)" --idle "$idle"
    status=$?
    daemons_ended "an aeron process" || status=1
    exit "$status"
    ;;
  *)
    usage
    ;;
esac
