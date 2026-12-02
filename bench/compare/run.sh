#!/bin/sh
# Runs the load that bench/compare/README.md writes out, on zero-rs and on each other system whose
# install it finds, one run at a time, and prints the `compare ` line of each run.
#
#   bench/compare/run.sh [--level none|disk|quorum]... [--system NAME]... [--payload S]...
#                        [--rate R]... [--seconds T] [--warmup W] [--grace G] [--out DIR]
#                        [--data DIR] [--list] [--self-check]
#
# With no options it makes every run of the README's list ("The runs"): messages of 100 and 1,024
# bytes, at 10,000, 100,000 and 1,000,000 a second, for 1,800 seconds after 60 of warm-up, at each
# level, on every system. The options that may be given more than once each replace their part of
# that list. --system takes the name of a system below, or the folder of its driver (`aeron` is
# all three of Aeron's). --grace is 30 unless given. `--duration` is another name for --seconds.
#
# The systems, by the names of their runs:
#
#   zero-rs          `zr-bench compare` (bench/src), built here in release with --offline and
#                    --locked; or COMPARE_ZR_BENCH, a zr-bench built already
#   zero-rs-dir      the same zr-bench, at `none` only, with its log on disk (--dir): acknowledged
#                    before the disk, the log written and flushed after (relaxed durability), to
#                    set beside the systems whose `none` writes to a disk
#   aeron-ipc       aeron/: a publication over shared memory, and Aeron Archive for `disk`
#   aeron-udp        aeron/: a publication over UDP on the loopback interface
#   aeron-cluster    aeron/: Aeron Cluster of three members, for `quorum`
#   chronicle-queue  chronicle-queue/
#   redpanda         redpanda/: one broker, or three for `quorum`
#   tigerbeetle      tigerbeetle/: one replica, or three for `quorum`
#   disruptor        disruptor/: the LMAX Disruptor, `none` only
#
# Nothing here installs, downloads or fetches anything. The driver of a system finds its install
# through the environment variables its README names, or the PATH. When it is not there the runner
# prints
#
#   compare: <system>: skipped: <what is missing>
#
# and goes on. A run that a system cannot make (a level it does not have, a message it cannot hold)
# is printed as `compare: <run>: not run: <why>`. Neither makes the runner fail, unless the system is
# named in COMPARE_REQUIRE: then a missing install is a failure, so that a system that goes away
# turns the list red instead of a quiet "skipped".
#
# A run is named <system>-<level>-<S>-<R>-<T>. Its whole output goes to DIR/<run>.txt (DIR is --out,
# target/compare by default), after a head that says what ran, on which machine and on how many
# nodes, and its `compare ` line is printed here as well. Each run has a new, empty folder for its
# data, <data>/<run> (<data> is --data, DIR/data by default), which is removed after the run unless
# COMPARE_KEEP_DATA=1: one run of the list writes up to 2 TB. For `disk` and `quorum` it must be on
# the device under test. Runs are made one after another, never two at once.
#
# Every run is under `timeout`: its length, warm-up and grace, and COMPARE_MARGIN seconds more (300
# unless set) to start and stop the system. A run starts in a session of its own. When its driver
# has ended, the runner stops whatever is still running in that session, and every process of the
# user running it with the run's data folder or logs folder in its command line (a broker or a media
# driver names only files of the logs folder): TERM, then KILL ten seconds later. It checks with
# pgrep that nothing is left. A command of one's own that names either folder while a run is under
# way, such as a `tail` of a log, is stopped with the run. The three nodes of `quorum` all run on
# this one machine. The runner chooses free ports on the loopback interface for them and gives them
# to the driver, and the output says which; zero-rs runs its three nodes in its one process, on
# ports it takes itself.
#
# The logs of a system's own processes (a broker, a media driver, a replica) go to DIR/<run>.logs,
# which is removed when the run passed and kept when it failed.
#
# A run fails when its driver exits with a status other than 0, hits its time limit, prints no
# `compare ` line, prints one that is not in the README's form (its 23 fields in their order, this
# run's system, level, size and rate, whole numbers where the README has counts, and every message
# of the run counted once: scheduled = acked + refused + unanswered + unsent, missed = refused +
# unanswered + unsent, one latency for each acknowledgement), or leaves a process that cannot be
# stopped. A line the runner cannot read is never taken for a pass. The runner then prints the end
# of the run's output, goes on with the other runs, and exits 1 at the end. It exits 2 for a mistake in
# its options or a tool it needs that is missing (timeout, setsid, pgrep, pkill; taskset with
# COMPARE_CPUS), and 0 otherwise.
#
# --list prints what would run, what would not and what would be skipped, and runs nothing: it
# builds nothing and starts no system. --self-check compiles the code the drivers share and runs
# its own checks (common/self-check.sh), and needs a JDK; without one it says so and exits 0.
#
# What else sets a run:
#   COMPARE_CPUS     processors for `taskset -c`, to which every process of a run is kept
#   COMPARE_MARGIN   the seconds a run may take beyond its length, warm-up and grace (default 300)
#   COMPARE_COMMIT   the commit each output names (default: that of the clone, else `unknown`)
#   COMPARE_ZR_BENCH a zr-bench built already, used in place of building one
#   COMPARE_KEEP_DATA=1 keeps each run's data folder
#   COMPARE_REQUIRE  systems whose missing install is a failure: `all`, or names of systems or of
#                    their folders, separated by spaces or commas
# and the variables each driver's README names, which say where each system is installed.
set -u
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
NAMES="zero-rs zero-rs-dir aeron-ipc aeron-udp aeron-cluster chronicle-queue redpanda tigerbeetle disruptor"

die() {
  echo "compare: $*" >&2
  exit 2
}

# whole <text>: whether it is a whole number. number <text>: a number of seconds, such as 5 or 0.5.
whole() {
  case "$1" in '' | *[!0-9]*) return 1 ;; esac
}
number() {
  case "$1" in '' | .* | *. | *.*.* | *[!0-9.]*) return 1 ;; esac
}

# dir_of <system>: the folder of its driver, beside this script; none for zero-rs.
dir_of() {
  case "$1" in
    zero-rs | zero-rs-dir) echo "" ;;
    aeron-*) echo aeron ;;
    *) echo "$1" ;;
  esac
}

# system_of <run name>: the `system=` its line gives: the three of Aeron all say `aeron`, and are
# told apart by `transport` and `level`; both of zero-rs's say `zero-rs`, and are told apart by
# `storage`.
system_of() {
  case "$1" in
    aeron-*) echo aeron ;;
    zero-rs-dir) echo zero-rs ;;
    *) echo "$1" ;;
  esac
}

# cores_said <system>: the cores of the system's own processes, for the head of a run's output: the
# variable its driver pins them by, or none when the system runs in the writer's process.
cores_said() {
  case "$1" in
    zero-rs*) echo "none of its own: the writer, the runtime and every node are the one zr-bench process, on the writer's processors" ;;
    chronicle-queue | disruptor) echo "none of its own: the system runs in the writer's process, on the writer's processors" ;;
    *)
      cores_var="COMPARE_$(dir_of "$1" | tr 'a-z-' 'A-Z_')_CPUS"
      eval "cores_val=\${$cores_var:-}"
      if [ -n "$cores_val" ]; then
        echo "$cores_var=$cores_val"
      elif [ -n "${COMPARE_CPUS:-}" ]; then
        echo "$cores_var is not set: on the writer's processors, $COMPARE_CPUS"
      else
        echo "$cores_var is not set: not pinned"
      fi
      ;;
  esac
}

# picks <system> <asked>: whether a --system value names this system.
picks() {
  [ "$1" = "$2" ] || [ "$(dir_of "$1")" = "$2" ]
}

levels=""
systems=""
payloads=""
rates=""
seconds=1800
warmup=60
grace=30
out=""
data=""
list=no
selfcheck=no
while [ "$#" -gt 0 ]; do
  case "$1" in
    --list)
      list=yes
      shift
      continue
      ;;
    --self-check)
      selfcheck=yes
      shift
      continue
      ;;
  esac
  [ "$#" -ge 2 ] || die "$1: needs a value"
  case "$1" in
    --level)
      case "$2" in
        none | disk | quorum) levels="$levels $2" ;;
        *) die "--level $2: none, disk or quorum" ;;
      esac
      ;;
    --system)
      known=no
      for n in $NAMES; do
        if picks "$n" "$2"; then known=yes; fi
      done
      [ "$known" = yes ] || die "--system $2: no such system; the systems are: $NAMES (aeron is the three of Aeron)"
      systems="$systems $2"
      ;;
    --payload)
      { whole "$2" && [ "$2" -ge 8 ]; } || die "--payload $2: a whole number of bytes, 8 at least"
      payloads="$payloads $2"
      ;;
    --rate)
      { whole "$2" && [ "$2" -ge 1 ] && [ "$2" -le 1000000000 ]; } || die "--rate $2: a whole number of messages a second, from 1 to 1000000000"
      rates="$rates $2"
      ;;
    --seconds | --duration)
      { number "$2" && awk -v s="$2" 'BEGIN { exit !(s > 0) }'; } || die "$1 $2: a number of seconds above 0"
      seconds="$2"
      ;;
    --warmup)
      number "$2" || die "--warmup $2: a number of seconds"
      warmup="$2"
      ;;
    --grace)
      number "$2" || die "--grace $2: a number of seconds"
      grace="$2"
      ;;
    --out) out="$2" ;;
    --data) data="$2" ;;
    *) die "$1: no such option" ;;
  esac
  shift 2
done

if [ "$selfcheck" = yes ]; then
  [ -f "$here/common/self-check.sh" ] || die "--self-check: common/self-check.sh is not in this checkout"
  exec sh "$here/common/self-check.sh"
fi

[ -n "$levels" ] || levels="none disk quorum"
[ -n "$payloads" ] || payloads="100 1024"
[ -n "$rates" ] || rates="10000 100000 1000000"
chosen=""
for n in $NAMES; do
  pick=no
  [ -n "$systems" ] || pick=yes
  for v in $systems; do
    if picks "$n" "$v"; then pick=yes; fi
  done
  [ "$pick" = no ] || chosen="$chosen $n"
done

margin="${COMPARE_MARGIN:-300}"
whole "$margin" || die "COMPARE_MARGIN=$margin: a whole number of seconds"
[ -n "$out" ] || out="$root/target/compare"
mkdir -p "$out" || die "--out $out: the folder could not be made"
out="$(cd "$out" && pwd)"
[ -n "$data" ] || data="$out/data"
commit="${COMPARE_COMMIT:-$(git -C "$root" rev-parse --short HEAD 2> /dev/null || echo unknown)}"

if [ "$list" = no ]; then
  for tool in timeout setsid pgrep pkill; do
    command -v "$tool" > /dev/null 2>&1 || die "needs $tool, which is not on the PATH"
  done
  if [ -n "${COMPARE_CPUS:-}" ]; then
    command -v taskset > /dev/null 2>&1 || die "COMPARE_CPUS needs taskset, which is not on the PATH"
  fi
  mkdir -p "$data" || die "--data $data: the folder could not be made"
  data="$(cd "$data" && pwd)"
  [ "$data" != / ] || die "--data /: a run's data folder is removed after it, so not the root"
fi

# free_ports <n>: n ports of the loopback interface that are free now for both TCP and UDP. With
# python3 they are asked of the system; without it they are counted up from a number taken from the
# process id.
free_ports() {
  if command -v python3 > /dev/null 2>&1; then
    python3 -I -c '
import socket, sys
held, ports = [], []
while len(ports) < int(sys.argv[1]):
    tcp = socket.socket(); tcp.bind(("127.0.0.1", 0)); port = tcp.getsockname()[1]
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        udp.bind(("127.0.0.1", port))
    except OSError:
        tcp.close(); udp.close(); continue
    held += [tcp, udp]; ports.append(port)
print(*ports)' "$1"
  else
    base=$((20000 + $$ % 20000))
    i=0
    while [ "$i" -lt "$1" ]; do
      printf '%s ' $((base + i))
      i=$((i + 1))
    done
    echo
  fi
}

# left_of <session> <folder> [<logs folder>]: the processes still running in that session, and this
# user's processes with either folder in their command line.
uid="$(id -u)"
left_of() {
  {
    if [ -n "$1" ] && [ "$1" != 0 ]; then pgrep -s "$1"; fi
    pgrep -U "$uid" -f -- "$2"
    if [ -n "${3:-}" ]; then pgrep -U "$uid" -f -- "$3"; fi
  } 2> /dev/null | grep -v "^$$\$" | sort -u | tr '\n' ' '
}

# stop_left <session> <folder> [<logs folder>]: stops what a run left running and says what it did.
# Status 1 if something could not be stopped.
stop_left() {
  left="$(left_of "$1" "$2" "${3:-}")"
  if [ -z "$left" ]; then
    echo "compare: nothing the run started is still running (pgrep)"
    return 0
  fi
  echo "compare: the run left processes running, which the runner stops:"
  for p in $left; do
    ps -o pid= -o args= -p "$p" 2> /dev/null
  done
  # shellcheck disable=SC2086
  kill -TERM $left 2> /dev/null
  n=0
  while [ -n "$(left_of "$1" "$2" "${3:-}")" ] && [ "$n" -lt 50 ]; do
    sleep 0.2
    n=$((n + 1))
  done
  left="$(left_of "$1" "$2" "${3:-}")"
  if [ -n "$left" ]; then
    # shellcheck disable=SC2086
    kill -KILL $left 2> /dev/null
    sleep 1
  fi
  left="$(left_of "$1" "$2" "${3:-}")"
  if [ -n "$left" ]; then
    echo "compare: still running after KILL: $left"
    return 1
  fi
  echo "compare: nothing the run started is still running (pgrep)"
  return 0
}

# What a run that is under way has started, so that the runner stops it if it is itself stopped.
current_sidfile=""
current_dir=""
current_logs=""
current_file=""
finish() {
  if [ -n "$current_dir" ]; then
    sid="$(cat "$current_sidfile" 2> /dev/null)"
    {
      echo
      echo "compare: the runner was stopped during this run; it stops what the run started"
      stop_left "$sid" "$current_dir" "$current_logs"
    } >> "${current_file:-/dev/null}" 2>&1
  fi
}
trap finish EXIT
trap 'exit 130' INT TERM HUP

made=0
failed=0
notrun=0
skipped=0

# fail <run> <why> [<output file>]
fail() {
  echo "compare: $1: failed: $2"
  if [ -n "${3:-}" ] && [ -f "$3" ]; then
    echo "compare: $1: the end of its output ($3):"
    tail -n 40 "$3" | sed 's/^/  /'
  fi
  failed=$((failed + 1))
}

# required <system>: whether COMPARE_REQUIRE names it, its folder, or `all`.
required() {
  for r in $(echo "${COMPARE_REQUIRE:-}" | tr ',' ' '); do
    case "$r" in all | "$1" | "$(dir_of "$1")") return 0 ;; esac
  done
  return 1
}

# skip <system> <what is missing>: the system cannot be run here.
skip() {
  if required "$1"; then
    fail "$1" "$2, and COMPARE_REQUIRE asks for it"
  else
    echo "compare: $1: skipped: $2"
    skipped=$((skipped + 1))
  fi
}

# The fields of the `compare ` line, in the README's order.
FIELDS="system version level nodes transport payload rate seconds warmup scheduled acked refused"
FIELDS="$FIELDS unanswered unsent missed behind_max_ns count mean_ns p50_ns p99_ns p99.9_ns"
FIELDS="$FIELDS p99.99_ns max_ns"

# check_line <line> <system> <level> <payload> <rate>: whether the line is in the README's form,
# for this run. Prints what is wrong when it is not.
check_line() {
  printf '%s\n' "$1" | awk -v want="$FIELDS" -v sys="$2" -v lvl="$3" -v pay="$4" -v rate="$5" '
    function bad(why) { print why; wrong = 1; exit 1 }
    {
      n = split(want, w, " ")
      if ($1 != "compare") bad("it does not begin with compare")
      if (NF - 1 < n) bad("it has " NF - 1 " fields, fewer than the " n " the README lists")
      for (i = 1; i <= n; i++) {
        f = $(i + 1)
        k = index(f, "=")
        if (k == 0 || substr(f, 1, k - 1) != w[i]) bad("its field " i " is " f ", where the README has " w[i] "=")
        v[w[i]] = substr(f, k + 1)
        if (v[w[i]] == "") bad(w[i] " has no value")
        if (i >= 10 && v[w[i]] !~ /^[0-9]+$/) bad(w[i] "=" v[w[i]] " is not a whole number")
      }
      for (i = n + 2; i <= NF; i++) if (index($i, "=") < 2) bad("its own field " $i " is not name=value")
      if (v["system"] != sys) bad("system=" v["system"] ", but the run is of " sys)
      if (v["level"] != lvl) bad("level=" v["level"] ", but the run is at " lvl)
      if (v["payload"] + 0 != pay + 0) bad("payload=" v["payload"] ", but the run sends " pay " bytes")
      if (v["rate"] + 0 != rate + 0) bad("rate=" v["rate"] ", but the run is at " rate " a second")
      if (v["missed"] + 0 != v["refused"] + v["unanswered"] + v["unsent"]) bad("missed is not refused + unanswered + unsent")
      if (v["scheduled"] + 0 != v["acked"] + v["missed"]) bad("scheduled is not acked + missed")
      if (v["count"] + 0 != v["acked"] + 0) bad("count is not acked: each acknowledgement has one latency")
    }
    END { if (NR != 1 && !wrong) { print "it is not one line"; exit 1 } }'
}

zrbench=""
zrbench_ok=no
zrbench_tried=no
# prepare_zero_rs: builds zr-bench in release, or takes COMPARE_ZR_BENCH. It is called once, for
# whichever of zero-rs and zero-rs-dir comes first.
prepare_zero_rs() {
  if [ -n "${COMPARE_ZR_BENCH:-}" ]; then
    zrbench="$COMPARE_ZR_BENCH"
  else
    command -v cargo > /dev/null 2>&1 || {
      echo "compare: zero-rs: cargo is not on the PATH, so zr-bench cannot be built (or set COMPARE_ZR_BENCH)"
      return 1
    }
    echo "compare: zero-rs: building zr-bench in release, offline, from Cargo.lock; the log is $out/zr-bench-build.log"
    if ! (cd "$root" && cargo build --release --offline --locked -p zero-rs-bench --bin zr-bench) > "$out/zr-bench-build.log" 2>&1; then
      echo "compare: zero-rs: zr-bench did not build; the end of its log:"
      tail -n 30 "$out/zr-bench-build.log" | sed 's/^/  /'
      return 1
    fi
    target="${CARGO_TARGET_DIR:-$root/target}"
    case "$target" in /*) ;; *) target="$root/$target" ;; esac
    zrbench="$target/release/zr-bench"
  fi
  if [ ! -x "$zrbench" ]; then
    echo "compare: zero-rs: there is no zr-bench to run at $zrbench"
    return 1
  fi
  echo "compare: zero-rs: zr-bench is $zrbench"
  return 0
}

# run_one <system> <level> <payload> <rate>: makes one run.
run_one() {
  name="$1"
  level="$2"
  payload="$3"
  rate="$4"
  run="$name-$level-$payload-$rate-$seconds"
  file="$out/$run.txt"
  dir="$data/$run"
  if { [ "$name" = zero-rs ] || [ "$name" = zero-rs-dir ]; } && [ "$zrbench_ok" = no ]; then
    : > "$file"
    fail "$run" "zr-bench is not built"
    return
  fi
  rm -rf "$dir"
  if ! mkdir -p "$dir"; then
    : > "$file"
    fail "$run" "its data folder $dir could not be made"
    return
  fi
  limit="$(awk -v t="$seconds" -v w="$warmup" -v g="$grace" -v m="$margin" 'BEGIN { s = t + w + g + m; printf "%d", (s == int(s)) ? s : int(s) + 1 }')"
  ports=""
  logs=""
  data_said="$dir"
  if [ "$name" = zero-rs ] || [ "$name" = zero-rs-dir ]; then
    nodes_said="1, in the zr-bench process"
    if [ "$name" = zero-rs-dir ]; then
      data_said="$dir: the log on disk, each message acknowledged before it reaches the disk and written and flushed after (relaxed durability)"
    elif [ "$level" = none ]; then
      data_said="none: the log is kept in memory"
    fi
    if [ "$level" = quorum ]; then
      nodes_said="3, all on this one machine, in the one zr-bench process, talking over TCP on the loopback interface on ports zr-bench takes from the system (zr-bench compare has no option to be given them, so the runner chooses none)"
    fi
    set -- "$zrbench" compare --level "$level" --payload "$payload" --rate "$rate" --seconds "$seconds" --warmup "$warmup" --grace "$grace"
    if [ "$level" != none ] || [ "$name" = zero-rs-dir ]; then
      set -- "$@" --dir "$dir"
    fi
  else
    logs="$out/$run.logs"
    rm -rf "$logs"
    mkdir -p "$logs"
    ports="$(free_ports 24)"
    nodes_said="1, on this machine"
    if [ "$level" = quorum ]; then
      nodes_said="3, all on this one machine, on ports of the loopback interface that the runner chose from: $ports"
    fi
    export COMPARE_PAYLOAD="$payload" COMPARE_RATE="$rate" COMPARE_SECONDS="$seconds"
    export COMPARE_WARMUP="$warmup" COMPARE_GRACE="$grace" COMPARE_DATA="$dir" COMPARE_PORTS="$ports"
    export COMPARE_CLASSES="$out/classes" COMPARE_LOGS="$logs"
    set -- sh "$here/$(dir_of "$name")/driver.sh" run "$name" "$level"
  fi
  if [ -n "${COMPARE_CPUS:-}" ]; then
    set -- taskset -c "$COMPARE_CPUS" "$@"
  fi
  {
    echo "compare: run $run"
    echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "machine: $(uname -srm), $(nproc 2> /dev/null || echo '?') processors"
    echo "commit: $commit"
    echo "load: level $level, messages of $payload bytes, $rate a second, for $seconds s after $warmup s of warm-up, grace $grace s"
    echo "nodes: $nodes_said"
    echo "processors: ${COMPARE_CPUS:-all, none set aside by the runner}"
    echo "system's processes: $(cores_said "$name")"
    echo "data: $data_said"
    echo "limit: $limit s (timeout -k 10)"
    echo "command: $*"
    echo
  } > "$file"
  sidfile="$out/.session"
  rm -f "$sidfile"
  current_sidfile="$sidfile"
  current_dir="$dir"
  current_logs="${logs:-}"
  current_file="$file"
  # The run is the leader of a session of its own, so that whatever it starts can be found after
  # it, and stopped, however its driver ended.
  setsid --wait sh -c 'echo $$ > "$0"; exec timeout -k 10 "$@"' "$sidfile" "$limit" "$@" >> "$file" 2>&1 < /dev/null &
  wait "$!"
  code=$?
  sid="$(cat "$sidfile" 2> /dev/null)"
  echo >> "$file"
  stop_left "$sid" "$dir" "${logs:-}" >> "$file" 2>&1
  stopped=$?
  current_dir=""
  current_logs=""
  rm -f "$sidfile"
  made=$((made + 1))
  before=$failed
  lines="$(grep -c '^compare ' "$file")"
  line="$(grep '^compare ' "$file" | tail -n 1)"
  if [ "$code" -eq 124 ] || [ "$code" -eq 137 ]; then
    fail "$run" "it hit its limit of $limit s" "$file"
  elif [ "$code" -ne 0 ]; then
    fail "$run" "its driver exited with status $code" "$file"
  elif [ -z "$line" ]; then
    fail "$run" "its driver printed no compare line" "$file"
  elif [ "$lines" -ne 1 ]; then
    fail "$run" "its driver printed $lines compare lines, not one" "$file"
  elif ! wrong="$(check_line "$line" "$(system_of "$name")" "$level" "$payload" "$rate")"; then
    echo "$line"
    fail "$run" "its compare line is not in the README's form: ${wrong:-the check could not read it}" "$file"
  elif [ "$stopped" -ne 0 ]; then
    echo "$line"
    fail "$run" "it left processes that could not be stopped" "$file"
  else
    echo "$line"
  fi
  if [ "${COMPARE_KEEP_DATA:-0}" != 1 ]; then
    rm -rf "$dir"
  fi
  if [ -n "${logs:-}" ]; then
    if [ "$failed" -eq "$before" ]; then
      rm -rf "$logs"
    else
      echo "compare: $run: the logs of its processes are kept in $logs"
    fi
    logs=""
  fi
}

if [ "$list" = yes ]; then
  echo "compare: listing only, nothing is run; output would go to $out"
else
  echo "compare: output goes to $out, data to $data, commit $commit"
fi
for name in $chosen; do
  d="$(dir_of "$name")"
  if [ "$name" = zero-rs ] || [ "$name" = zero-rs-dir ]; then
    version="$(sed -n 's/^version = "\(.*\)"$/\1/p' "$root/Cargo.toml" | head -n 1)"
    if [ "$list" = yes ]; then
      echo "compare: $name: zr-bench $version from this checkout, built in release first"
    elif [ "$zrbench_tried" = no ]; then
      zrbench_tried=yes
      if prepare_zero_rs; then
        zrbench_ok=yes
      fi
    fi
  else
    if [ ! -f "$here/$d/driver.sh" ]; then
      skip "$name" "its driver, $d/driver.sh, is not in this checkout"
      continue
    fi
    if ! missing="$(sh "$here/$d/driver.sh" find "$name" 2>&1)"; then
      skip "$name" "${missing:-its driver did not find it, and did not say what is missing}"
      continue
    fi
    version="$(sh "$here/$d/driver.sh" version "$name" 2> /dev/null)"
    echo "compare: $name: found, version ${version:-unknown}"
    if [ "$list" = no ]; then
      mkdir -p "$out/classes"
      log="$out/build-$name.log"
      if ! COMPARE_CLASSES="$out/classes" sh "$here/$d/driver.sh" build "$name" > "$log" 2>&1; then
        echo "compare: $name: its driver did not build; the end of $log:"
        tail -n 30 "$log" | sed 's/^/  /'
        for level in $levels; do
          for payload in $payloads; do
            for rate in $rates; do
              fail "$name-$level-$payload-$rate-$seconds" "its driver did not build"
            done
          done
        done
        continue
      fi
    fi
  fi
  for level in $levels; do
    for payload in $payloads; do
      why=""
      if [ "$name" = zero-rs-dir ]; then
        if [ "$level" != none ]; then
          why="zero-rs keeps its log on disk at $level already, with a flush before each acknowledgement: those are the runs of zero-rs"
        fi
      elif [ "$name" != zero-rs ]; then
        if ! why="$(sh "$here/$d/driver.sh" can "$name" "$level" "$payload" 2>&1)"; then
          [ -n "$why" ] || why="its driver says it cannot, and not why"
        else
          why=""
        fi
      fi
      for rate in $rates; do
        run="$name-$level-$payload-$rate-$seconds"
        if [ -n "$why" ]; then
          echo "compare: $run: not run: $why"
          notrun=$((notrun + 1))
        elif [ "$list" = yes ]; then
          echo "compare: $run: would run"
        else
          run_one "$name" "$level" "$payload" "$rate"
        fi
      done
    done
  done
done

if [ "$list" = yes ]; then
  echo "compare: listed; $notrun runs could not be made, $skipped systems would be skipped and $failed would fail"
  [ "$failed" -eq 0 ] || exit 1
  exit 0
fi
echo "compare: $made runs made, $failed failed, $notrun not run, $skipped systems skipped"
[ "$failed" -eq 0 ] || exit 1
exit 0
