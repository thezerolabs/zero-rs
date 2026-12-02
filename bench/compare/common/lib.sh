# What the drivers' driver.sh share. A driver sets `here` (its own folder) and sources this file.
#
# A driver.sh takes one of five commands from run.sh (see run.sh and README.md beside this file):
#
#   driver.sh find <system>                     exit 0, or print what is missing and exit 1
#   driver.sh version <system>                  print the version of the system it found
#   driver.sh can <system> <level> <payload>    exit 0, or print why that run cannot be made, exit 1
#   driver.sh build <system>                    compile into $COMPARE_CLASSES/<folder>
#   driver.sh run <system> <level>              make the run that the COMPARE_* variables give
#
# Nothing here installs, downloads or fetches anything: a system's jars and programs are found where
# the variables its README names say, or on the PATH.

common="$here/../common"

# java_find: finds a JDK 17 or later, from COMPARE_JAVA_HOME, else JAVA_HOME, else the PATH, and
# sets JAVA and JAVAC. When there is none it sets `missing` to what is missing and returns 1.
java_find() {
  missing=""
  jhome="${COMPARE_JAVA_HOME:-${JAVA_HOME:-}}"
  if [ -n "$jhome" ]; then
    JAVA="$jhome/bin/java"
    JAVAC="$jhome/bin/javac"
  else
    JAVA="$(command -v java 2> /dev/null)"
    JAVAC="$(command -v javac 2> /dev/null)"
  fi
  if [ -z "$JAVA" ] || [ ! -x "$JAVA" ]; then
    missing="a JDK 17 or later: no java (set COMPARE_JAVA_HOME or JAVA_HOME, or put it on the PATH)"
    return 1
  fi
  if [ -z "$JAVAC" ] || [ ! -x "$JAVAC" ]; then
    missing="javac: $JAVA has no compiler beside it, and the drivers are compiled here (a JDK, not a JRE)"
    return 1
  fi
  major="$(java_major)"
  case "$major" in
    '' | *[!0-9]*)
      missing="a JDK 17 or later: the version of $JAVA could not be read"
      return 1
      ;;
  esac
  if [ "$major" -lt 17 ]; then
    missing="a JDK 17 or later: $JAVA is version $major"
    return 1
  fi
  return 0
}

# java_major: the major version of $JAVA (8 for 1.8.0_402, 17 for 17.0.10, 21 for 21).
java_major() {
  "$JAVA" -version 2>&1 | sed -n 's/^[^"]*"\([^"]*\)".*/\1/p' | head -n 1 |
    awk -F'[.+_-]' '{ print ($1 == 1) ? $2 : $1 }'
}

# java_said: what the found JDK says it is, on one line.
java_said() {
  "$JAVA" -version 2>&1 | head -n 1
}

# jars <variable> <what it is>: checks the class path that the environment variable names: entries
# separated by `:`, each a jar, a folder of classes, or `folder/*` for the jars of a folder. Sets
# `missing` and returns 1 when the variable is empty or an entry is not there.
jars() {
  eval "list=\${$1:-}"
  if [ -z "$list" ]; then
    missing="$2 (set $1 to its jars, separated by ':')"
    return 1
  fi
  old_ifs="$IFS"
  IFS=:
  for entry in $list; do
    case "$entry" in
      */\*) there="${entry%/\*}" ;;
      *) there="$entry" ;;
    esac
    if [ ! -e "$there" ]; then
      IFS="$old_ifs"
      missing="$2: $entry, named in $1, is not there"
      return 1
    fi
  done
  IFS="$old_ifs"
  return 0
}

# jar_version <variable> <the start of the jar's file name>: the version in the file name of the
# first jar of the class path whose name starts so (aeron-all-1.47.0.jar gives 1.47.0), looking into
# the folder of an entry `folder/*`; else unknown.
jar_version() {
  eval "list=\${$1:-}"
  echo "$list" | tr ':' '\n' | while IFS= read -r entry; do
    case "$entry" in
      */\*) ls "${entry%/\*}" 2> /dev/null ;;
      *) echo "$entry" ;;
    esac
  done | sed 's|.*/||' | sed -n "s|^$2-\([0-9][0-9A-Za-z.+_-]*\)\.jar\$|\1|p" | head -n 1 | grep . ||
    echo unknown
}

# build_java <folder> <class path>: compiles the shared code and the driver's own sources, with
# --release 17, into $COMPARE_CLASSES/<folder>.
build_java() {
  classes="${COMPARE_CLASSES:?COMPARE_CLASSES is not set}/$1"
  rm -rf "$classes"
  mkdir -p "$classes"
  echo "compiling with $(java_said) into $classes"
  # The globs are meant: every source of the shared code and of the driver.
  # shellcheck disable=SC2086
  "$JAVAC" --release 17 -encoding UTF-8 -Xlint:all,-serial,-processing -d "$classes" -cp "$2" \
    "$common"/*.java "$here"/*.java
}

# options_of <file>: the options in a jvm.options file, without its comments and blank lines.
options_of() {
  if [ -f "$1" ]; then
    grep -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$1"
  fi
}

# java_writer <folder> <class path> <main class> <argument>...: runs the JVM of the writer, with the
# options of common/jvm.options, then those of the driver's own jvm.options, and a log of its
# collector in $COMPARE_LOGS, and returns its exit status.
java_writer() {
  classes="${COMPARE_CLASSES:?COMPARE_CLASSES is not set}/$1"
  path="$2"
  main="$3"
  shift 3
  opts="$(options_of "$common/jvm.options") $(options_of "$here/jvm.options")"
  gc=""
  if [ -n "${COMPARE_LOGS:-}" ]; then
    gc="-Xlog:gc*:file=$COMPARE_LOGS/gc-$main.log:uptime,level,tags"
  fi
  # Each option is one word; the file has no option with a space in it.
  # shellcheck disable=SC2086
  "$JAVA" $opts $gc -cp "$classes:$path" "$main" "$@"
}

# java_daemon <log> <cores> <folder> <class path> <main class> <argument>...: starts a JVM of the
# system (a media driver, an archive, a cluster member) in the background, with the options
# java_writer gives, under `taskset -c <cores>` unless <cores> is empty, its output in <log>, and
# adds its process id to `daemons`. Call it in the driver's own shell, not in $(...), or the process
# is not the driver's to stop.
java_daemon() {
  log="$1"
  cores="$2"
  classes="${COMPARE_CLASSES:?COMPARE_CLASSES is not set}/$3"
  path="$4"
  main="$5"
  shift 5
  opts="$(options_of "$common/jvm.options") $(options_of "$here/jvm.options")"
  if [ -n "$cores" ]; then
    # shellcheck disable=SC2086
    taskset -c "$cores" "$JAVA" $opts -cp "$classes:$path" "$main" "$@" > "$log" 2>&1 < /dev/null &
  else
    # shellcheck disable=SC2086
    "$JAVA" $opts -cp "$classes:$path" "$main" "$@" > "$log" 2>&1 < /dev/null &
  fi
  daemons="$daemons $!"
}

# The processes a driver starts for a run (brokers, replicas, media drivers, cluster members): it
# adds each one's process id to `daemons` and calls trap_daemons, and they are stopped however the
# driver ends. The runner stops whatever is left after that, but a driver does not leave it to it.
daemons=""

# cpu_of <variable> <i>: the i-th word, counted from 0, of the variable (words separated by spaces),
# each a core or a list of cores as taskset takes it (`3`, `4-6`, `7,9`); empty when it has none.
# Where the machine has cores set aside for the test, a driver that starts processes of its own
# takes their cores from such a variable, apart from the writer's (the runner's COMPARE_CPUS), and
# starts process i under `taskset -c <word i>`.
cpu_of() {
  eval "list=\${$1:-}"
  echo "$list" | tr ' ' '\n' | grep . | sed -n "$(($2 + 1))p"
}

# cpus_enough <variable> <count>: whether the variable, when it is set, has a word for each of the
# count processes, and taskset is there to pin them. Says what is wrong and returns 1 if not.
cpus_enough() {
  eval "list=\${$1:-}"
  if [ -z "$list" ]; then
    return 0
  fi
  if [ -z "$(cpu_of "$1" $(($2 - 1)))" ]; then
    echo "$1 gives cores to fewer than the $2 processes of this level"
    return 1
  fi
  if ! command -v taskset > /dev/null 2>&1; then
    echo "taskset, to pin the processes to the cores $1 names"
    return 1
  fi
  return 0
}

# trap_daemons: stops the run's processes when the driver exits, on a signal as on its own.
trap_daemons() {
  trap stop_daemons EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
}

# alive <pid>: whether the process runs; one that has ended and is not yet reaped does not.
alive() {
  state="$(ps -o stat= -p "$1" 2> /dev/null)"
  case "$state" in
    '' | Z*) return 1 ;;
  esac
  return 0
}

# stop_daemons: stops the processes in `daemons`, TERM first and KILL after 60 s, and reaps them.
stop_daemons() {
  if [ -z "$daemons" ]; then
    return 0
  fi
  for pid in $daemons; do
    kill -TERM "$pid" 2> /dev/null
  done
  n=0
  while [ "$n" -lt 60 ]; do
    left=""
    for pid in $daemons; do
      if alive "$pid"; then left="$left $pid"; fi
    done
    if [ -z "$left" ]; then
      break
    fi
    sleep 1
    n=$((n + 1))
  done
  for pid in $daemons; do
    if alive "$pid"; then
      echo "process $pid did not stop on TERM within 60 s; it is killed"
      kill -KILL "$pid" 2> /dev/null
    fi
  done
  # The process ids are words to split.
  # shellcheck disable=SC2086
  wait $daemons 2> /dev/null
  daemons=""
}

# daemons_ended <what they are>: says which of `daemons` have ended, and returns 1 if one has: a run
# in which one of the system's processes died is not a run of the comparison.
daemons_ended() {
  ended=0
  for pid in $daemons; do
    if ! alive "$pid"; then
      echo "$1: process $pid ended before the writer did (see the logs of the run)"
      ended=1
    fi
  done
  return "$ended"
}

# shape_args: the shape's options for a driver's main class, from the COMPARE_* variables run.sh sets.
shape_args() {
  echo "--payload ${COMPARE_PAYLOAD:?} --rate ${COMPARE_RATE:?} --seconds ${COMPARE_SECONDS:?}" \
    "--warmup ${COMPARE_WARMUP:?} --grace ${COMPARE_GRACE:?}"
}

# port <i>: the i-th of the free loopback ports run.sh chose for the run, counted from 1.
port() {
  echo "${COMPARE_PORTS:?COMPARE_PORTS is not set}" | tr ' ' '\n' | grep . | sed -n "$1p"
}

# wait_for <seconds> <what> <command>...: runs the command once a second until it succeeds, for at
# most that many seconds. Returns 1, having said what did not come, if it never does.
wait_for() {
  limit="$1"
  what="$2"
  shift 2
  i=0
  while [ "$i" -lt "$limit" ]; do
    if "$@" > /dev/null 2>&1; then
      return 0
    fi
    sleep 1
    i=$((i + 1))
  done
  echo "$what did not come within $limit s"
  return 1
}

# usage: the line a driver prints for a command it does not know.
usage() {
  echo "usage: driver.sh find|version|build <system>; driver.sh can <system> <level> <payload>;" \
    "driver.sh run <system> <level>" >&2
  exit 2
}
