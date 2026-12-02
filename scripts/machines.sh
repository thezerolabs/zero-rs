#!/bin/sh
# The cases of the benchmark on separate machines, as one script that every machine runs.
#
#   scripts/machines.sh --role server --id N --servers A,B,C[,D,E] --client X --dir DIR \
#       --build NAME=PATH [--build NAME=PATH ...] --start-at HH:MM[:SS] [options]
#   scripts/machines.sh --role client --servers A,B,C[,D,E] --client X \
#       --build NAME=PATH [--build NAME=PATH ...] --start-at HH:MM[:SS] [options]
#
# Every machine is given the same list of addresses, the same builds, the same rounds and the same
# --start-at, and its own --role (and --id, the place of a server in --servers, counted from 0).
# Run on every machine and the run is done: nothing else is typed. The script starts only
# processes on the machine it runs on. It uses no ssh and no remote shell, and opens no port of
# its own: the only ports are those that `zr-bench node`, `drive` and `link` open (the links
# between servers, and the native protocol a server takes callers on).
#
# How the machines keep in step: by a schedule. Each case has a slot of one fixed length, and the
# slots follow each other from --start-at. Every role computes the same slot start of every case
# from the same numbers, so the nodes of a case are started by their servers at the slot's start,
# with a --stop-after that ends them before the slot does, and the client starts `drive` (and
# server 0 starts the timing end of `link`) --lead seconds later, when the nodes listen and have
# formed their group. Nothing a machine does waits for another machine, so a case that one machine
# finds broken is printed as failed there, and the next slot starts on time. The clocks of the
# machines must agree to well within --gap, the time between the end of one case's nodes and the
# start of the next case's (3 s unless --gap says; --lead does not widen it). The script cannot
# detect a difference between the machines' clocks: it assumes there is none. Before a run, check
# that the clocks agree to within 1 s (chronyc tracking, or date -u +%s read on every machine at
# once). No latency uses the clocks of two machines. The times are UTC. A role that reaches a
# slot more than 2 s after its start does not run it: it prints the case as failed.
#
# What it runs, in this order, for each round and for each build (the builds are taken in the
# order given in the first round, in the opposite order in the second, and so on, so that no build
# always comes first). Each case gets a new directory under --dir, removed when the case is over.
#   single node, on server 0:  closed-durable, allocs-memory, allocs-durable,
#                              network-depth1, network-depth64-batch64
#   a peer link, servers 0, 1: link-roundtrip (a message of 15 bytes, one at a time)
#   the group, from both placements, durable and in memory, at 1 x 1, 4 x 64, 4 x 256,
#     8 x 512 and 16 x 1024:   group-native-... (callers on the client over the native protocol)
#                              group-inproc-... (callers in the primary's process)
# and, once at the end of the run, three cases that zr-bench has no tool for, which are printed as skipped.
#
# The whole output of a role's part of a case goes to OUT/<round>-<build>-<case>-<role><id>.txt
# (the role of the client has no id), and one line is printed for it:
#   machines: <case>: round <r> build <build> <role><id>: <verdict>: <file>
# The verdict is one of: ok; warn: <what>; failed: <what>; idle (the machine has no part in the
# case); skipped: <what is missing>. It is made from the exit status of the process and from every
# line of its output, each of which has to be one that the commands print, in the number expected.
# A line that is not recognised, or a missing one, makes the case failed. No figure of the
# measurement is printed here: they are in the files, and the verdicts say whether to trust them.
# The exit status is 1 if any case failed on this machine, and 2 for a refused command line.
#
# Needs a POSIX sh, awk, kill and mkdir, a date that has +%s and a sleep that takes fractions (Linux, macOS, BSD and busybox have both). Nothing is installed or downloaded.
#
# Options (the defaults in brackets):
#   --role server|client       what this machine is
#   --id N                     the number of this server in --servers, from 0
#   --servers A,B,C[,D,E]      the servers' addresses; an entry is HOST, or HOST:LINKPORT:NATIVEPORT
#                              where servers share an address (the tries on one machine). 3 or 5.
#   --client X                 the client machine's address (printed; no port is opened for it)
#   --link-port P [7100]       the port of the links between servers, for an entry that has none
#   --native-port P [7200]     the port of the native protocol, likewise
#   --dir DIR                  a directory on the disk being measured (servers)
#   --build NAME=PATH          a zr-bench binary and the name its files carry; one or more
#   --rounds N [1]             how many times every build runs every case
#   --start-at HH:MM[:SS]      when the first slot starts, UTC, today; or @EPOCHSECONDS
#   --out OUT [machines-out]   where the files go (on each machine)
#   --seconds S [5]            a whole number: the seconds each loop of a case runs
#   --lead L [10]              seconds from a slot's start to the start of its callers
#   --tail T [5]               seconds after the callers' loops before the slot ends; at least --gap
#   --gap G [3]                seconds between the end of a case's nodes and the end of its slot,
#                              at least 2: how far two machines' clocks may differ
#   --partitions P [4]         the partitions of every runtime and node
#   --edges E [4]              the edge threads of the server that `network` starts
#   --node-edges E             the edge threads of the native listener of a node (zr-bench's own
#                              default where not given)
#   --keep-dirs                keep each case's directory
# A slot lasts lead + (2 x seconds + 3) + tail seconds.

set -u
set -f

say() {
  printf 'machines: %s\n' "$*"
}

die() {
  printf 'machines: %s\n' "$*" >&2
  exit 2
}

now() {
  date -u +%s
}

wait_until() {
  while [ "$(now)" -lt "$1" ]; do
    sleep 0.2
  done
}

# A decimal number from digits that may start with zeros ("08" is not octal here).
dec() {
  dec_n=$1
  while :; do
    case $dec_n in
      0?*) dec_n=${dec_n#0} ;;
      *) break ;;
    esac
  done
  printf '%s' "$dec_n"
}

is_number() {
  case $1 in
    '' | *[!0-9]*) return 1 ;;
  esac
  return 0
}

# ---------------------------------------------------------------- the command line

ROLE=
ID=
SERVERS=
CLIENT=
LPORT=7100
NPORT=7200
DIR=
BUILDS=
ROUNDS=1
STARTAT=
OUT=machines-out
SECONDS_RUN=5
LEAD=10
TAIL=5
GAP=3
PARTITIONS=4
EDGES=4
NODE_EDGES=
KEEP=0

while [ $# -gt 0 ]; do
  case $1 in
    --keep-dirs)
      KEEP=1
      shift
      continue
      ;;
    --help | -h)
      sed -n '2,/^set -u$/p' "$0" | sed '$d'
      exit 0
      ;;
    --role | --id | --servers | --client | --link-port | --native-port | --dir | --build | \
      --rounds | --start-at | --out | --seconds | --lead | --tail | --gap | --partitions | --edges | \
      --node-edges)
      [ $# -ge 2 ] || die "$1 needs a value"
      ;;
    *) die "$1: no such option (see --help)" ;;
  esac
  case $1 in
    --role) ROLE=$2 ;;
    --id) ID=$2 ;;
    --servers) SERVERS=$2 ;;
    --client) CLIENT=$2 ;;
    --link-port) LPORT=$2 ;;
    --native-port) NPORT=$2 ;;
    --dir) DIR=$2 ;;
    --build)
      BUILDS="$BUILDS
$2"
      ;;
    --rounds) ROUNDS=$2 ;;
    --start-at) STARTAT=$2 ;;
    --out) OUT=$2 ;;
    --seconds) SECONDS_RUN=$2 ;;
    --lead) LEAD=$2 ;;
    --tail) TAIL=$2 ;;
    --gap) GAP=$2 ;;
    --partitions) PARTITIONS=$2 ;;
    --edges) EDGES=$2 ;;
    --node-edges) NODE_EDGES=$2 ;;
  esac
  shift 2
done
BUILDS=${BUILDS#
}

case $ROLE in
  server)
    is_number "$ID" || die "--role server needs --id N, the place of this server in --servers"
    [ -n "$DIR" ] || die "--role server needs --dir DIR, a directory on the disk being measured"
    WHO=server$ID
    ;;
  client)
    [ -z "$ID" ] || die "--id is for a server"
    WHO=client
    ;;
  *) die "--role server or --role client" ;;
esac
[ -n "$SERVERS" ] || die "--servers A,B,C is needed"
[ -n "$CLIENT" ] || die "--client X is needed"
[ -n "$BUILDS" ] || die "at least one --build NAME=PATH is needed"
[ -n "$STARTAT" ] || die "--start-at is needed: the same on every machine"
for n in "$LPORT" "$NPORT" "$ROUNDS" "$SECONDS_RUN" "$LEAD" "$TAIL" "$GAP" "$PARTITIONS" "$EDGES"; do
  is_number "$n" || die "$n: not a whole number"
done
[ -z "$NODE_EDGES" ] || is_number "$NODE_EDGES" || die "--node-edges $NODE_EDGES: not a whole number"
[ "$ROUNDS" -ge 1 ] || die "--rounds: at least 1"
[ "$SECONDS_RUN" -ge 1 ] || die "--seconds: at least 1"
[ "$LEAD" -ge 2 ] || die "--lead: at least 2"
[ "$GAP" -ge 2 ] || die "--gap: at least 2"
[ "$TAIL" -ge "$GAP" ] || die "--tail: at least --gap ($GAP), so that a node ends before its slot does"
[ "$PARTITIONS" -ge 1 ] || die "--partitions: at least 1"

# The servers.
NSERVERS=0
PEERS=
NATIVES=
oldifs=$IFS
IFS=,
for entry in $SERVERS; do
  IFS=$oldifs
  NSERVERS=$((NSERVERS + 1))
  case $entry in
    '' | *[!A-Za-z0-9.:_-]*) die "--servers: $entry is not a host name or an IPv4 address" ;;
    *:*:*:*) die "--servers: $entry: HOST or HOST:LINKPORT:NATIVEPORT" ;;
    *:*:*)
      host=${entry%%:*}
      rest=${entry#*:}
      lp=${rest%%:*}
      np=${rest#*:}
      ;;
    *:*) die "--servers: $entry: HOST or HOST:LINKPORT:NATIVEPORT" ;;
    *)
      host=$entry
      lp=$LPORT
      np=$NPORT
      ;;
  esac
  if ! is_number "$lp" || ! is_number "$np"; then
    die "--servers: $entry: the ports are whole numbers"
  fi
  PEERS="${PEERS:+$PEERS,}$host:$lp"
  NATIVES="${NATIVES:+$NATIVES,}$host:$np"
  IFS=,
done
IFS=$oldifs
case $NSERVERS in
  3 | 5) ;;
  *) die "--servers: 3 or 5 servers, not $NSERVERS" ;;
esac
if [ "$ROLE" = server ]; then
  [ "$ID" -lt "$NSERVERS" ] || die "--id $ID: this is not a place in --servers"
fi
# The first two servers' links, for the case of the link.
PEERS2=$(printf '%s' "$PEERS" | cut -d, -f1,2)

# The builds.
NBUILDS=0
BUILD_NAMES=
BUILD_LIST=
oldifs=$IFS
IFS='
'
for b in $BUILDS; do
  IFS=$oldifs
  name=${b%%=*}
  path=${b#*=}
  case $b in
    *=*) ;;
    *) die "--build $b: NAME=PATH" ;;
  esac
  case $name in
    '' | *[!A-Za-z0-9._-]*) die "--build $b: the name is letters, digits, dot, dash and underline" ;;
  esac
  case $path in
    '' | *[[:space:]]*) die "--build $b: the path is empty or has a space in it" ;;
  esac
  [ -f "$path" ] && [ -x "$path" ] || die "--build $b: $path is not an executable file"
  case " $BUILD_NAMES " in
    *" $name "*) die "--build: the name $name is given twice" ;;
  esac
  BUILD_NAMES="$BUILD_NAMES $name"
  BUILD_LIST="$BUILD_LIST
$name $path"
  NBUILDS=$((NBUILDS + 1))
  IFS='
'
done
IFS=$oldifs

# The slot.
RUN=$((2 * SECONDS_RUN + 3))
SL=$((LEAD + RUN + TAIL))

# When the first slot starts.
case $STARTAT in
  @*)
    START=${STARTAT#@}
    is_number "$START" || die "--start-at $STARTAT: @ and a number of seconds since 1970"
    ;;
  [0-9][0-9]:[0-9][0-9] | [0-9][0-9]:[0-9][0-9]:[0-9][0-9])
    read -r nh nm ns nowsec << NOW
$(date -u '+%H %M %S %s')
NOW
    nh=$(dec "$nh")
    nm=$(dec "$nm")
    ns=$(dec "$ns")
    h=${STARTAT%%:*}
    rest=${STARTAT#*:}
    m=${rest%%:*}
    s=00
    case $rest in
      *:*) s=${rest#*:} ;;
    esac
    h=$(dec "$h")
    m=$(dec "$m")
    s=$(dec "$s")
    [ "$h" -lt 24 ] && [ "$m" -lt 60 ] && [ "$s" -lt 60 ] || die "--start-at $STARTAT: not a time of day"
    START=$((nowsec - (nh * 3600 + nm * 60 + ns) + h * 3600 + m * 60 + s))
    ;;
  *) die "--start-at $STARTAT: HH:MM, HH:MM:SS (UTC, today) or @EPOCHSECONDS" ;;
esac
[ "$START" -le $(($(now) + 43200)) ] || die "--start-at $STARTAT is more than 12 hours ahead: a time of day that has just passed, in UTC? Give @EPOCHSECONDS"
[ "$START" -gt "$(now)" ] || die "--start-at $STARTAT has already passed (the times are UTC; give a later one, or @EPOCHSECONDS)"

# ---------------------------------------------------------------- the files of this run

mkdir -p "$OUT" || die "$OUT: cannot be made"
if [ "$ROLE" = server ]; then
  mkdir -p "$DIR" || die "$DIR: cannot be made"
fi
STATE=$OUT/.state-$WHO
rm -rf "$STATE"
mkdir "$STATE" || die "$STATE: cannot be made"

cleanup() {
  [ -d "$STATE" ] || return 0
  set +f
  for pf in "$STATE"/*.pid; do
    [ -f "$pf" ] || continue
    p=$(cat "$pf" 2>/dev/null)
    [ -n "$p" ] && kill "$p" 2>/dev/null
  done
  sleep 1
  for pf in "$STATE"/*.pid; do
    [ -f "$pf" ] || continue
    p=$(cat "$pf" 2>/dev/null)
    [ -f "${pf%.pid}.rc" ] && continue
    [ -n "$p" ] && kill -9 "$p" 2>/dev/null
  done
  rm -rf "$STATE"
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT TERM HUP

printf '%s\n' "$BUILD_LIST" | sed '1d' > "$STATE/builds"

# The path of a build.
build_path() {
  awk -v n="$1" '$1 == n { print $2 }' "$STATE/builds"
}

# The cases, in their fixed order: name, kind, durable, and two numbers (the callers' threads and
# depth for a group, the depth and batch for network).
cat > "$STATE/cases" << 'CASES'
closed-durable closed yes 0 0
allocs-memory allocs no 0 0
allocs-durable allocs yes 0 0
network-depth1 network no 1 0
network-depth64-batch64 network no 64 64
link-roundtrip link no 0 0
CASES
for placement in native inproc; do
  for dur in yes no; do
    for shape in "1 1" "4 64" "4 256" "8 512" "16 1024"; do
      t=${shape% *}
      d=${shape#* }
      if [ "$dur" = yes ]; then word=durable; else word=memory; fi
      printf 'group-%s-%s-%sx%s %s %s %s %s\n' "$placement" "$word" "$t" "$d" "$placement" "$dur" "$t" "$d" >> "$STATE/cases"
    done
  done
done
NCASES=$(wc -l < "$STATE/cases" | tr -d ' ')

# The checker of a case's output. Every line must be one that the commands print, and each kind of
# line must come as often as the case has it; the verdict is one line.
cat > "$STATE/check.awk" << 'AWK'
function list_values(line, arr,   t) {
    t = line
    sub(/^.*\[/, "", t)
    sub(/\].*$/, "", t)
    return split(t, arr, ", ")
}
function distinct(arr, n,   i, seen, k) {
    k = 0
    for (i = 1; i <= n; i++) if (!(arr[i] in seen)) { seen[arr[i]] = 1; k++ }
    return k
}
function in_range(n, spec,   p, lo, hi) {
    p = index(spec, "-")
    if (p == 0) { lo = spec + 0; hi = lo } else { lo = substr(spec, 1, p - 1) + 0; hi = substr(spec, p + 1) + 0 }
    return (n >= lo && n <= hi)
}
function add(list, text) {
    return (list == "" ? text : list "; " text)
}
BEGIN {
    P["BOOT"] = "^zero-rs [^ ]+: [0-9]+ partitions, bells (on|off), storage .+$"
    D["BOOT"] = "the first line of the run"
    P["NODEHDR"] = "^zero-rs [^ ]+: node [0-9]+ of a group of [0-9]+ in separate processes, [0-9]+ partitions, storage .+, (plain|TLS) links at .+$"
    D["NODEHDR"] = "the first line of the node"
    P["DRIVEHDR"] = "^zero-rs [^ ]+: a group of [0-9]+ in separate processes, [0-9]+ partitions, callers in this process over the native protocol to .+$"
    D["DRIVEHDR"] = "the first line of the driver"
    P["LINKHDR"] = "^zero-rs [^ ]+: node [0-9]+ of [0-9]+ at the ends of (plain|TLS) links, at .+, with no runtime behind them: sends back the messages of 15 bytes that it is asked to$"
    D["LINKHDR"] = "the first line of the link end"
    P["REFUSED"] = "^refused [^:]+: .+$"
    D["REFUSED"] = "a setting the runtime refused"
    P["NCLOSED"] = "^closed loop: [0-9]+ threads x [0-9]+ on their way, [0-9]+ keys$"
    D["NCLOSED"] = "a closed loop"
    P["NNET"] = "^network: [0-9]+ native clients, (one command each on its way|[0-9]+ commands each on their way( in batches of [0-9]+)?), [0-9]+ keys$"
    D["NNET"] = "a network loop"
    P["NDRIVE"] = "^cluster: a group of [0-9]+ in separate processes, callers over the native protocol, [0-9]+ threads x [0-9]+ on their way, [0-9]+ keys$"
    D["NDRIVE"] = "a loop of the driver"
    P["NINPROC"] = "^cluster: a group of [0-9]+ in separate processes, callers in the primary.s process, [0-9]+ threads x [0-9]+ on their way, [0-9]+ keys$"
    D["NINPROC"] = "a loop of the callers in the primary"
    P["NLINK"] = "^link: a message of 15 bytes from node [0-9]+ to node [0-9]+ and back, one at a time$"
    D["NLINK"] = "the title of the round trips"
    P["R1"] = "^  [0-9]+ commands in [0-9.]+ s: [0-9]+/s, [0-9]+ failed( \\(.*\\))?$"
    D["R1"] = "the count line of a loop"
    P["R2"] = "^  latency [^:]*: min [0-9.]+  p50 [0-9.]+  p90 [0-9.]+  p99 [0-9.]+  p99[.]9 [0-9.]+  p99[.]99 [0-9.]+  max [0-9.]+  mean [0-9.]+  samples [0-9]+$"
    D["R2"] = "the latency line of a loop"
    P["R3"] = "^  mean latency x rate: [0-9.]+ commands on their way at a time(, of at most [0-9]+)?$"
    D["R3"] = "the last line of a loop"
    P["L1"] = "^  [0-9]+ round trips in [0-9.]+ s: [0-9]+/s, [0-9]+ lost$"
    D["L1"] = "the count line of the round trips"
    P["L2"] = "^  round trip [^:]*: min [0-9.]+  p50 [0-9.]+  p90 [0-9.]+  p99 [0-9.]+  p99[.]9 [0-9.]+  p99[.]99 [0-9.]+  max [0-9.]+  mean [0-9.]+  samples [0-9]+$"
    D["L2"] = "the latency line of the round trips"
    P["SLOOP"] = "^  storage in this loop: [0-9]+ write-and-syncs; .+$"
    D["SLOOP"] = "a storage line of a loop"
    P["STORAGE"] = "^storage: [0-9]+ writes past the page cache, .+$"
    D["STORAGE"] = "the storage line"
    P["SNODE"] = "^storage of node [0-9]+: [0-9]+ writes past the page cache, .+$"
    D["SNODE"] = "the storage line of the node"
    P["SLEEPS"] = "^sleeps: [0-9]+ parked, .+$"
    D["SLEEPS"] = "the sleeps line"
    P["LINKS"] = "^links of node [0-9]+: [0-9]+ messages sent, [0-9]+ received, [0-9]+ dropped; [0-9]+ connections made, [0-9]+ refused$"
    D["LINKS"] = "the links line"
    P["NATIVE"] = "^node [0-9]+: takes the native protocol at .+$"
    D["NATIVE"] = "the line that says where the node takes the native protocol"
    P["PRIM"] = "^primaries of the partitions, by node: \\[[0-9]+(, [0-9]+)*\\]$"
    D["PRIM"] = "the line of the primaries"
    P["NOCALL"] = "^node [0-9]+: its callers do not run, since it is not the primary of every partition: primaries of the partitions, by node: \\[[0-9]+(, [0-9]+)*\\]$"
    D["NOCALL"] = "the line that says the node is not the primary"
    P["NOCALLERR"] = "^node [0-9]+: its callers do not run: .+$"
    D["NOCALLERR"] = "a line that says the callers could not run"
    P["AHDR"] = "^allocations: one caller x 64 on their way, [0-9]+ keys$"
    D["AHDR"] = "the title of the allocations"
    P["ABODY"] = "^  [0-9]+ allocations for [0-9]+ commands: [0-9]+[.][0-9]+ per command$"
    D["ABODY"] = "the count line of the allocations"
    P["AFAIL"] = "^  [0-9]+ of the commands were not accepted$"
    D["AFAIL"] = "a line of commands not accepted"

    S["closed-durable"] = "BOOT=1 REFUSED=0-20 NCLOSED=2 R1=2 R2=2 R3=2 SLOOP=2 STORAGE=1 SLEEPS=1"
    S["allocs-memory"] = "BOOT=1 REFUSED=0-20 AHDR=1 ABODY=1 AFAIL=0-1 SLEEPS=1"
    S["allocs-durable"] = "BOOT=1 REFUSED=0-20 AHDR=1 ABODY=1 AFAIL=0-1 STORAGE=1 SLEEPS=1"
    S["network"] = "BOOT=1 REFUSED=0-20 NNET=2 R1=2 R2=2 R3=2 SLEEPS=1"
    S["link-server"] = "LINKHDR=1 LINKS=1"
    S["link-client"] = "LINKHDR=1 NLINK=1 L1=1 L2=1 LINKS=1"
    S["node-native-memory"] = "NODEHDR=1 NATIVE=1 LINKS=1"
    S["node-native-durable"] = "NODEHDR=1 NATIVE=1 SNODE=1 LINKS=1"
    S["node-inproc-memory"] = "NODEHDR=1 PRIM=0-1 NOCALL=0-1 NINPROC=0-2 R1=0-2 R2=0-2 R3=0-2 LINKS=1"
    S["node-inproc-durable"] = "NODEHDR=1 PRIM=0-1 NOCALL=0-1 NINPROC=0-2 R1=0-2 R2=0-2 R3=0-2 SNODE=1 LINKS=1"
    S["drive"] = "DRIVEHDR=1 PRIM=1 NDRIVE=2 R1=2 R2=2 R3=2"
    known = (kind in S)
}
{
    hits = 0
    which = ""
    for (n in P) if ($0 ~ P[n]) { hits++; which = n }
    if (hits == 0) { unrec++; if (firstbad == 0) firstbad = NR; next }
    if (hits > 1) { ambiguous++; next }
    C[which]++
    if (which == "R1") {
        t = $0
        sub(/^  [0-9]+ commands in [0-9.]+ s: [0-9]+\/s, /, "", t)
        sub(/ failed.*$/, "", t)
        failedcmds += t + 0
    } else if (which == "L1") {
        t = $0
        sub(/^  /, "", t)
        sub(/ round trips.*$/, "", t)
        trips += t + 0
        t = $0
        sub(/^.*, /, "", t)
        sub(/ lost$/, "", t)
        lost += t + 0
    } else if (which == "PRIM") {
        nprim = list_values($0, prim)
    } else if (which == "NOCALL") {
        nnoc = list_values($0, noc)
        t = $0
        sub(/^node /, "", t)
        sub(/:.*$/, "", t)
        mynode = t
    }
}
END {
    problems = ""
    warnings = ""
    note = ""
    if (!known) problems = add(problems, "the checker has no rule for the case kind " kind)
    if (unrec > 0) problems = add(problems, "output that is not recognised, from line " firstbad " (" unrec " lines; see the file)")
    if (ambiguous > 0) problems = add(problems, "the checker matched a line twice (a fault of the checker)")
    if (known) {
        k = split(S[kind], items, " ")
        for (i = 1; i <= k; i++) {
            split(items[i], kv, "=")
            want[kv[1]] = kv[2]
        }
        for (n in P) {
            spec = (n in want) ? want[n] : "0"
            got = C[n] + 0
            if (!in_range(got, spec)) problems = add(problems, "expected " spec " of " D[n] ", found " got)
        }
    }
    if (C["NOCALLERR"] > 0) problems = add(problems, "the callers of the node could not run (see the file)")
    if (kind ~ /^node-inproc/ && problems == "") {
        ran = (C["PRIM"] == 1 && C["NINPROC"] == 2 && C["R1"] == 2 && C["NOCALL"] == 0)
        not = (C["PRIM"] == 0 && C["NINPROC"] == 0 && C["R1"] == 0 && C["NOCALL"] == 1)
        if (!ran && !not) problems = add(problems, "the node neither ran the callers nor said why not")
        if (not) {
            if (distinct(noc, nnoc) > 1) problems = add(problems, "the primaries of the partitions are on more than one node")
            else note = "not the primary of every partition: the primaries are on node " noc[1]
        }
    }
    if (kind == "drive" && problems == "" && distinct(prim, nprim) > 1) note = "the primaries of the partitions are on more than one node"
    if (kind == "link-client" && problems == "" && trips == 0) problems = add(problems, "no round trip came back")
    if (failedcmds > 0) warnings = add(warnings, failedcmds " commands failed")
    if (lost > 0) warnings = add(warnings, lost " messages lost")
    if (C["AFAIL"] > 0) warnings = add(warnings, "some commands were not accepted")
    if (C["REFUSED"] > 0) warnings = add(warnings, "the runtime refused a setting (see the file)")
    if (problems != "") print "failed: " problems
    else if (warnings != "") print "warn: " warnings
    else if (note != "") print "ok (" note ")"
    else print "ok"
}
AWK

# ---------------------------------------------------------------- the builds

# Whether a build has a command: its own message for no options says so.
probe() {
  probe_out=$("$1" "$2" 2>&1 < /dev/null)
  case $probe_out in
    *"$3"*) return 0 ;;
  esac
  return 1
}

for name in $BUILD_NAMES; do
  path=$(build_path "$name")
  for tool in node:"--peers: the addresses" drive:"--nodes: the addresses" link:"--peers: the addresses"; do
    t=${tool%%:*}
    phrase=${tool#*:}
    if probe "$path" "$t" "$phrase"; then
      echo yes > "$STATE/has-$name-$t"
    else
      echo no > "$STATE/has-$name-$t"
    fi
  done
  say "build $name: $path: node $(cat "$STATE/has-$name-node"), drive $(cat "$STATE/has-$name-drive"), link $(cat "$STATE/has-$name-link")"
done

has_tool() {
  [ "$(cat "$STATE/has-$1-$2" 2> /dev/null)" = yes ]
}

# ---------------------------------------------------------------- running one process

# run_proc TAG DEADLINE FILE COMMAND...: runs it in the background with all its output in FILE, and
# waits until it ends or DEADLINE (seconds since 1970) comes, when it is killed. Sets RC to its exit
# status, or to "killed" for one that was still there at the deadline.
run_proc() {
  rp_tag=$1
  rp_deadline=$2
  rp_file=$3
  shift 3
  rm -f "$STATE/$rp_tag.rc" "$STATE/$rp_tag.pid"
  (
    "$@" > "$rp_file" 2>&1 &
    rp_pid=$!
    echo "$rp_pid" > "$STATE/$rp_tag.pid"
    wait "$rp_pid"
    rp_st=$?
    echo "$rp_st" > "$STATE/$rp_tag.rc.tmp"
    mv "$STATE/$rp_tag.rc.tmp" "$STATE/$rp_tag.rc"
  ) &
  RC=
  while [ ! -f "$STATE/$rp_tag.rc" ]; do
    if [ "$(now)" -ge "$rp_deadline" ]; then
      rp_pid=$(cat "$STATE/$rp_tag.pid" 2> /dev/null)
      if [ -n "$rp_pid" ]; then
        kill "$rp_pid" 2> /dev/null
        sleep 1
        [ -f "$STATE/$rp_tag.rc" ] || kill -9 "$rp_pid" 2> /dev/null
      fi
      rp_i=0
      while [ ! -f "$STATE/$rp_tag.rc" ] && [ "$rp_i" -lt 25 ]; do
        sleep 0.2
        rp_i=$((rp_i + 1))
      done
      RC=killed
      break
    fi
    sleep 0.2
  done
  if [ -z "$RC" ]; then
    RC=$(cat "$STATE/$rp_tag.rc" 2> /dev/null)
    [ -n "$RC" ] || RC=unknown
  fi
  # A process that outlived its kill keeps its pid file, so that cleanup still sees it.
  if [ -f "$STATE/$rp_tag.rc" ]; then
    rm -f "$STATE/$rp_tag.rc" "$STATE/$rp_tag.pid"
  fi
}

# The verdict of a process that ran: its exit status, then its output against the kind's rules.
verdict_of() {
  v_kind=$1
  v_file=$2
  case $RC in
    0) ;;
    killed)
      VERDICT="failed: still running at the end of its slot, and killed"
      return
      ;;
    *)
      VERDICT="failed: exit status $RC"
      return
      ;;
  esac
  VERDICT=$(awk -v kind="$v_kind" -f "$STATE/check.awk" "$v_file" 2> /dev/null)
  case $VERDICT in
    ok | "ok ("* | warn:* | failed:*) ;;
    *) VERDICT="failed: the checker gave no verdict" ;;
  esac
}

# ---------------------------------------------------------------- one case

N_OK=0
N_WARN=0
N_FAIL=0
N_IDLE=0
N_SKIP=0
SLOT=0

report() {
  # report CASE ROUND BUILD VERDICT FILE
  case $4 in
    ok*) N_OK=$((N_OK + 1)) ;;
    warn:*) N_WARN=$((N_WARN + 1)) ;;
    failed:*) N_FAIL=$((N_FAIL + 1)) ;;
    idle*) N_IDLE=$((N_IDLE + 1)) ;;
    skipped:*) N_SKIP=$((N_SKIP + 1)) ;;
  esac
  say "$1: round $2 build $3 $WHO: $4: $5"
}

skip() {
  N_SKIP=$((N_SKIP + 1))
  say "$1: skipped: $2"
}

# do_case ROUND BUILD BINARY NAME KIND DURABLE P1 P2
do_case() {
  dc_round=$1
  dc_build=$2
  dc_bin=$3
  dc_name=$4
  dc_kind=$5
  dc_dur=$6
  dc_p1=$7
  dc_p2=$8
  dc_start=$((START + SLOT * SL))
  dc_end=$((dc_start + SL))
  SLOT=$((SLOT + 1))
  dc_file=$OUT/$dc_round-$dc_build-$dc_name-$WHO.txt
  if [ "$dc_dur" = yes ]; then dc_word=durable; else dc_word=memory; fi

  # What this machine has to do in the case.
  dc_part=idle
  dc_tool=
  case $dc_kind in
    closed | allocs | network)
      if [ "$ROLE" = server ] && [ "$ID" -eq 0 ]; then dc_part=single; fi
      ;;
    link)
      if [ "$ROLE" = server ] && [ "$ID" -eq 0 ]; then dc_part=linkclient; fi
      if [ "$ROLE" = server ] && [ "$ID" -eq 1 ]; then dc_part=linkserver; fi
      dc_tool="link"
      ;;
    native)
      if [ "$ROLE" = server ]; then dc_part=node; dc_tool=node; else dc_part=drive; dc_tool=drive; fi
      ;;
    inproc)
      if [ "$ROLE" = server ]; then dc_part=node; dc_tool=node; fi
      ;;
  esac
  if [ "$dc_part" = idle ]; then
    report "$dc_name" "$dc_round" "$dc_build" "idle (this machine has no part in the case)" -
    return
  fi
  # A build with no node command is older than the output this script reads: none of its cases is
  # run, since each would read as failed, and some of its options (batches) are ignored.
  if ! has_tool "$dc_build" node; then
    report "$dc_name" "$dc_round" "$dc_build" "skipped: this build is older than the output this script reads (it has no node command)" -
    return
  fi
  if [ -n "$dc_tool" ] && ! has_tool "$dc_build" "$dc_tool"; then
    report "$dc_name" "$dc_round" "$dc_build" "skipped: this build has no $dc_tool command (the slot is kept, so that the machines stay in step)" -
    return
  fi

  # The directory of a durable case, new for it.
  dc_dir=
  if [ "$dc_dur" = yes ] && [ "$ROLE" = server ]; then
    dc_dir=$DIR/$dc_round-$dc_build-$dc_name-$WHO
    if ! mkdir "$dc_dir" 2> /dev/null; then
      report "$dc_name" "$dc_round" "$dc_build" "failed: the directory $dc_dir could not be made new (it exists, or the disk refused)" -
      return
    fi
  fi

  # The command, when it starts, and what its output is checked as.
  dc_at=$dc_start
  dc_vkind=
  dc_stop=$((SL - GAP))
  case $dc_part in
    single)
      case $dc_kind in
        closed)
          set -- closed --partitions "$PARTITIONS" --seconds "$SECONDS_RUN"
          dc_vkind=closed-durable
          ;;
        allocs)
          set -- allocs --partitions "$PARTITIONS" --seconds "$SECONDS_RUN"
          dc_vkind=allocs-$dc_word
          ;;
        network)
          if [ "$dc_p2" -eq 0 ]; then
            set -- network --partitions "$PARTITIONS" --edges "$EDGES" --clients 16 --seconds "$SECONDS_RUN"
          else
            set -- network --partitions "$PARTITIONS" --edges "$EDGES" --clients 16 --depth "$dc_p1" --batch "$dc_p2" --seconds "$SECONDS_RUN"
          fi
          dc_vkind=network
          ;;
      esac
      ;;
    linkserver)
      set -- link --id 1 --peers "$PEERS2" --stop-after "$dc_stop"
      dc_vkind=link-server
      ;;
    linkclient)
      set -- link --id 0 --peers "$PEERS2" --seconds "$SECONDS_RUN"
      dc_vkind=link-client
      dc_at=$((dc_start + LEAD))
      ;;
    node)
      set -- node --id "$ID" --peers "$PEERS" --partitions "$PARTITIONS" --stop-after "$dc_stop"
      if [ "$dc_kind" = native ]; then
        dc_listen=$(printf '%s' "$NATIVES" | cut -d, -f"$((ID + 1))")
        set -- "$@" --listen "$dc_listen"
        [ -z "$NODE_EDGES" ] || set -- "$@" --edges "$NODE_EDGES"
        dc_vkind=node-native-$dc_word
      else
        set -- "$@" --callers on --threads "$dc_p1" --depth "$dc_p2" --seconds "$SECONDS_RUN"
        dc_vkind=node-inproc-$dc_word
      fi
      ;;
    drive)
      set -- drive --nodes "$NATIVES" --partitions "$PARTITIONS" --threads "$dc_p1" --depth "$dc_p2" --seconds "$SECONDS_RUN"
      dc_vkind=drive
      dc_at=$((dc_start + LEAD))
      ;;
  esac

  if [ -n "$dc_dir" ]; then
    set -- "$@" --dir "$dc_dir" --sync full
  fi
  wait_until "$dc_at"
  if [ "$(now)" -gt $((dc_at + 2)) ]; then
    report "$dc_name" "$dc_round" "$dc_build" "failed: this machine reached the case after its start, and does not run it late" -
  else
    run_proc "case$SLOT" $((dc_end - 1)) "$dc_file" "$dc_bin" "$@"
    verdict_of "$dc_vkind" "$dc_file"
    report "$dc_name" "$dc_round" "$dc_build" "$VERDICT" "$dc_file"
  fi
  if [ -n "$dc_dir" ] && [ "$KEEP" -eq 0 ]; then
    rm -rf "$dc_dir"
  fi
  # The slot is over for every role at its end, whatever this one did.
  wait_until "$dc_end"
}

# ---------------------------------------------------------------- the run

NSLOTS=$((ROUNDS * NBUILDS * NCASES))
SUM=$(printf '%s' "$BUILD_NAMES $ROUNDS $SL $LEAD $GAP $SECONDS_RUN $SERVERS $PARTITIONS $EDGES $NODE_EDGES $START" | cksum | cut -d' ' -f1)
say "plan: $WHO of $NSERVERS servers (links $PEERS; native $NATIVES) and the client $CLIENT; $ROUNDS rounds of $NBUILDS builds$BUILD_NAMES; $NCASES cases each, in $NSLOTS slots of $SL s (lead $LEAD, loops of $SECONDS_RUN s, tail $TAIL, gap $GAP; checksum of the settings $SUM, the same on every machine); the first starts at $START (UTC seconds) and the last ends at $((START + NSLOTS * SL))"
say "clock: this machine reads $(now) (UTC seconds since 1970); the machines' clocks must agree to within a second"
wait_until $((START - 1))

round=1
while [ "$round" -le "$ROUNDS" ]; do
  if [ $((round % 2)) -eq 1 ]; then
    order=$BUILD_NAMES
  else
    order=
    for x in $BUILD_NAMES; do
      order="$x $order"
    done
  fi
  for build in $order; do
    bin=$(build_path "$build")
    while read -r c_name c_kind c_dur c_p1 c_p2; do
      do_case "$round" "$build" "$bin" "$c_name" "$c_kind" "$c_dur" "$c_p1" "$c_p2"
    done < "$STATE/cases"
  done
  round=$((round + 1))
done

skip durable-write-4k "zr-bench has no command that times one durable write of 4 KiB with its own loop (closed --payload 4096 at 1 x 1 times a command of the runtime, which is not the same)"
skip failover "zr-bench has no command that times how long a group takes to answer again after the machine of a primary fails, with its replicas on separate machines"
skip breakdown "zr-bench prints the steps of one durable replicated command only for cluster, in one process; node and drive do not"

say "done on $WHO: $N_OK ok, $N_WARN warn, $N_FAIL failed, $N_IDLE idle, $N_SKIP skipped"
[ "$N_FAIL" -eq 0 ]
