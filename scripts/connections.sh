#!/bin/sh
# Runs a held-connection scale check using two processes of `zr-bench connections`:
# a server with the default 1 GiB memory budget and a holder that opens COUNT
# connections of KIND while keeping an active probe connection answered throughout.
#
#   scripts/connections.sh [<count> [<kind>]] [options]
#
# Positional arguments (both optional):
#   count   Connections to hold (default: NIGHTLY_CONNECTIONS_COUNT or 100000).
#   kind    Protocol kind (default: NIGHTLY_CONNECTIONS_KIND or plain):
#             plain | native | tls | http1 | http1-tls | ws | ws-tls |
#             mqtt | sub | sub-tls
#
# Options:
#   --count N               Connections to hold.
#   --kind KIND             Protocol kind.
#   --unshared-host NAME    Required for any count above 100000 to confirm this
#                           machine is not a shared build server.
#   --edges N               Server edge threads (default: 1).
#   --threads N             Holder worker threads (default: 4).
#   --exchange BYTES        Optional per-connection exchange size (default: 0).
#   --hold SECONDS          Idle hold duration after settle (default: 10).
#   --settle SECONDS        Settle pause before reading memory (default: 5).
#   --busy-seconds SECONDS  Active request window before and after hold (default: 5).
#   --probe-interval SECS   Background active probe cadence during open/hold (default: 1).
#   --idle-timeout SECONDS  Server idle timeout (default: 3600).
#   --stop-after SECONDS    Hard holder deadline (default: 600).
#   --start-mb MIB          Minimum available machine memory to start (default: 12288).
#   --floor-mb MIB          Abort floor for available machine memory (default: 8192).
#   --host ADDR             Loopback or local bind address when --addresses is omitted
#                           (default: 127.0.0.1).
#   --addresses LIST        Explicit comma-separated listener addresses.
#   -h, --help              Print this usage summary and exit 0.
#
# Environment:
#   CONNECTIONS_BIN         Path to a prebuilt zr-bench binary (default: build release).
#   CONNECTIONS_LOGS        Directory for per-run logs (default: target/connections).
#
# Exit status:
#   0  All connections stayed open, every probe/busy request succeeded, and the server
#      remained alive until shutdown.
#   1  The holder failed, a probe or busy request went unanswered, or the server exited early.
#   2  Bad arguments, refused count above 100000 without --unshared-host, low ulimit -n,
#      build error, or server failed to start.
set -eu

MAX_SHARED_COUNT=100000

usage() {
  sed -n '2,44p' "$0" | sed 's/^# \{0,1\}//'
}

die_usage() {
  echo "connections: $1" >&2
  exit 2
}

is_uint() {
  case "$1" in
    '' | *[!0-9]* | 0?* | ??????????*) return 1 ;;
    *) return 0 ;;
  esac
}

is_udec() {
  case "$1" in
    '' | *[!0-9.]* | *.*.* | .) return 1 ;;
    *) return 0 ;;
  esac
}

is_pos_dec() {
  awk -v v="$1" 'BEGIN { exit !(v + 0 > 0) }'
}

need_arg() {
  [ "$#" -ge 2 ] || die_usage "$1 requires a value"
  [ -n "$2" ] || die_usage "$1 requires a non-empty value"
}

root="$(cd "$(dirname "$0")/.." && pwd)"
count="${NIGHTLY_CONNECTIONS_COUNT:-100000}"
kind="${NIGHTLY_CONNECTIONS_KIND:-plain}"
unshared_host=""
edges=1
threads=4
exchange=0
hold=10
settle=5
busy_seconds=5
probe_interval=1
idle_timeout=3600
stop_after=600
start_mb="${CONNECTIONS_START_MB:-12288}"
floor_mb="${CONNECTIONS_FLOOR_MB:-8192}"
host="127.0.0.1"
addresses=""
pos=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    -h | --help)
      usage
      exit 0
      ;;
    --count)
      need_arg "$@"
      count="$2"
      shift 2
      ;;
    --kind)
      need_arg "$@"
      kind="$2"
      shift 2
      ;;
    --unshared-host)
      need_arg "$@"
      trimmed="$(printf '%s' "$2" | tr -d ' \t\r\n')"
      case "$trimmed" in
        '' | -*) die_usage "--unshared-host requires a host name, got '$2'" ;;
      esac
      unshared_host="$2"
      shift 2
      ;;
    --edges)
      need_arg "$@"
      edges="$2"
      shift 2
      ;;
    --threads)
      need_arg "$@"
      threads="$2"
      shift 2
      ;;
    --exchange)
      need_arg "$@"
      exchange="$2"
      shift 2
      ;;
    --hold)
      need_arg "$@"
      hold="$2"
      shift 2
      ;;
    --settle)
      need_arg "$@"
      settle="$2"
      shift 2
      ;;
    --busy-seconds)
      need_arg "$@"
      busy_seconds="$2"
      shift 2
      ;;
    --probe-interval)
      need_arg "$@"
      probe_interval="$2"
      shift 2
      ;;
    --idle-timeout)
      need_arg "$@"
      idle_timeout="$2"
      shift 2
      ;;
    --stop-after)
      need_arg "$@"
      stop_after="$2"
      shift 2
      ;;
    --start-mb)
      need_arg "$@"
      start_mb="$2"
      shift 2
      ;;
    --floor-mb)
      need_arg "$@"
      floor_mb="$2"
      shift 2
      ;;
    --host)
      need_arg "$@"
      host="$2"
      shift 2
      ;;
    --addresses)
      need_arg "$@"
      addresses="$2"
      shift 2
      ;;
    --*)
      die_usage "unknown option $1 (try --help)"
      ;;
    *)
      pos=$((pos + 1))
      if [ "$pos" -eq 1 ]; then
        count="$1"
      elif [ "$pos" -eq 2 ]; then
        kind="$1"
      else
        die_usage "unexpected argument $1 (try --help)"
      fi
      shift
      ;;
  esac
done

is_uint "$count" && [ "$count" -ge 1 ] || die_usage "count must be a positive integer: $count"
is_uint "$edges" && [ "$edges" -ge 1 ] || die_usage "edges must be a positive integer: $edges"
is_uint "$threads" && [ "$threads" -ge 1 ] || die_usage "threads must be a positive integer: $threads"
is_uint "$exchange" || die_usage "exchange must be a non-negative integer: $exchange"
is_uint "$start_mb" || die_usage "start-mb must be a non-negative integer: $start_mb"
is_uint "$floor_mb" || die_usage "floor-mb must be a non-negative integer: $floor_mb"
for pair in "hold:$hold" "settle:$settle" "busy-seconds:$busy_seconds" \
  "probe-interval:$probe_interval" "idle-timeout:$idle_timeout" "stop-after:$stop_after"; do
  name="${pair%%:*}"
  val="${pair#*:}"
  is_udec "$val" || die_usage "$name must be a non-negative number: $val"
done

case "$kind" in
  plain | native)
    bench_kind="native"
    use_tls="no"
    ;;
  tls)
    bench_kind="native"
    use_tls="yes"
    ;;
  http1)
    bench_kind="http1"
    use_tls="no"
    ;;
  http1-tls)
    bench_kind="http1"
    use_tls="yes"
    ;;
  ws)
    bench_kind="ws"
    use_tls="no"
    ;;
  ws-tls)
    bench_kind="ws"
    use_tls="yes"
    ;;
  mqtt)
    bench_kind="mqtt"
    use_tls="no"
    ;;
  sub)
    bench_kind="sub"
    use_tls="no"
    ;;
  sub-tls)
    bench_kind="sub"
    use_tls="yes"
    ;;
  *)
    die_usage "unknown kind '$kind'; expected plain, native, tls, http1, http1-tls, ws, ws-tls, mqtt, sub, or sub-tls"
    ;;
esac

if [ "$count" -gt "$MAX_SHARED_COUNT" ]; then
  trimmed="$(printf '%s' "$unshared_host" | tr -d ' \t\r\n')"
  case "$trimmed" in
    '' | -*)
      die_usage "refused count $count above $MAX_SHARED_COUNT: pass --unshared-host <name> to confirm this machine is not a shared build server"
      ;;
  esac
fi

# Ensure open-file descriptor headroom for the holder (two fds per connection
# until the exchange finishes) and the server (one fd per connection).
need_fds=$((count * 2 + 256))
cur_fds="$(ulimit -n 2> /dev/null || echo unknown)"
if is_uint "$cur_fds" && [ "$cur_fds" -lt "$need_fds" ]; then
  ulimit -n "$need_fds" 2> /dev/null || true
  cur_fds="$(ulimit -n 2> /dev/null || echo unknown)"
  if is_uint "$cur_fds" && [ "$cur_fds" -lt "$need_fds" ]; then
    die_usage "open-file limit ulimit -n is $cur_fds, need at least $need_fds for $count connections (raise hard/soft nofile limit first)"
  fi
fi

logs="${CONNECTIONS_LOGS:-$root/target/connections}"
mkdir -p "$logs"
work="$(mktemp -d "$logs/run.XXXXXX")"
keep=yes
server=""

stop_server() {
  if [ -n "$server" ] && kill -0 "$server" 2> /dev/null; then
    kill "$server" 2> /dev/null || true
    n=0
    while kill -0 "$server" 2> /dev/null && [ "$n" -lt 50 ]; do
      sleep 0.2
      n=$((n + 1))
    done
    if kill -0 "$server" 2> /dev/null; then
      kill -9 "$server" 2> /dev/null || true
    fi
    wait "$server" 2> /dev/null || true
  fi
  server=""
}

finish() {
  stop_server
  if [ "$keep" = no ]; then
    rm -rf "$work"
  else
    echo "connections: run logs kept in $work"
  fi
}

trap finish EXIT
trap 'exit 130' INT TERM HUP

bin="${CONNECTIONS_BIN:-}"
if [ -z "$bin" ]; then
  if ! (cd "$root" && cargo build --release --locked -p zero-rs-bench --bin zr-bench) \
    > "$work/build.log" 2>&1; then
    echo "connections: zr-bench failed to build; end of log:" >&2
    tail -n 30 "$work/build.log" >&2
    exit 2
  fi
  bin="$root/target/release/zr-bench"
fi
[ -x "$bin" ] || die_usage "zr-bench binary is not executable: $bin"

if [ -z "$addresses" ]; then
  # Keep each listener well below the 20,000 per-address holder cap and the
  # default Linux ephemeral port range (28,232 ports).
  addrs_needed=$(((count + 15999) / 16000))
  [ "$addrs_needed" -ge 1 ] || addrs_needed=1
  addresses="$host:0"
  i=1
  while [ "$i" -lt "$addrs_needed" ]; do
    addresses="$addresses,$host:0"
    i=$((i + 1))
  done
fi

# Size each edge's connection cap from its share of count plus skew headroom
# (and room for the busy and probe sockets), capped at count + 2 so small runs
# tolerate all sockets hashing to one edge while large multi-edge runs avoid
# over-allocating per-edge queues.
if [ "$edges" -le 1 ]; then
  per_edge_max=$((count + 2))
else
  share=$(((count + edges - 1) / edges))
  skew=$((share / 4 + 64))
  per_edge_max=$((share + skew))
  if [ "$per_edge_max" -gt $((count + 2)) ]; then
    per_edge_max=$((count + 2))
  fi
fi
server_stop="$(awk -v s="$stop_after" 'BEGIN { printf "%d", int(s) + 60 }')"
cert="$work/server.der"

if [ "$use_tls" = yes ]; then
  "$bin" connections \
    --listen "$addresses" \
    --kind "$bench_kind" \
    --edges "$edges" \
    --max-connections "$per_edge_max" \
    --idle-timeout "$idle_timeout" \
    --cert "$cert" \
    --stop-after "$server_stop" \
    > "$work/server.log" 2>&1 &
else
  "$bin" connections \
    --listen "$addresses" \
    --kind "$bench_kind" \
    --edges "$edges" \
    --max-connections "$per_edge_max" \
    --idle-timeout "$idle_timeout" \
    --stop-after "$server_stop" \
    > "$work/server.log" 2>&1 &
fi
server=$!

n=0
while :; do
  if grep -q '; stops after ' "$work/server.log" 2> /dev/null; then
    if [ "$use_tls" = no ] || [ -s "$cert" ]; then
      break
    fi
  fi
  if ! kill -0 "$server" 2> /dev/null || [ "$n" -ge 150 ]; then
    echo "connections: server failed to come up; output:" >&2
    cat "$work/server.log" >&2
    exit 2
  fi
  sleep 0.2
  n=$((n + 1))
done

bound="$(sed -n '/; stops after /{
  s/.* over plain TCP at //
  s/.* over TLS at //
  s/;.*//
  s/, */,/g
  p
  q
}' "$work/server.log")"
if [ -z "$bound" ]; then
  echo "connections: could not read bound addresses from server log:" >&2
  cat "$work/server.log" >&2
  exit 2
fi

set -- \
  --to "$bound" \
  --kind "$bench_kind" \
  --count "$count" \
  --threads "$threads" \
  --exchange "$exchange" \
  --server-pid "$server" \
  --settle "$settle" \
  --hold "$hold" \
  --busy 1 \
  --busy-seconds "$busy_seconds" \
  --probe-interval "$probe_interval" \
  --start-mb "$start_mb" \
  --floor-mb "$floor_mb" \
  --stop-after "$stop_after"
if [ "$use_tls" = yes ]; then
  set -- "$@" --cert "$cert"
fi

if [ -n "$unshared_host" ]; then
  echo "connections: running unshared-host rung $count ($kind) on host $unshared_host"
fi

holder_code=0
"$bin" connections "$@" > "$work/holder.log" 2>&1 || holder_code=$?

server_alive=yes
kill -0 "$server" 2> /dev/null || server_alive=no

cat "$work/holder.log"

status=0
reason=""
if [ "$server_alive" != yes ]; then
  status=1
  reason="server stopped before holder finished"
elif [ "$holder_code" -ne 0 ]; then
  status=1
  reason="holder exited with status $holder_code"
fi

if [ "$status" -eq 0 ] && is_pos_dec "$probe_interval"; then
  if ! grep -Eq '^probe: [1-9][0-9]* requests answered, 0 failed$' "$work/holder.log"; then
    status=1
    reason="active probe connection was not answered without failure"
  fi
fi

if [ "$status" -eq 0 ] && is_pos_dec "$busy_seconds"; then
  if ! grep -Eq "^busy, with ${count} held: 1 connections sent [1-9][0-9]* requests .*; 0 failed$" "$work/holder.log"; then
    status=1
    reason="active connection check with $count held failed"
  fi
fi

stop_server

if [ "$status" -ne 0 ]; then
  echo "connections: FAILED: $count $kind ($reason)"
  echo "connections: end of server log:"
  tail -n 20 "$work/server.log"
  exit 1
fi

fresh_rss_kb="$(sed -n 's/^fresh: server resident \([0-9][0-9]*\) kB.*/\1/p' "$work/holder.log" | head -n 1)"
fresh_per_conn="$(sed -n 's/^bytes a connection, fresh: \([^ ]*\) resident.*/\1/p' "$work/holder.log" | head -n 1)"
probe_answered="$(sed -n 's/^probe: \([0-9][0-9]*\) requests answered, 0 failed$/\1/p' "$work/holder.log" | head -n 1)"

echo "connections: ok, ${count} ${kind} held (default 1 GiB budget), server resident ${fresh_rss_kb:-n/a} kB (${fresh_per_conn:-n/a} B/conn fresh), probe ${probe_answered:-0} answered (0 failed)"
keep=no
exit 0
