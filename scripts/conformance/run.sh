#!/bin/sh
# Runs the protocol conformance scripts against the sample server, with tools from outside the
# project.
#
#   scripts/conformance/run.sh [<protocol>...]
#   scripts/conformance/run.sh selftest
#       Builds zr-ledger in release, starts it on loopback ports that are free, waits for its
#       listeners, runs the script of each protocol named (all of them by default, in the order
#       of PROTOCOLS below), stops the server, and prints one line for each protocol:
#
#         conformance: <protocol>: passed <n>, failed <n>, tool <name> <version>
#         conformance: <protocol>: skipped: <tool> missing
#
#       A case that failed is printed after its protocol's line. The result of each protocol is
#       also written to scripts/conformance/results/<protocol>.txt (date, commit, tool and
#       version, counts, and each case that failed), and the files are printed at the end, so a
#       log of a run holds them. Nothing here commits them. The files of the run (the server's
#       output, each tool's report, each script's standard error) are kept in a folder of
#       CONFORMANCE_LOGS that is printed, and removed only when everything passed. Exit status: 0 if no case failed
#       in any protocol, else 1; 2 if the server could not be built or started.
#
# `selftest` tries the readers of the tools' output on the hand-written files in samples/ and starts
# no server (selftest.sh).
#
# The tools are not part of this repository and are never installed by it: a script finds its tool
# with `command -v` and prints the skipped line if it is not there. A tool that is there and
# fails a case makes the run fail. The scripts, what each runs and which tools they need:
#
#   http1.sh       curl --http1.1 plus Python http.client / raw socket RFC 9112 checks
#   http2.sh       h2spec (2.6.0 is the version of the run recorded in the decisions)
#   http3.sh       independent HTTP/3 clients: curl built with HTTP/3, aioquic, quiche-client
#   websocket.sh   the Autobahn test suite (wstest) in its fuzzingclient mode, against the echo endpoint
#                  that the sample server opens under --ws-echo
#   mqtt.sh        the MQTT interoperability tests of Eclipse Paho (paho.mqtt.testing)
#   smtp.sh        python3 and its smtplib, against the plain and SMTPS listeners (which refuse mail) and the
#                  listener that takes mail, which the sample server opens under --mail-accept
#   jmap.sh        curl and Python urllib.request/http.client RFC 8620 checks against /jmap/* and /.well-known/jmap
#
# What sets a run:
#   CONFORMANCE_LEDGER         a built zr-ledger to use instead of building one (default: build it)
#   CONFORMANCE_SERVER_SECONDS how long the server lives at most, as its --seconds (default 7200); it
#                              is stopped as soon as the scripts are done, and ends by itself if
#                              this script is killed
#   CONFORMANCE_TOOL_SECONDS   the limit of one run of a tool, in seconds (default 900)
#   CONFORMANCE_REQUIRE        makes a missing tool a failure: `all`, or the protocols' names, separated
#                              by spaces or commas. For a machine where every tool is installed, so that
#                              a tool that goes away turns the run red instead of a quiet "skipped". The
#                              nightly step sets it to all by default.
#   CONFORMANCE_LOGS           where each run keeps its files: the output of the server, of every tool,
#                              its reports and each script's standard error (default target/conformance)
#   CONFORMANCE_COMMIT         the commit named in the results (default: that of the clone)
#   CONFORMANCE_RESULTS        where the results go (default: scripts/conformance/results)
set -u
if [ -n "${HOME:-}" ] && [ -d "$HOME/.local/bin" ]; then
  case ":$PATH:" in
    *":$HOME/.local/bin:"*) ;;
    *) PATH="$PATH:$HOME/.local/bin"; export PATH ;;
  esac
fi
root="$(cd "$(dirname "$0")/../.." && pwd)"
here="$root/scripts/conformance"
PROTOCOLS="http1 http2 http3 websocket mqtt smtp jmap"
host=127.0.0.1

if [ "${1:-}" = selftest ]; then
  exec sh "$here/selftest.sh"
fi
if [ "$#" -eq 0 ]; then
  set -- $PROTOCOLS
fi
for p in "$@"; do
  case " $PROTOCOLS " in
    *" $p "*) ;;
    *)
      echo "conformance: no protocol named $p; the protocols are: $PROTOCOLS" >&2
      exit 2
      ;;
  esac
done

# raise_open_files: on Linux, raise the soft open-files limit to at least 524288 when the hard
# limit allows it, so the sample server can start with its default connection limit without
# lowering a higher soft limit.
raise_open_files() {
  [ "$(uname -s 2> /dev/null || true)" = Linux ] || return 0
  _fd_want=524288
  _fd_soft="$(ulimit -S -n 2> /dev/null || true)"
  _fd_hard="$(ulimit -H -n 2> /dev/null || true)"
  case "$_fd_soft" in
    unlimited | '' | *[!0-9]*) return 0 ;;
  esac
  if [ "${#_fd_soft}" -gt 9 ] || [ "$_fd_soft" -ge "$_fd_want" ]; then
    return 0
  fi
  _fd_target="$_fd_want"
  case "$_fd_hard" in
    unlimited) ;;
    '' | *[!0-9]*) return 0 ;;
    *)
      if [ "${#_fd_hard}" -le 9 ]; then
        if [ "$_fd_hard" -le "$_fd_soft" ]; then
          return 0
        fi
        if [ "$_fd_hard" -lt "$_fd_target" ]; then
          _fd_target="$_fd_hard"
        fi
      fi
      ;;
  esac
  ulimit -S -n "$_fd_target" 2> /dev/null || true
}
raise_open_files

logs="${CONFORMANCE_LOGS:-$root/target/conformance}"
mkdir -p "$logs"
work="$(mktemp -d "$logs/run.XXXXXX")"
keep=yes
server=""
stop_server() {
  if [ -n "$server" ] && kill -0 "$server" 2> /dev/null; then
    kill "$server" 2> /dev/null
    n=0
    while kill -0 "$server" 2> /dev/null && [ "$n" -lt 50 ]; do
      sleep 0.2
      n=$((n + 1))
    done
    if kill -0 "$server" 2> /dev/null; then
      kill -9 "$server" 2> /dev/null
    fi
    wait "$server" 2> /dev/null
  fi
  server=""
}
finish() {
  stop_server
  if [ "$keep" = no ]; then
    rm -rf "$work"
  else
    echo "conformance: the files of this run (server output, tool reports, each script's standard error) are in $work"
  fi
}
trap finish EXIT
trap 'exit 130' INT TERM HUP

ledger="${CONFORMANCE_LEDGER:-}"
if [ -z "$ledger" ]; then
  if ! (cd "$root" && cargo build --release --locked -p zero-rs-bench --bin zr-ledger) \
    > "$work/build.log" 2>&1; then
    echo "conformance: the sample server did not build; the end of its log:" >&2
    tail -n 30 "$work/build.log" >&2
    exit 2
  fi
  ledger="$root/target/release/zr-ledger"
fi

# Seven ports of this machine that are free: the TCP and UDP side of the HTTPS one together. With
# python3 they are asked of the system; without it they are counted up from a number taken from
# the process id.
if command -v python3 > /dev/null 2>&1; then
  ports="$(python3 -I -c '
import socket
held, ports = [], []
while len(ports) < 7:
    tcp = socket.socket(); tcp.bind(("127.0.0.1", 0)); port = tcp.getsockname()[1]
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        udp.bind(("127.0.0.1", port))
    except OSError:
        tcp.close(); udp.close(); continue
    held += [tcp, udp]; ports.append(port)
print(*ports)')"
else
  base=$((20000 + $$ % 20000))
  ports="$base $((base + 1)) $((base + 2)) $((base + 3)) $((base + 4)) $((base + 5)) $((base + 6))"
fi
set -- $ports "$@"
http_port=$1
https_port=$2
mqtt_port=$3
smtp_port=$4
smtps_port=$5
mail_port=$6
mail_http_port=$7
shift 7

"$ledger" --http "$host:$http_port" --https "$host:$https_port" --h3 "$host:$https_port" \
  --mqtt "$host:$mqtt_port" --smtp "$host:$smtp_port" --smtps "$host:$smtps_port" \
  --ws-echo /echo --mail-accept "$host:$mail_port" --mail-http "$host:$mail_http_port" \
  --seconds "${CONFORMANCE_SERVER_SECONDS:-7200}" > "$work/server.log" 2>&1 &
server=$!
n=0
until [ "$(grep -c " on $host:" "$work/server.log")" -ge 8 ]; do
  if ! kill -0 "$server" 2> /dev/null || [ "$n" -ge 120 ]; then
    echo "conformance: the sample server did not come up; its output:" >&2
    cat "$work/server.log" >&2
    exit 2
  fi
  sleep 0.5
  n=$((n + 1))
done

export CONF_HOST="$host" CONF_HTTP_PORT="$http_port" CONF_HTTPS_PORT="$https_port"
export CONF_MQTT_PORT="$mqtt_port" CONF_SMTP_PORT="$smtp_port" CONF_SMTPS_PORT="$smtps_port"
export CONF_MAIL_PORT="$mail_port" CONF_MAIL_HTTP_PORT="$mail_http_port"
export CONF_WORK="$work"
export CONFORMANCE_RESULTS="${CONFORMANCE_RESULTS:-$here/results}"
mkdir -p "$CONFORMANCE_RESULTS"
CONFORMANCE_COMMIT="${CONFORMANCE_COMMIT:-$(git -C "$root" rev-parse --short HEAD 2> /dev/null || echo unknown)}"
export CONFORMANCE_COMMIT

status=0
for p in "$@"; do
  sh "$here/$p.sh" > "$work/run-$p.stdout" 2> "$work/run-$p.stderr"
  code=$?
  cat "$work/run-$p.stdout"
  if ! grep -q "^conformance: $p: " "$work/run-$p.stdout"; then
    echo "conformance: $p: failed: its script printed no line of its own (exit $code); the end of what it said: $(tail -n 5 "$work/run-$p.stderr" | tr '\n' ' ')"
    status=1
  fi
  [ "$code" -eq 0 ] || status=1
done

# A server that died under a tool fails the run, whatever the scripts said.
if ! kill -0 "$server" 2> /dev/null; then
  echo "conformance: the sample server is no longer running; the end of its output:"
  tail -n 20 "$work/server.log"
  status=1
fi

stop_server
for p in "$@"; do
  if [ -f "$CONFORMANCE_RESULTS/$p.txt" ]; then
    echo "--- $CONFORMANCE_RESULTS/$p.txt"
    cat "$CONFORMANCE_RESULTS/$p.txt"
  fi
done
[ "$status" -ne 0 ] || keep=no
exit "$status"
