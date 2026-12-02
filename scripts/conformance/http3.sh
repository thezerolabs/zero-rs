#!/bin/sh
# HTTP/3 and QUIC: independent clients against the HTTP/3 listener of the sample server, which is
# UDP on CONF_HTTPS_PORT. Every test in the repository drives the server with a client by the
# same author, so a reading of an RFC that both sides share cannot show; this script is what
# shows it. At least two clients that are not ours are wanted. The ones this script knows:
#
#   curl         built with HTTP/3 (`curl --version` lists HTTP3 among its features):
#                curl --http3-only
#   aioquic      the Python module and its example client, http3_client.py: the module must
#                import under python3, and CONFORMANCE_AIOQUIC_CLIENT names the file
#   quiche       quiche-client, from the quiche project's apps
#
# Each client that is there runs the same three requests over QUIC and HTTP/3 (RFC 9000, 9114):
# a GET of /healthz, which answers `ok`; a POST of a command to a key of this run; and a GET of the
# query that shows the command was applied. A client that is there and does not get the answer
# fails a case; a client that is not there is not run. With none the script is skipped. With
# one, it runs that one and says in its result that the specification asks for two.
. "$(dirname "$0")/lib.sh"
conf_begin http3
host="${CONF_HOST:-127.0.0.1}"
port="$CONF_HTTPS_PORT"
key="conformance-$$"
ran=""
versions=""

# check <client> <body of /healthz> <answered, or nothing> <body of the query>: records the three
# requests of one client.
check() {
  client="$1"
  case "$2" in
    *ok*) conf_case pass "$client: GET /healthz answers ok" ;;
    *) conf_case fail "$client: GET /healthz answers ok" "got: $(echo "$2" | head -c 200)" ;;
  esac
  if [ -n "$3" ]; then
    conf_case pass "$client: POST /c/deposit is answered"
  else
    conf_case fail "$client: POST /c/deposit is answered" "no answer"
  fi
  case "$4" in
    *5*) conf_case pass "$client: GET /q/balance shows the command applied" ;;
    *) conf_case fail "$client: GET /q/balance shows the command applied" "got: $(echo "$4" | head -c 200)" ;;
  esac
}

# --- curl
if command -v curl > /dev/null 2>&1 && curl --version 2> /dev/null | grep -q 'HTTP3'; then
  v="$(curl --version | head -n 1 | awk '{ print $2 }')"
  ran="$ran curl"
  versions="$versions curl $v"
  c() { conf_run curl -sk --http3-only --connect-timeout 10 \
    --resolve "localhost:$port:$host" "$@"; }
  base="https://localhost:$port"
  a="$(c -w ' http%{http_version}' "$base/healthz" 2> /dev/null)"
  b="$(c -X POST -d 5 -o /dev/null -w 'status %{http_code}' "$base/c/deposit?key=$key" 2> /dev/null)"
  d="$(c "$base/q/balance?key=$key" 2> /dev/null)"
  case "$a" in
    *" http3") ;;
    *) conf_case fail "curl: the response came over HTTP/3" "got: $a" ;;
  esac
  case "$b" in
    "status 200") b=answered ;;
    *) b="" ;;
  esac
  check curl "$a" "$b" "$d"
fi

# --- aioquic
if command -v python3 > /dev/null 2>&1 && [ -n "${CONFORMANCE_AIOQUIC_CLIENT:-}" ] &&
  [ -f "$CONFORMANCE_AIOQUIC_CLIENT" ] && python3 -I -c 'import aioquic' > /dev/null 2>&1; then
  v="$(python3 -I -c 'import importlib.metadata as m; print(m.version("aioquic"))' 2> /dev/null)"
  ran="$ran aioquic"
  versions="$versions aioquic ${v:-unknown}"
  base="https://localhost:$port"
  q() { conf_run python3 "$CONFORMANCE_AIOQUIC_CLIENT" --insecure "$@"; }
  a="$(q "$base/healthz" 2> /dev/null)"
  if q --data 5 "$base/c/deposit?key=$key" > /dev/null 2>&1; then b=answered; else b=""; fi
  d="$(q "$base/q/balance?key=$key" 2> /dev/null)"
  check aioquic "$a" "$b" "$d"
fi

# --- quiche
if command -v quiche-client > /dev/null 2>&1; then
  v="$(quiche-client --version 2> /dev/null | head -n 1 | awk '{ print $NF }')"
  ran="$ran quiche"
  versions="$versions quiche-client ${v:-unknown}"
  base="https://localhost:$port"
  q() { conf_run quiche-client --no-verify --connect-to "$host:$port" "$@"; }
  a="$(q "$base/healthz" 2> /dev/null)"
  if q --method POST --body 5 "$base/c/deposit?key=$key" > /dev/null 2>&1; then b=answered; else b=""; fi
  d="$(q "$base/q/balance?key=$key" 2> /dev/null)"
  check quiche "$a" "$b" "$d"
fi

[ -n "$ran" ] || conf_skip "an HTTP/3 client (curl built with HTTP/3, aioquic's http3_client.py, or quiche-client)"
set -- $ran
if [ "$#" -lt 2 ]; then
  conf_end "$(echo $versions)" "only one independent client was available; at least two are wanted"
fi
conf_end "$(echo $versions)"
