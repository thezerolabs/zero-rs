#!/bin/sh
# HTTP/3 and QUIC: independent clients against the HTTP/3 listener of the sample server, which is
# UDP on CONF_HTTPS_PORT. Every test in the repository drives the server with a client by the
# same author, so a reading of an RFC that both sides share cannot show; this script is what
# shows it. At least two clients that are not ours are wanted. The ones this script knows:
#
#   curl         built with HTTP/3 (`curl --version` lists HTTP3 among its features):
#                curl --http3-only
#   aioquic      the Python module and its example client, http3_client.py: the module must
#                import under CONFORMANCE_AIOQUIC_PYTHON (default python3), and
#                CONFORMANCE_AIOQUIC_CLIENT names the file
#   quiche       quiche-client, from the quiche project's apps
#
# Each client that is there runs the same three requests over QUIC and HTTP/3 (RFC 9000, 9114), each with
# a key of its own, since deposits add up:
#   GET /healthz               status 200, a JSON body that begins {"status":"ok"
#   POST /c/deposit?key=<k>    status 200, the body of the reply is the balance after the deposit: 5
#   GET /q/balance?key=<k>     status 200, the body is the balance: 5
# The bodies are compared exactly and the status is checked where the client shows it. A client that is
# there and does not get the answer fails a case. With no client the script is skipped. With one it runs
# that one and says so in its line: `(one client of two)`, the specification asking for two.
#
# All three clients are given 127.0.0.1, the address the server listens on: `localhost` may resolve
# to ::1 first. The certificate is self-signed and is not checked. Command lines for curl, aioquic
# (http3_client.py 1.9.3), and quiche-client are verified against the sample server.
. "$(dirname "$0")/lib.sh"
conf_begin http3
host="${CONF_HOST:-127.0.0.1}"
port="$CONF_HTTPS_PORT"
ran=""
versions=""
w="$conf_work/h3"
mkdir -p "$w"

# check <client> <label> <status, or nothing if the client does not show it> <body> <wanted body>
# <exact: yes, or begins>: records one request of one client.
check() {
  client="$1"
  what="$2"
  status="$3"
  body="$4"
  wanted="$5"
  mode="$6"
  if [ -n "$status" ] && [ "$status" != 200 ]; then
    conf_case fail "$client: $what" "status $status, wanted 200; body: $(echo "$body" | head -c 200)"
    return
  fi
  if [ "$mode" = begins ]; then
    case "$body" in
      "$wanted"*) conf_case pass "$client: $what" ;;
      *) conf_case fail "$client: $what" "body: $(echo "$body" | head -c 200)" ;;
    esac
  elif [ "$body" = "$wanted" ]; then
    conf_case pass "$client: $what"
  else
    conf_case fail "$client: $what" "body: $(echo "$body" | head -c 200), wanted $wanted"
  fi
}

# --- curl
if command -v curl > /dev/null 2>&1 && conf_probe curl --version | grep -q 'HTTP3'; then
  v="$(conf_probe curl --version | head -n 1 | awk '{ print $2 }')"
  ran="$ran curl"
  versions="$versions curl $v"
  key="conformance-curl-$$"
  base="https://$host:$port"
  # curl prints the status and the HTTP version after the body, in a file of their own.
  c() { conf_run curl -sk --http3-only --connect-timeout 10 -o "$w/curl.body" -w '%{http_code} %{http_version}' "$@" > "$w/curl.meta" 2> /dev/null; }
  for step in healthz command query; do
    case "$step" in
      healthz) c "$base/healthz" ;;
      command) c -X POST -d 5 "$base/c/deposit?key=$key" ;;
      query) c "$base/q/balance?key=$key" ;;
    esac
    status="$(awk '{ print $1 }' "$w/curl.meta")"
    version="$(awk '{ print $2 }' "$w/curl.meta")"
    body="$(cat "$w/curl.body" 2> /dev/null)"
    [ "$version" = 3 ] || conf_case fail "curl: $step came over HTTP/3" "http version '$version', status '$status'"
    case "$step" in
      healthz) check curl "GET /healthz" "$status" "$body" '{"status":"ok"' begins ;;
      command) check curl "POST /c/deposit answers the balance" "$status" "$body" 5 exact ;;
      query) check curl "GET /q/balance shows the command applied" "$status" "$body" 5 exact ;;
    esac
  done
fi

# --- aioquic
# Verified with aioquic 1.9.3's examples/http3_client.py: `--insecure --include --output-dir <dir>`
# writes each response into `<dir>/<basename of path>`, headers first, a blank line, then the body;
# `--data` sends a POST request. Set CONFORMANCE_AIOQUIC_PYTHON when aioquic lives in a dedicated
# Python environment or wrapper rather than the default python3 on PATH.
aioquic_py="${CONFORMANCE_AIOQUIC_PYTHON:-python3}"
if command -v "$aioquic_py" > /dev/null 2>&1 && [ -n "${CONFORMANCE_AIOQUIC_CLIENT:-}" ] &&
  [ -f "$CONFORMANCE_AIOQUIC_CLIENT" ] && "$aioquic_py" -I -c 'import aioquic' > /dev/null 2>&1; then
  v="$("$aioquic_py" -I -c 'import importlib.metadata as m; print(m.version("aioquic"))' 2> /dev/null)"
  ran="$ran aioquic"
  versions="$versions aioquic ${v:-unknown}"
  key="conformance-aioquic-$$"
  base="https://$host:$port"
  q() {
    rm -rf "$w/aioquic-dir"
    mkdir -p "$w/aioquic-dir"
    : > "$w/aioquic.out"
    conf_run "$aioquic_py" "$CONFORMANCE_AIOQUIC_CLIENT" --insecure --include --output-dir "$w/aioquic-dir" "$@" > "$w/aioquic.stdout" 2> "$w/aioquic.err"
    # The file is named after the path: the last argument is the URL.
    for url in "$@"; do :; done
    file="$w/aioquic-dir/$(basename "${url%%\?*}")"
    [ -f "$file" ] && cat "$file" > "$w/aioquic.out"
    return 0
  }
  for step in healthz command query; do
    case "$step" in
      healthz) q "$base/healthz" ;;
      command) q --data 5 "$base/c/deposit?key=$key" ;;
      query) q "$base/q/balance?key=$key" ;;
    esac
    status="$(grep -m 1 -iE 'status|^HTTP/3' "$w/aioquic.out" | grep -oE '[0-9]{3}' | head -n 1)"
    body="$(tr -d '\r' < "$w/aioquic.out" | awk 'seen { print } /^$/ { seen = 1 }')"
    if [ -z "$status" ]; then
      conf_case fail "aioquic: $step" "could not read the tool's output: no status in what it printed"
      continue
    fi
    case "$step" in
      healthz) check aioquic "GET /healthz" "$status" "$body" '{"status":"ok"' begins ;;
      command) check aioquic "POST /c/deposit answers the balance" "$status" "$body" 5 exact ;;
      query) check aioquic "GET /q/balance shows the command applied" "$status" "$body" 5 exact ;;
    esac
  done
fi

# --- quiche
# Verified: quiche-client takes the URL and `--no-verify` for a self-signed certificate;
# `--method POST` and `--body <file>` send a POST whose body is read from the file. With
# `--dump-json` it prints, on standard output, the header fields of the request and of the response,
# one `"name"` line and one `"value"` line each, and the response body on one line as a list of byte
# values: `"body": [53]`. It has no `--version` flag, so the version stays unknown.
# A body file that quiche-client cannot read is left out without a word: the POST then goes with no
# body and no content-length, and the server rightly refuses it. The request's own fields, which
# carry a content-length only when a body is sent, are checked so that this shows as what it is.
# The client may run in a container that sees no more of this machine than /tmp, so the body file
# goes there. Note: when curl is also built with quiche, pair with aioquic for a second independent
# QUIC implementation.
if command -v quiche-client > /dev/null 2>&1; then
  v="$(conf_probe quiche-client --version | head -n 1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n 1)"
  ran="$ran quiche"
  versions="$versions quiche-client ${v:-unknown}"
  key="conformance-quiche-$$"
  base="https://$host:$port"
  quiche_tmp="$(mktemp -d /tmp/conformance-h3.XXXXXX)"
  trap 'rm -rf "$quiche_tmp"' EXIT
  printf '5' > "$quiche_tmp/five"
  q() { conf_run quiche-client --no-verify --dump-json "$@" > "$w/quiche.out" 2> "$w/quiche.err"; }
  # quiche_field <request|response> <field name>: the value of that field in what the client printed.
  quiche_field() {
    awk -v section="\"$1\"" -v name="\"$2\"" '
      index($0, "\"request\"") { on = (section == "\"request\""); want = 0 }
      index($0, "\"response\"") { on = (section == "\"response\""); want = 0 }
      on && want && /"value"/ { sub(/^[^:]*: *"/, ""); sub(/".*$/, ""); print; exit }
      on && /"name"/ { want = index($0, name) > 0 }
    ' "$w/quiche.out"
  }
  # quiche_body: the response body, from its list of byte values.
  quiche_body() {
    LC_ALL=C awk '/"body": *\[/ {
      sub(/^[^[]*\[/, ""); sub(/\].*$/, "")
      n = split($0, b, /, */)
      for (i = 1; i <= n; i++) if (b[i] != "") printf "%c", b[i] + 0
      exit
    }' "$w/quiche.out"
  }
  for step in healthz command query; do
    case "$step" in
      healthz) q "$base/healthz" ;;
      command) q --method POST --body "$quiche_tmp/five" "$base/c/deposit?key=$key" ;;
      query) q "$base/q/balance?key=$key" ;;
    esac
    status="$(quiche_field response :status)"
    body="$(quiche_body)"
    if [ -z "$status" ]; then
      conf_case fail "quiche: $step" "could not read the tool's output: no status in what it printed"
      continue
    fi
    if [ "$step" = command ]; then
      sent="$(quiche_field request content-length)"
      [ "$sent" = 1 ] || conf_case fail "quiche: POST /c/deposit sent its body" \
        "the request's content-length is '$sent', wanted 1: the client did not send the body file"
    fi
    case "$step" in
      healthz) check quiche "GET /healthz" "$status" "$body" '{"status":"ok"' begins ;;
      command) check quiche "POST /c/deposit answers the balance" "$status" "$body" 5 exact ;;
      query) check quiche "GET /q/balance shows the command applied" "$status" "$body" 5 exact ;;
    esac
  done
fi

[ -n "$ran" ] || conf_skip "an HTTP/3 client (curl built with HTTP/3, aioquic's http3_client.py, or quiche-client)"
set -- $ran
if [ "$#" -lt 2 ]; then
  conf_end "$(echo $versions) (one client of two)" "only one independent client was available; at least two are wanted"
fi
conf_end "$(echo $versions)"
