#!/bin/sh
# End-to-end interoperability suite: runs genuine third-party clients (OpenSSL, curl, quiche-client,
# aioquic, Node built-in http2/WebSocket/fetch, Python stdlib http.client/urllib/smtplib/socket/ssl,
# and Eclipse Paho when present) against one live zr-ledger instance across all 10 protocol surfaces:
#
#   tls http1 http2 http3 websocket sse mqtt jmap smtp native
#
# Usage:
#   scripts/interop.sh [<protocol>...]
#
# Never skips: if a required outside client is missing, or if 0 cases pass for any selected
# protocol, that protocol fails and the script exits 1.
#
# Environment:
#   INTEROP_LEDGER              prebuilt zr-ledger binary (default: cargo build --locked debug bin)
#   CONFORMANCE_AIOQUIC_PYTHON  python executable/wrapper with aioquic importable
#   CONFORMANCE_PAHO_TESTING    path to paho.mqtt.testing checkout (optional extra for mqtt)
set -u

root="$(cd "$(dirname "$0")/.." && pwd)"
conformance_dir="$root/scripts/conformance"
ALL_PROTOCOLS="tls http1 http2 http3 websocket sse mqtt jmap smtp native"

if [ "$#" -eq 0 ]; then
  set -- $ALL_PROTOCOLS
fi
for p in "$@"; do
  case " $ALL_PROTOCOLS " in
    *" $p "*) ;;
    *)
      echo "interop: no protocol named $p; the protocols are: $ALL_PROTOCOLS" >&2
      exit 2
      ;;
  esac
done

# Portable timeout wrapper: uses GNU timeout, gtimeout, or Python subprocess.run timeout.
run_to() {
  _rt_secs="$1"
  shift
  if command -v timeout > /dev/null 2>&1; then
    timeout -k 5 "$_rt_secs" "$@"
  elif command -v gtimeout > /dev/null 2>&1; then
    gtimeout -k 5 "$_rt_secs" "$@"
  elif command -v python3 > /dev/null 2>&1; then
    python3 -I -c '
import subprocess, sys
secs = float(sys.argv[1])
cmd = sys.argv[2:]
try:
    rc = subprocess.run(cmd, timeout=secs).returncode
except subprocess.TimeoutExpired:
    rc = 124
sys.exit(rc if rc >= 0 else 128 - rc)
' "$_rt_secs" "$@"
  else
    "$@"
  fi
}

# Build search helper across PATH and standard local/Homebrew install directories.
find_tool() {
  _ft_name="$1"
  if command -v "$_ft_name" > /dev/null 2>&1; then
    command -v "$_ft_name"
    return 0
  fi
  for _ft_dir in \
    "$HOME/.local/bin" \
    "$HOME/.local/conformance/bin" \
    /opt/homebrew/opt/curl/bin \
    /usr/local/opt/curl/bin; do
    if [ -x "$_ft_dir/$_ft_name" ]; then
      printf '%s\n' "$_ft_dir/$_ft_name"
      return 0
    fi
  done
  return 1
}

find_curl_base() {
  for _fc_cand in \
    "$HOME/.local/conformance/bin/curl" \
    /opt/homebrew/opt/curl/bin/curl \
    /usr/local/opt/curl/bin/curl \
    "$(command -v curl 2> /dev/null || true)"; do
    if [ -n "$_fc_cand" ] && [ -x "$_fc_cand" ]; then
      printf '%s\n' "$_fc_cand"
      return 0
    fi
  done
  return 1
}

find_curl_h3() {
  for _fh_cand in \
    "$HOME/.local/conformance/bin/curl" \
    /opt/homebrew/opt/curl/bin/curl \
    /usr/local/opt/curl/bin/curl \
    "$(command -v curl 2> /dev/null || true)"; do
    [ -n "$_fh_cand" ] && [ -x "$_fh_cand" ] || continue
    if run_to 15 "$_fh_cand" --version 2> /dev/null | grep -q 'HTTP3'; then
      printf '%s\n' "$_fh_cand"
      return 0
    fi
  done
  return 1
}

find_aioquic() {
  for _fa_cand in \
    "${CONFORMANCE_AIOQUIC_PYTHON:-}" \
    "$HOME/.local/conformance/bin/aioquic-python" \
    "$(command -v python3 2> /dev/null || true)"; do
    [ -n "$_fa_cand" ] && [ -x "$_fa_cand" ] || continue
    if run_to 15 "$_fa_cand" -I -c 'import aioquic' > /dev/null 2>&1; then
      printf '%s\n' "$_fa_cand"
      return 0
    fi
  done
  return 1
}

find_paho() {
  for _fp_cand in \
    "${CONFORMANCE_PAHO_TESTING:-}" \
    "$HOME/.local/conformance/paho.mqtt.testing"; do
    if [ -n "$_fp_cand" ] && [ -f "$_fp_cand/interoperability/client_test.py" ]; then
      printf '%s\n' "$_fp_cand"
      return 0
    fi
  done
  return 1
}

OPENSSL="$(find_tool openssl || true)"
PYTHON="$(find_tool python3 || true)"
NODE="$(find_tool node || true)"
CURL_BASE="$(find_curl_base || true)"
CURL_H3="$(find_curl_h3 || true)"
QUICHE="$(find_tool quiche-client || true)"
AIOQUIC_PY="$(find_aioquic || true)"
PAHO_DIR="$(find_paho || true)"

tmp="$(mktemp -d /tmp/interop-$$.XXXXXX)"
server=""
stop_server() {
  if [ -n "$server" ] && kill -0 "$server" 2> /dev/null; then
    kill "$server" 2> /dev/null || true
    _ss_n=0
    while kill -0 "$server" 2> /dev/null && [ "$_ss_n" -lt 25 ]; do
      sleep 0.2
      _ss_n=$((_ss_n + 1))
    done
    if kill -0 "$server" 2> /dev/null; then
      kill -9 "$server" 2> /dev/null || true
    fi
    wait "$server" 2> /dev/null || true
  fi
  server=""
}
cleanup() {
  stop_server
  rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

# Case recording state per protocol.
p_name=""
p_cases="$tmp/cases"
p_begin() {
  p_name="$1"
  : > "$p_cases"
}
p_pass() {
  printf 'pass|%s|\n' "$1" >> "$p_cases"
}
p_fail() {
  _pf_detail="$(printf '%s' "${2:-}" | tr '\r\n|' '  /')"
  printf 'fail|%s|%s\n' "$1" "$_pf_detail" >> "$p_cases"
}
p_append() {
  cat "$1" >> "$p_cases"
}
p_end() {
  _pe_clients="$1"
  _pe_passed="$(awk -F '|' '$1 == "pass" { n++ } END { print n + 0 }' "$p_cases")"
  if [ "$_pe_passed" -eq 0 ]; then
    p_fail "no case passed" "0 passed cases recorded"
  fi
  _pe_failed="$(awk -F '|' '$1 == "fail" { n++ } END { print n + 0 }' "$p_cases")"
  echo "interop: $p_name: passed $_pe_passed, failed $_pe_failed, client $_pe_clients"
  awk -F '|' -v proto="$p_name" '$1 == "fail" {
    detail = $3; for (i = 4; i <= NF; i++) detail = detail "|" $i
    printf "interop: %s: failed case: %s%s\n", proto, $2, (detail == "" ? "" : " (" detail ")")
  }' "$p_cases"
  [ "$_pe_failed" -eq 0 ] || overall=1
}

# Build zr-ledger unless INTEROP_LEDGER is provided.
ledger="${INTEROP_LEDGER:-}"
if [ -z "$ledger" ]; then
  if ! (cd "$root" && cargo build --locked -p zero-rs-bench --bin zr-ledger) > "$tmp/build.log" 2>&1; then
    echo "interop: zr-ledger failed to build:" >&2
    tail -n 30 "$tmp/build.log" >&2
    exit 2
  fi
  ledger="${CARGO_TARGET_DIR:-$root/target}/debug/zr-ledger"
fi
if [ ! -x "$ledger" ]; then
  echo "interop: ledger binary is not executable: $ledger" >&2
  exit 2
fi

# Raise soft open-file limit on Linux when allowed.
if [ "$(uname -s 2> /dev/null || true)" = Linux ]; then
  _fd_soft="$(ulimit -S -n 2> /dev/null || true)"
  _fd_hard="$(ulimit -H -n 2> /dev/null || true)"
  case "$_fd_soft" in
    '' | unlimited | *[!0-9]*) ;;
    *)
      if [ "${#_fd_soft}" -le 9 ] && [ "$_fd_soft" -lt 524288 ]; then
        _fd_t=524288
        case "$_fd_hard" in
          unlimited) ;;
          '' | *[!0-9]*) _fd_t="$_fd_soft" ;;
          *) [ "${#_fd_hard}" -le 9 ] && [ "$_fd_hard" -lt "$_fd_t" ] && _fd_t="$_fd_hard" ;;
        esac
        [ "$_fd_t" -gt "$_fd_soft" ] && ulimit -S -n "$_fd_t" 2> /dev/null || true
      fi
      ;;
  esac
fi

host=127.0.0.1
"$ledger" \
  --http "$host:0" \
  --https "$host:0" \
  --h3 "$host:0" \
  --native "$host:0" \
  --mqtt "$host:0" \
  --smtp "$host:0" \
  --smtps "$host:0" \
  --ws-echo /echo \
  --mail-accept "$host:0" \
  --mail-http "$host:0" \
  --seconds 600 > "$tmp/server.log" 2>&1 &
server=$!

n=0
until [ "$(grep -c " on $host:" "$tmp/server.log" 2> /dev/null || true)" -ge 9 ]; do
  if ! kill -0 "$server" 2> /dev/null || [ "$n" -ge 240 ]; then
    echo "interop: zr-ledger did not start all 9 listeners; log:" >&2
    cat "$tmp/server.log" >&2
    exit 2
  fi
  sleep 0.25
  n=$((n + 1))
done

parse_port() {
  awk -v pat="$1" '{
    line = $0
    sub(/\r$/, "", line)
    if (line ~ pat) {
      match(line, /127\.0\.0\.1:[0-9]+/)
      if (RSTART > 0) {
        s = substr(line, RSTART, RLENGTH)
        sub(/^127\.0\.0\.1:/, "", s)
        print s
        exit
      }
    }
  }' "$tmp/server.log"
}

HTTP_PORT="$(parse_port '^Http on 127\.0\.0\.1:[0-9]+$')"
HTTPS_PORT="$(parse_port '^Https on 127\.0\.0\.1:[0-9]+$')"
H3_PORT="$(parse_port '^Http3 on 127\.0\.0\.1:[0-9]+$')"
NATIVE_PORT="$(parse_port '^Native on 127\.0\.0\.1:[0-9]+$')"
MQTT_PORT="$(parse_port '^Mqtt on 127\.0\.0\.1:[0-9]+$')"
SMTP_PORT="$(parse_port '^Smtp on 127\.0\.0\.1:[0-9]+$')"
SMTPS_PORT="$(parse_port '^Smtps on 127\.0\.0\.1:[0-9]+$')"
MAIL_PORT="$(parse_port '^Smtp on 127\.0\.0\.1:[0-9]+, accepting mail$')"
MAIL_HTTP_PORT="$(parse_port '^Http on 127\.0\.0\.1:[0-9]+, the mail')"

for pair in \
  "HTTP_PORT:$HTTP_PORT" \
  "HTTPS_PORT:$HTTPS_PORT" \
  "H3_PORT:$H3_PORT" \
  "NATIVE_PORT:$NATIVE_PORT" \
  "MQTT_PORT:$MQTT_PORT" \
  "SMTP_PORT:$SMTP_PORT" \
  "SMTPS_PORT:$SMTPS_PORT" \
  "MAIL_PORT:$MAIL_PORT" \
  "MAIL_HTTP_PORT:$MAIL_HTTP_PORT"; do
  name="${pair%%:*}"
  val="${pair#*:}"
  if [ -z "$val" ]; then
    echo "interop: failed to parse $name from server.log:" >&2
    cat "$tmp/server.log" >&2
    exit 2
  fi
done

run_id="iop-$$-$(date +%s)"
overall=0

# --- Helper: client versions
tool_ver_curl() {
  run_to 10 "$1" --version 2> /dev/null | head -n 1 | awk '{ print $2 }'
}
tool_ver_openssl() {
  run_to 10 "$1" version 2> /dev/null | awk '{ print $1 " " $2 }'
}
tool_ver_python() {
  run_to 10 "$1" --version 2>&1 | sed 's/^Python //'
}
tool_ver_node() {
  run_to 10 "$1" --version 2> /dev/null | sed 's/^v//'
}

# =========================================================================
# 1. TLS (OpenSSL s_client)
# =========================================================================
run_tls() {
  p_begin tls
  if [ -z "$OPENSSL" ]; then
    p_fail "openssl present" "openssl not found"
    p_end "missing"
    return
  fi
  ov="$(tool_ver_openssl "$OPENSSL")"

  # ALPN h2
  run_to 15 "$OPENSSL" s_client -connect "$host:$HTTPS_PORT" -servername localhost -tls1_3 -alpn h2 < /dev/null > "$tmp/tls-h2.out" 2>&1 || true
  if grep -q 'TLSv1\.3' "$tmp/tls-h2.out" && grep -qi 'ALPN protocol:[[:space:]]*h2[[:space:]]*$' "$tmp/tls-h2.out"; then
    p_pass "TLS 1.3 ALPN h2"
  else
    p_fail "TLS 1.3 ALPN h2" "$(grep -iE 'protocol|alpn|error' "$tmp/tls-h2.out" | head -n 3 | tr '\n' ' ')"
  fi

  # ALPN http/1.1 + GET /healthz
  printf 'GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n' |
    run_to 15 "$OPENSSL" s_client -connect "$host:$HTTPS_PORT" -servername localhost -tls1_3 -alpn http/1.1 -ign_eof > "$tmp/tls-h1.out" 2>&1 || true
  if grep -qi 'ALPN protocol:[[:space:]]*http/1\.1[[:space:]]*$' "$tmp/tls-h1.out" && grep -q '{"status":"ok"' "$tmp/tls-h1.out"; then
    p_pass "TLS 1.3 ALPN http/1.1 GET /healthz"
  else
    p_fail "TLS 1.3 ALPN http/1.1 GET /healthz" "$(tail -n 6 "$tmp/tls-h1.out" | tr '\n' ' ')"
  fi

  # ALPN preference: http/1.1,h2 -> prefers h2
  run_to 15 "$OPENSSL" s_client -connect "$host:$HTTPS_PORT" -servername localhost -tls1_3 -alpn http/1.1,h2 < /dev/null > "$tmp/tls-pref.out" 2>&1 || true
  if grep -qi 'ALPN protocol:[[:space:]]*h2[[:space:]]*$' "$tmp/tls-pref.out"; then
    p_pass "TLS 1.3 ALPN http/1.1,h2 prefers h2"
  else
    p_fail "TLS 1.3 ALPN http/1.1,h2 prefers h2" "$(grep -i 'alpn' "$tmp/tls-pref.out" | head -n 2 | tr '\n' ' ')"
  fi

  # ALPN zr1
  run_to 15 "$OPENSSL" s_client -connect "$host:$HTTPS_PORT" -servername localhost -tls1_3 -alpn zr1 < /dev/null > "$tmp/tls-zr1.out" 2>&1 || true
  if grep -qi 'ALPN protocol:[[:space:]]*zr1[[:space:]]*$' "$tmp/tls-zr1.out"; then
    p_pass "TLS 1.3 ALPN zr1"
  else
    p_fail "TLS 1.3 ALPN zr1" "$(grep -i 'alpn' "$tmp/tls-zr1.out" | head -n 2 | tr '\n' ' ')"
  fi

  # Session resumption (-sess_out then -sess_in; send HTTP/1.1 request so TLS 1.3 NewSessionTicket arrives)
  rm -f "$tmp/tls.sess"
  printf 'GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n' |
    run_to 15 "$OPENSSL" s_client -connect "$host:$HTTPS_PORT" -servername localhost -tls1_3 -alpn http/1.1 -ign_eof -sess_out "$tmp/tls.sess" > "$tmp/tls-s1.out" 2>&1 || true
  printf 'GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n' |
    run_to 15 "$OPENSSL" s_client -connect "$host:$HTTPS_PORT" -servername localhost -tls1_3 -alpn http/1.1 -ign_eof -sess_in "$tmp/tls.sess" > "$tmp/tls-s2.out" 2>&1 || true
  if [ -s "$tmp/tls.sess" ] && grep -qi 'reused' "$tmp/tls-s2.out" && grep -q '{"status":"ok"' "$tmp/tls-s2.out"; then
    p_pass "TLS 1.3 session resumption"
  else
    p_fail "TLS 1.3 session resumption" "$(grep -iE 'reused|new,|session|error' "$tmp/tls-s2.out" | head -n 4 | tr '\n' ' ')"
  fi

  # TLS 1.2 rejection
  run_to 15 "$OPENSSL" s_client -connect "$host:$HTTPS_PORT" -servername localhost -tls1_2 < /dev/null > "$tmp/tls-12.out" 2>&1
  t12_rc=$?
  if [ "$t12_rc" -ne 0 ] || grep -qiE 'protocol version|no protocols available|handshake failure|alert' "$tmp/tls-12.out"; then
    if grep -q 'Protocol.*TLSv1\.2' "$tmp/tls-12.out" && ! grep -qiE 'protocol version|handshake failure|alert' "$tmp/tls-12.out"; then
      p_fail "TLS 1.2 rejected" "server negotiated TLSv1.2"
    else
      p_pass "TLS 1.2 rejected"
    fi
  else
    p_fail "TLS 1.2 rejected" "rc=$t12_rc $(grep -iE 'protocol|cipher' "$tmp/tls-12.out" | head -n 2 | tr '\n' ' ')"
  fi

  # SMTPS implicit TLS + EHLO
  printf 'EHLO client.test\r\nQUIT\r\n' |
    run_to 15 "$OPENSSL" s_client -connect "$host:$SMTPS_PORT" -servername localhost -tls1_3 -ign_eof > "$tmp/tls-smtps.out" 2>&1 || true
  if grep -q 'TLSv1\.3' "$tmp/tls-smtps.out" && grep -q '^250' "$tmp/tls-smtps.out"; then
    p_pass "SMTPS implicit TLS 1.3 and EHLO"
  else
    p_fail "SMTPS implicit TLS 1.3 and EHLO" "$(tail -n 6 "$tmp/tls-smtps.out" | tr '\n' ' ')"
  fi

  # SMTP STARTTLS + EHLO
  printf 'EHLO client.test\r\nQUIT\r\n' |
    run_to 15 "$OPENSSL" s_client -connect "$host:$SMTP_PORT" -servername localhost -starttls smtp -tls1_3 -ign_eof > "$tmp/tls-smtp.out" 2>&1 || true
  if grep -q 'TLSv1\.3' "$tmp/tls-smtp.out" && grep -q '^250' "$tmp/tls-smtp.out" && grep -qi '^250[- ]AUTH' "$tmp/tls-smtp.out"; then
    p_pass "SMTP STARTTLS TLS 1.3 and AUTH offered"
  else
    p_fail "SMTP STARTTLS TLS 1.3 and AUTH offered" "$(tail -n 8 "$tmp/tls-smtp.out" | tr '\n' ' ')"
  fi

  p_end "$ov"
}

# =========================================================================
# 2. HTTP/1.1 (curl + Python http.client)
# =========================================================================
run_http1() {
  p_begin http1
  if [ -z "$CURL_BASE" ] || [ -z "$PYTHON" ]; then
    p_fail "http1 tools present" "curl='$CURL_BASE' python3='$PYTHON'"
    p_end "missing"
    return
  fi
  cv="$(tool_ver_curl "$CURL_BASE")"
  pv="$(tool_ver_python "$PYTHON")"
  base="http://$host:$HTTP_PORT"
  sbase="https://$host:$HTTPS_PORT"
  k="$run_id-h1"

  h1_req() {
    : > "$tmp/h1.body"
    : > "$tmp/h1.hdr"
    run_to 20 "$CURL_BASE" -sS --http1.1 --noproxy '*' --connect-timeout 10 --max-time 20 \
      -D "$tmp/h1.hdr" -o "$tmp/h1.body" -w '%{http_code} %{http_version}' "$@" 2> "$tmp/h1.err" || true
  }

  m="$(h1_req "$base/healthz")"
  if [ "$m" = "200 1.1" ] && grep -q '{"status":"ok"' "$tmp/h1.body" && grep -qi "^alt-svc:.*h3=\":$H3_PORT\"" "$tmp/h1.hdr"; then
    p_pass "curl HTTP/1.1 GET /healthz and alt-svc"
  else
    p_fail "curl HTTP/1.1 GET /healthz and alt-svc" "meta='$m' hdr=$(tr '\r\n' ' ' < "$tmp/h1.hdr" | head -c 160)"
  fi

  m="$(h1_req -X POST -d 5 "$base/c/deposit?key=$k")"
  pos="$(awk 'tolower($1) == "zr-position:" { sub(/\r$/, "", $2); print $2; exit }' "$tmp/h1.hdr")"
  if [ "$m" = "200 1.1" ] && [ "$(cat "$tmp/h1.body")" = 5 ] && [ -n "$pos" ]; then
    p_pass "curl HTTP/1.1 POST /c/deposit"
  else
    p_fail "curl HTTP/1.1 POST /c/deposit" "meta='$m' body='$(cat "$tmp/h1.body")' pos='$pos'"
  fi

  m="$(h1_req "$base/q/balance?key=$k&after=$pos")"
  [ "$m" = "200 1.1" ] && [ "$(cat "$tmp/h1.body")" = 5 ] && p_pass "curl HTTP/1.1 GET /q/balance?after=" ||
    p_fail "curl HTTP/1.1 GET /q/balance?after=" "meta='$m' body='$(cat "$tmp/h1.body")'"

  m="$(h1_req -X POST -H "Transfer-Encoding: chunked" -d 3 "$base/c/deposit?key=$k")"
  [ "$m" = "200 1.1" ] && [ "$(cat "$tmp/h1.body")" = 8 ] && p_pass "curl HTTP/1.1 chunked body" ||
    p_fail "curl HTTP/1.1 chunked body" "meta='$m' body='$(cat "$tmp/h1.body")'"

  m="$(h1_req -X POST -H "Expect: 100-continue" -d 2 "$base/c/deposit?key=$k")"
  if [ "$m" = "200 1.1" ] && [ "$(cat "$tmp/h1.body")" = 10 ] && grep -qi '^HTTP/1\.1 100' "$tmp/h1.hdr"; then
    p_pass "curl HTTP/1.1 Expect: 100-continue"
  else
    p_fail "curl HTTP/1.1 Expect: 100-continue" "meta='$m' body='$(cat "$tmp/h1.body")'"
  fi

  m1="$(h1_req -X POST -H "Idempotency-Key: idem-$run_id" -d 4 "$base/c/deposit?key=$k")"
  b1="$(cat "$tmp/h1.body")"
  m2="$(h1_req -X POST -H "Idempotency-Key: idem-$run_id" -d 4 "$base/c/deposit?key=$k")"
  b2="$(cat "$tmp/h1.body")"
  [ "$m1" = "200 1.1" ] && [ "$b1" = 14 ] && [ "$m2" = "200 1.1" ] && [ "$b2" = 14 ] &&
    p_pass "curl HTTP/1.1 Idempotency-Key dedup" ||
    p_fail "curl HTTP/1.1 Idempotency-Key dedup" "($m1,$b1) vs ($m2,$b2)"

  m="$(h1_req -X POST -d 999 "$base/c/withdraw?key=$k")"
  [ "$(echo "$m" | awk '{ print $1 }')" = 422 ] && p_pass "curl HTTP/1.1 422 overdraw" || p_fail "curl HTTP/1.1 422 overdraw" "meta='$m'"

  m="$(h1_req "$base/missing")"
  [ "$(echo "$m" | awk '{ print $1 }')" = 404 ] && p_pass "curl HTTP/1.1 404" || p_fail "curl HTTP/1.1 404" "meta='$m'"

  m="$(h1_req -X DELETE "$base/healthz")"
  [ "$(echo "$m" | awk '{ print $1 }')" = 405 ] && p_pass "curl HTTP/1.1 405" || p_fail "curl HTTP/1.1 405" "meta='$m'"

  printf '\000interop-blob-%s\377' "$run_id" > "$tmp/h1.blob"
  m="$(h1_req -X POST --data-binary "@$tmp/h1.blob" "$base/blobs")"
  bid="$("$PYTHON" -I -c 'import json, sys; print(json.load(open(sys.argv[1]))["id"])' "$tmp/h1.body" 2> /dev/null || true)"
  if [ "$(echo "$m" | awk '{ print $1 }')" = 201 ] && [ -n "$bid" ]; then
    m2="$(h1_req "$base/blobs/$bid")"
    [ "$(echo "$m2" | awk '{ print $1 }')" = 200 ] && cmp -s "$tmp/h1.blob" "$tmp/h1.body" &&
      p_pass "curl HTTP/1.1 blobs round-trip" || p_fail "curl HTTP/1.1 blobs round-trip" "get meta='$m2'"
  else
    p_fail "curl HTTP/1.1 blobs round-trip" "post meta='$m' bid='$bid'"
  fi

  m="$(h1_req -k "$sbase/healthz")"
  if [ "$m" = "200 1.1" ] && grep -q '{"status":"ok"' "$tmp/h1.body"; then
    p_pass "curl HTTP/1.1 HTTPS GET /healthz"
  else
    p_fail "curl HTTP/1.1 HTTPS GET /healthz" "meta='$m'"
  fi

  run_to 20 "$PYTHON" -I - "$host" "$HTTP_PORT" "$run_id" > "$tmp/h1-py.cases" 2> "$tmp/h1-py.err" << 'PY'
import http.client, sys
host, port, run_id = sys.argv[1], int(sys.argv[2]), sys.argv[3]

def emit(ok, name, detail=""):
    print("%s|%s|%s" % ("pass" if ok else "fail", name, str(detail).replace("|", "/")[:220]))

try:
    k = run_id + "-pyh1"
    conn = http.client.HTTPConnection(host, port, timeout=10)
    conn.request("GET", "/healthz")
    r1 = conn.getresponse(); r1.read()
    fd1 = conn.sock.fileno()
    conn.request("POST", "/c/deposit?key=" + k, body=b"6")
    r2 = conn.getresponse(); b2 = r2.read()
    fd2 = conn.sock.fileno()
    conn.request("GET", "/q/balance?key=" + k)
    r3 = conn.getresponse(); b3 = r3.read()
    fd3 = conn.sock.fileno()
    conn.close()
    emit(r1.status == 200 and r2.status == 200 and b2 == b"6" and r3.status == 200 and b3 == b"6" and fd1 == fd2 == fd3,
         "python http.client persistent socket reuse", (r1.status, r2.status, b2, r3.status, b3, fd1, fd2, fd3))
except Exception as e:
    emit(False, "python http.client persistent socket reuse", repr(e))

try:
    k = run_id + "-pyh1-ch"
    conn = http.client.HTTPConnection(host, port, timeout=10)
    conn.putrequest("POST", "/c/deposit?key=" + k)
    conn.putheader("Transfer-Encoding", "chunked")
    conn.endheaders()
    conn.send(b"1\r\n9\r\n0\r\n\r\n")
    r = conn.getresponse(); b = r.read()
    conn.close()
    emit(r.status == 200 and b == b"9", "python http.client chunked request", (r.status, b))
except Exception as e:
    emit(False, "python http.client chunked request", repr(e))
PY
  p_append "$tmp/h1-py.cases"
  p_end "curl $cv, python3 $pv"
}

# =========================================================================
# 3. HTTP/2 (curl + Node node:http2)
# =========================================================================
run_http2() {
  p_begin http2
  if [ -z "$CURL_BASE" ] || [ -z "$NODE" ]; then
    p_fail "http2 tools present" "curl='$CURL_BASE' node='$NODE'"
    p_end "missing"
    return
  fi
  cv="$(tool_ver_curl "$CURL_BASE")"
  nv="$(tool_ver_node "$NODE")"
  base="http://$host:$HTTP_PORT"
  sbase="https://$host:$HTTPS_PORT"
  k="$run_id-h2"
  kh2c="$run_id-h2c"

  h2_req() {
    : > "$tmp/h2.body"
    run_to 20 "$CURL_BASE" -sS --noproxy '*' --connect-timeout 10 --max-time 20 \
      -o "$tmp/h2.body" -w '%{http_code} %{http_version}' "$@" 2> "$tmp/h2.err" || true
  }

  # TLS h2
  m="$(h2_req -k --http2 "$sbase/healthz")"
  [ "$m" = "200 2" ] && grep -q '{"status":"ok"' "$tmp/h2.body" && p_pass "curl h2 GET /healthz" ||
    p_fail "curl h2 GET /healthz" "meta='$m'"

  m="$(h2_req -k --http2 -X POST -d 5 "$sbase/c/deposit?key=$k")"
  [ "$m" = "200 2" ] && [ "$(cat "$tmp/h2.body")" = 5 ] && p_pass "curl h2 POST /c/deposit" ||
    p_fail "curl h2 POST /c/deposit" "meta='$m' body='$(cat "$tmp/h2.body")'"

  m="$(h2_req -k --http2 "$sbase/q/balance?key=$k")"
  [ "$m" = "200 2" ] && [ "$(cat "$tmp/h2.body")" = 5 ] && p_pass "curl h2 GET /q/balance" ||
    p_fail "curl h2 GET /q/balance" "meta='$m' body='$(cat "$tmp/h2.body")'"

  "$PYTHON" -I -c 'import sys; sys.stdout.buffer.write(b"Z" * 24576)' > "$tmp/h2-memo24k"
  m="$(h2_req -k --http2 -X POST --data-binary "@$tmp/h2-memo24k" "$sbase/c/memo?key=$k")"
  [ "$m" = "200 2" ] && [ "$(cat "$tmp/h2.body")" = 6 ] && p_pass "curl h2 POST /c/memo 24 KiB (>16 KiB frame)" ||
    p_fail "curl h2 POST /c/memo 24 KiB (>16 KiB frame)" "meta='$m' body='$(cat "$tmp/h2.body")'"

  rm -f "$tmp/h2p.1" "$tmp/h2p.2" "$tmp/h2p.3" "$tmp/h2p.4"
  run_to 20 "$CURL_BASE" -sk --http2 --parallel --noproxy '*' --connect-timeout 10 --max-time 20 \
    -o "$tmp/h2p.1" "$sbase/healthz" \
    -o "$tmp/h2p.2" "$sbase/q/balance?key=$k" \
    -o "$tmp/h2p.3" "$sbase/.well-known/jmap" \
    -o "$tmp/h2p.4" "$sbase/q/balance?key=$k" > /dev/null 2> "$tmp/h2.err"
  h2p_rc=$?
  if [ "$h2p_rc" -eq 0 ] && grep -q '{"status":"ok"' "$tmp/h2p.1" && [ "$(cat "$tmp/h2p.2")" = 6 ] &&
    grep -q 'urn:ietf:params:jmap:core' "$tmp/h2p.3" && [ "$(cat "$tmp/h2p.4")" = 6 ]; then
    p_pass "curl h2 --parallel 4 concurrent streams"
  else
    p_fail "curl h2 --parallel 4 concurrent streams" "rc=$h2p_rc"
  fi

  # h2c prior knowledge
  m="$(h2_req --http2-prior-knowledge "$base/healthz")"
  [ "$m" = "200 2" ] && grep -q '{"status":"ok"' "$tmp/h2.body" && p_pass "curl h2c GET /healthz" ||
    p_fail "curl h2c GET /healthz" "meta='$m'"

  m="$(h2_req --http2-prior-knowledge -X POST -d 7 "$base/c/deposit?key=$kh2c")"
  [ "$m" = "200 2" ] && [ "$(cat "$tmp/h2.body")" = 7 ] && p_pass "curl h2c POST /c/deposit" ||
    p_fail "curl h2c POST /c/deposit" "meta='$m' body='$(cat "$tmp/h2.body")'"

  m="$(h2_req --http2-prior-knowledge "$base/q/balance?key=$kh2c")"
  [ "$m" = "200 2" ] && [ "$(cat "$tmp/h2.body")" = 7 ] && p_pass "curl h2c GET /q/balance" ||
    p_fail "curl h2c GET /q/balance" "meta='$m' body='$(cat "$tmp/h2.body")'"

  # Node node:http2 8-stream concurrent multiplexing (TLS & h2c)
  run_to 25 "$NODE" -e '
const http2 = require("node:http2");
const [host, httpPort, httpsPort, runId] = process.argv.slice(1);
function emit(ok, name, detail = "") {
  console.log(`${ok ? "pass" : "fail"}|${name}|${String(detail).replace(/[|\r\n]/g, " ").slice(0, 220)}`);
}
function runClient(url, opts, label, tag, wantAlpn) {
  return new Promise((resolve) => {
    const client = http2.connect(url, opts);
    client.on("error", (err) => { emit(false, label, err.message); resolve(); });
    let alpnOk = true;
    if (wantAlpn) {
      client.on("connect", () => {
        const sock = client.socket;
        alpnOk = sock && sock.alpnProtocol === wantAlpn;
      });
    }
    const jobs = [];
    for (let i = 0; i < 8; i++) {
      jobs.push(new Promise((res, rej) => {
        const key = encodeURIComponent(`${runId}-${tag}-${i}`);
        const req = client.request({
          ":method": "POST",
          ":path": `/c/deposit?key=${key}`,
        });
        let status = 0;
        const chunks = [];
        req.on("response", (h) => { status = h[":status"]; });
        req.on("data", (c) => chunks.push(c));
        req.on("end", () => {
          const body = Buffer.concat(chunks).toString();
          if (status === 200 && body === String(i + 1)) res(true);
          else rej(new Error(`stream ${i}: status=${status} body=${body}`));
        });
        req.on("error", rej);
        req.end(String(i + 1));
      }));
    }
    Promise.all(jobs).then(() => {
      client.close();
      emit(alpnOk, label, alpnOk ? "" : "alpn mismatch");
      resolve();
    }).catch((err) => {
      client.close();
      emit(false, label, err.message);
      resolve();
    });
  });
}
(async () => {
  await runClient(`https://${host}:${httpsPort}`, { rejectUnauthorized: false }, "node:http2 TLS 8-stream mux", "tls", "h2");
  await runClient(`http://${host}:${httpPort}`, {}, "node:http2 h2c 8-stream mux", "h2c", null);
})();
' "$host" "$HTTP_PORT" "$HTTPS_PORT" "$run_id" > "$tmp/h2-node.cases" 2> "$tmp/h2-node.err" || true
  p_append "$tmp/h2-node.cases"

  p_end "curl $cv, node $nv"
}

# =========================================================================
# 4. HTTP/3 (every available stack: curl HTTP/3, quiche-client, aioquic)
# =========================================================================
run_http3() {
  p_begin http3
  h3_base="https://$host:$H3_PORT"
  h3_stacks=0
  h3_vers=""

  : > "$tmp/h3-empty"
  printf '5' > "$tmp/h3-five"
  printf '999' > "$tmp/h3-nines"
  "$PYTHON" -I -c 'import sys; sys.stdout.buffer.write(b"M" * 8192)' > "$tmp/h3-memo8k"

  if [ -n "$CURL_H3" ]; then
    h3_stacks=$((h3_stacks + 1))
    cv="$(tool_ver_curl "$CURL_H3")"
    h3_vers="$h3_vers curl $cv"
    k="$run_id-h3-curl"
    c3() {
      : > "$tmp/h3c.body"
      run_to 20 "$CURL_H3" -sk --http3-only --noproxy '*' --connect-timeout 10 --max-time 20 \
        -o "$tmp/h3c.body" -w '%{http_code} %{http_version}' "$@" 2> "$tmp/h3c.err" || true
    }
    m="$(c3 "$h3_base/healthz")"
    [ "$m" = "200 3" ] && grep -q '{"status":"ok"' "$tmp/h3c.body" && p_pass "curl h3 GET /healthz" || p_fail "curl h3 GET /healthz" "meta='$m'"
    m="$(c3 -X POST --data-binary "@$tmp/h3-empty" "$h3_base/c/touch?key=$k")"
    [ "$m" = "200 3" ] && [ "$(cat "$tmp/h3c.body")" = 0 ] && p_pass "curl h3 POST /c/touch empty" || p_fail "curl h3 POST /c/touch empty" "meta='$m' body='$(cat "$tmp/h3c.body")'"
    m="$(c3 -X POST --data-binary "@$tmp/h3-five" "$h3_base/c/deposit?key=$k")"
    [ "$m" = "200 3" ] && [ "$(cat "$tmp/h3c.body")" = 5 ] && p_pass "curl h3 POST /c/deposit" || p_fail "curl h3 POST /c/deposit" "meta='$m' body='$(cat "$tmp/h3c.body")'"
    m="$(c3 "$h3_base/q/balance?key=$k")"
    [ "$m" = "200 3" ] && [ "$(cat "$tmp/h3c.body")" = 5 ] && p_pass "curl h3 GET /q/balance" || p_fail "curl h3 GET /q/balance" "meta='$m' body='$(cat "$tmp/h3c.body")'"
    m="$(c3 -X POST --data-binary "@$tmp/h3-memo8k" "$h3_base/c/memo?key=$k")"
    [ "$m" = "200 3" ] && [ "$(cat "$tmp/h3c.body")" = 6 ] && p_pass "curl h3 POST /c/memo 8 KiB" || p_fail "curl h3 POST /c/memo 8 KiB" "meta='$m' body='$(cat "$tmp/h3c.body")'"
    m="$(c3 -X POST --data-binary "@$tmp/h3-nines" "$h3_base/c/withdraw?key=$k")"
    [ "$m" = "422 3" ] && p_pass "curl h3 422 overdraw" || p_fail "curl h3 422 overdraw" "meta='$m'"
    m="$(c3 "$h3_base/missing")"
    [ "$m" = "404 3" ] && p_pass "curl h3 404" || p_fail "curl h3 404" "meta='$m'"
    m="$(c3 "$h3_base/.well-known/jmap")"
    [ "$m" = "200 3" ] && grep -q 'urn:ietf:params:jmap:core' "$tmp/h3c.body" && p_pass "curl h3 GET /.well-known/jmap" || p_fail "curl h3 GET /.well-known/jmap" "meta='$m'"
    rm -f "$tmp/h3p.1" "$tmp/h3p.2" "$tmp/h3p.3"
    run_to 20 "$CURL_H3" -sk --http3-only --parallel --noproxy '*' --connect-timeout 10 --max-time 20 \
      -o "$tmp/h3p.1" "$h3_base/healthz" \
      -o "$tmp/h3p.2" "$h3_base/q/balance?key=$k" \
      -o "$tmp/h3p.3" "$h3_base/.well-known/jmap" > /dev/null 2> "$tmp/h3c.err"
    if [ "$?" -eq 0 ] && grep -q '{"status":"ok"' "$tmp/h3p.1" && [ "$(cat "$tmp/h3p.2" 2> /dev/null)" = 6 ] && grep -q 'urn:ietf:params:jmap:core' "$tmp/h3p.3"; then
      p_pass "curl h3 concurrent multi-URL streams"
    else
      p_fail "curl h3 concurrent multi-URL streams" "parallel fetch failed"
    fi
  fi

  if [ -n "$QUICHE" ] && [ -n "$PYTHON" ]; then
    h3_stacks=$((h3_stacks + 1))
    qv="$(run_to 10 "$QUICHE" --version 2>&1 | head -n 1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n 1 || true)"
    h3_vers="$h3_vers quiche-client ${qv:-unknown}"
    k="$run_id-h3-quiche"
    qd="$conformance_dir/quiche_dump.py"
    q3() {
      : > "$tmp/h3q.out"
      run_to 20 "$QUICHE" --no-verify --dump-json "$@" > "$tmp/h3q.out" 2> "$tmp/h3q.err" || true
      qs="$("$PYTHON" -I "$qd" field "$tmp/h3q.out" 0 response :status 2> /dev/null || true)"
      qb="$("$PYTHON" -I "$qd" body "$tmp/h3q.out" 0 2> /dev/null || true)"
    }
    q3 "$h3_base/healthz"
    [ "$qs" = 200 ] && case "$qb" in '{"status":"ok"'*) true ;; *) false ;; esac && p_pass "quiche GET /healthz" || p_fail "quiche GET /healthz" "s='$qs'"
    # quiche-client's --body on a 0-byte file sends content-length: 0 without FIN.
    q3 --method POST "$h3_base/c/touch?key=$k"
    [ "$qs" = 200 ] && [ "$qb" = 0 ] && p_pass "quiche POST /c/touch empty" || p_fail "quiche POST /c/touch empty" "s='$qs' b='$qb'"
    q3 --method POST --body "$tmp/h3-five" "$h3_base/c/deposit?key=$k"
    [ "$qs" = 200 ] && [ "$qb" = 5 ] && p_pass "quiche POST /c/deposit" || p_fail "quiche POST /c/deposit" "s='$qs' b='$qb'"
    q3 "$h3_base/q/balance?key=$k"
    [ "$qs" = 200 ] && [ "$qb" = 5 ] && p_pass "quiche GET /q/balance" || p_fail "quiche GET /q/balance" "s='$qs' b='$qb'"
    q3 --method POST --body "$tmp/h3-memo8k" "$h3_base/c/memo?key=$k"
    [ "$qs" = 200 ] && [ "$qb" = 6 ] && p_pass "quiche POST /c/memo 8 KiB" || p_fail "quiche POST /c/memo 8 KiB" "s='$qs' b='$qb'"
    q3 --method POST --body "$tmp/h3-nines" "$h3_base/c/withdraw?key=$k"
    [ "$qs" = 422 ] && p_pass "quiche 422 overdraw" || p_fail "quiche 422 overdraw" "s='$qs'"
    q3 "$h3_base/missing"
    [ "$qs" = 404 ] && p_pass "quiche 404" || p_fail "quiche 404" "s='$qs'"
    q3 "$h3_base/.well-known/jmap"
    [ "$qs" = 200 ] && case "$qb" in *'urn:ietf:params:jmap:core'*) true ;; *) false ;; esac && p_pass "quiche GET /.well-known/jmap" || p_fail "quiche GET /.well-known/jmap" "s='$qs'"
    run_to 20 "$QUICHE" --no-verify --dump-json "$h3_base/healthz" "$h3_base/q/balance?key=$k" "$h3_base/.well-known/jmap" > "$tmp/h3qm.out" 2> "$tmp/h3q.err" || true
    qcnt="$("$PYTHON" -I "$qd" count "$tmp/h3qm.out" 2> /dev/null || echo 0)"
    if [ "$qcnt" = 3 ]; then
      i1="$("$PYTHON" -I "$qd" match "$tmp/h3qm.out" "/healthz" 2> /dev/null || echo -1)"
      i2="$("$PYTHON" -I "$qd" match "$tmp/h3qm.out" "/q/balance?key=$k" 2> /dev/null || echo -1)"
      i3="$("$PYTHON" -I "$qd" match "$tmp/h3qm.out" "/.well-known/jmap" 2> /dev/null || echo -1)"
      s1="$("$PYTHON" -I "$qd" field "$tmp/h3qm.out" "$i1" response :status 2> /dev/null || true)"
      s2="$("$PYTHON" -I "$qd" field "$tmp/h3qm.out" "$i2" response :status 2> /dev/null || true)"
      b2="$("$PYTHON" -I "$qd" body "$tmp/h3qm.out" "$i2" 2> /dev/null || true)"
      s3="$("$PYTHON" -I "$qd" field "$tmp/h3qm.out" "$i3" response :status 2> /dev/null || true)"
      [ "$s1" = 200 ] && [ "$s2" = 200 ] && [ "$b2" = 6 ] && [ "$s3" = 200 ] &&
        p_pass "quiche concurrent multi-URL streams" || p_fail "quiche concurrent multi-URL streams" "s=($s1,$s2,$s3) b2='$b2'"
    else
      p_fail "quiche concurrent multi-URL streams" "count=$qcnt"
    fi
  fi

  if [ -n "$AIOQUIC_PY" ]; then
    h3_stacks=$((h3_stacks + 1))
    av="$(run_to 10 "$AIOQUIC_PY" -I -c 'import importlib.metadata as m; print(m.version("aioquic"))' 2> /dev/null || echo unknown)"
    h3_vers="$h3_vers aioquic $av"
    k="$run_id-h3-aioquic"
    run_to 30 "$AIOQUIC_PY" -I - "$host" "$H3_PORT" "$k" > "$tmp/h3a.cases" 2> "$tmp/h3a.err" << 'PY'
import asyncio, ssl, sys
from aioquic.asyncio.client import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration

host, port, key = sys.argv[1], int(sys.argv[2]), sys.argv[3]

class H3Client(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._http = H3Connection(self._quic)
        self._waiters, self._headers, self._bodies = {}, {}, {}
    def quic_event_received(self, event):
        for ev in self._http.handle_event(event):
            if isinstance(ev, HeadersReceived):
                self._headers.setdefault(ev.stream_id, []).extend(ev.headers)
                if ev.stream_ended and ev.stream_id in self._waiters:
                    self._waiters.pop(ev.stream_id).set_result((self._headers.pop(ev.stream_id, []), bytes(self._bodies.pop(ev.stream_id, b""))))
            elif isinstance(ev, DataReceived):
                self._bodies.setdefault(ev.stream_id, bytearray()).extend(ev.data)
                if ev.stream_ended and ev.stream_id in self._waiters:
                    self._waiters.pop(ev.stream_id).set_result((self._headers.pop(ev.stream_id, []), bytes(self._bodies.pop(ev.stream_id, b""))))
    async def req(self, method, path, body=b""):
        sid = self._quic.get_next_available_stream_id()
        hdrs = [(b":method", method.encode()), (b":scheme", b"https"),
                (b":authority", ("%s:%d" % (host, port)).encode()), (b":path", path.encode())]
        if body or method == "POST":
            hdrs.append((b"content-length", str(len(body)).encode()))
        fut = asyncio.get_running_loop().create_future()
        self._waiters[sid] = fut
        self._http.send_headers(stream_id=sid, headers=hdrs, end_stream=(not body))
        if body:
            self._http.send_data(stream_id=sid, data=body, end_stream=True)
        self.transmit()
        raw_hdrs, data = await asyncio.wait_for(fut, timeout=15)
        st = int(dict((k.decode().lower(), v.decode()) for k, v in raw_hdrs).get(":status", "0"))
        return st, data

def emit(ok, name, detail=""):
    print("%s|aioquic %s|%s" % ("pass" if ok else "fail", name, str(detail).replace("|", "/")[:220]))

async def main():
    cfg = QuicConfiguration(alpn_protocols=H3_ALPN, is_client=True, verify_mode=ssl.CERT_NONE)
    async with connect(host, port, configuration=cfg, create_protocol=H3Client) as c:
        st, b = await c.req("GET", "/healthz")
        emit(st == 200 and b.startswith(b'{"status":"ok"'), "GET /healthz", (st, b[:80]))
        st, b = await c.req("POST", "/c/touch?key=" + key, b"")
        emit(st == 200 and b == b"0", "POST /c/touch empty", (st, b))
        st, b = await c.req("POST", "/c/deposit?key=" + key, b"5")
        emit(st == 200 and b == b"5", "POST /c/deposit", (st, b))
        st, b = await c.req("GET", "/q/balance?key=" + key)
        emit(st == 200 and b == b"5", "GET /q/balance", (st, b))
        st, b = await c.req("POST", "/c/memo?key=" + key, b"M" * 8192)
        emit(st == 200 and b == b"6", "POST /c/memo 8 KiB", (st, b))
        st, _ = await c.req("POST", "/c/withdraw?key=" + key, b"999")
        emit(st == 422, "422 overdraw", st)
        st, _ = await c.req("GET", "/missing")
        emit(st == 404, "404", st)
        st, b = await c.req("GET", "/.well-known/jmap")
        emit(st == 200 and b"urn:ietf:params:jmap:core" in b, "GET /.well-known/jmap", st)
        r1, r2, r3 = await asyncio.gather(
            c.req("GET", "/healthz"),
            c.req("GET", "/q/balance?key=" + key),
            c.req("GET", "/.well-known/jmap"),
        )
        emit(r1[0] == 200 and r2[0] == 200 and r2[1] == b"6" and r3[0] == 200, "concurrent multi-URL streams", (r1[0], r2[0], r2[1], r3[0]))

asyncio.run(main())
PY
    p_append "$tmp/h3a.cases"
  fi

  if [ "$h3_stacks" -eq 0 ]; then
    p_fail "HTTP/3 client present" "none of curl(HTTP3), quiche-client, aioquic found"
    p_end "missing"
    return
  fi
  p_end "$(echo $h3_vers)"
}

# =========================================================================
# 5. WebSocket (Node built-in WebSocket, ws:// & wss://, /echo & /ws zr.v3)
# =========================================================================
run_websocket() {
  p_begin websocket
  if [ -z "$NODE" ]; then
    p_fail "node present" "node not found"
    p_end "missing"
    return
  fi
  nv="$(tool_ver_node "$NODE")"
  NODE_TLS_REJECT_UNAUTHORIZED=0 run_to 30 "$NODE" -e '
const [host, httpPort, httpsPort, runId] = process.argv.slice(1);
function emit(ok, name, detail = "") {
  console.log(`${ok ? "pass" : "fail"}|${name}|${String(detail).replace(/[|\r\n]/g, " ").slice(0, 220)}`);
}
function putVar(arr, n) {
  let v = BigInt(n);
  while (v >= 0x80n) { arr.push(Number((v & 0x7fn) | 0x80n)); v >>= 7n; }
  arr.push(Number(v));
}
function putBytes(arr, buf) {
  putVar(arr, buf.length);
  for (const b of buf) arr.push(b);
}
function encodeMsg({ kind, req, idem = null, name = "", key = "", cred = "", payload = "" }) {
  const out = [kind, idem ? 1 : 0];
  putVar(out, req);
  if (idem) {
    let x = BigInt(idem);
    for (let i = 0; i < 16; i++) { out.push(Number(x & 0xffn)); x >>= 8n; }
  }
  putBytes(out, Buffer.from(name));
  putBytes(out, Buffer.from(key));
  putBytes(out, Buffer.from(cred));
  putBytes(out, Buffer.from(payload));
  return new Uint8Array(out);
}
function readVar(buf, pos) {
  let val = 0n, shift = 0n;
  while (true) {
    const b = buf[pos++];
    val |= BigInt(b & 0x7f) << shift;
    if ((b & 0x80) === 0) return [Number(val), pos];
    shift += 7n;
  }
}
function readBytes(buf, pos) {
  const [len, p] = readVar(buf, pos);
  return [buf.subarray(p, p + len), p + len];
}
function decodeOutbound(raw) {
  const buf = Buffer.from(raw);
  let pos = 0;
  const tag = buf[pos++];
  let req;
  [req, pos] = readVar(buf, pos);
  if (tag === 1 || tag === 3) {
    pos += 12;
    const [body] = readBytes(buf, pos);
    return { tag, req, body: body.toString() };
  }
  if (tag === 2) {
    const [body] = readBytes(buf, pos);
    return { tag, req, body: body.toString() };
  }
  if (tag === 5 || tag === 13) return { tag, req };
  if (tag === 7) {
    let topic, body;
    [topic, pos] = readBytes(buf, pos);
    pos += 12;
    [body] = readBytes(buf, pos);
    return { tag, req, topic: topic.toString(), body: body.toString() };
  }
  if (tag === 12) {
    let topic, body;
    [topic, pos] = readBytes(buf, pos);
    pos += 12;
    [, pos] = readVar(buf, pos);
    [body] = readBytes(buf, pos);
    return { tag, req, topic: topic.toString(), body: body.toString() };
  }
  return { tag, req };
}
function testEcho(url, label) {
  return new Promise((resolve) => {
    const ws = new WebSocket(url);
    ws.binaryType = "arraybuffer";
    const big = new Uint8Array(70 * 1024);
    for (let i = 0; i < big.length; i++) big[i] = i % 251;
    let stage = 0;
    const timer = setTimeout(() => { emit(false, label, "timeout"); try { ws.close(); } catch {} resolve(); }, 10000);
    ws.onopen = () => ws.send("hello-ws");
    ws.onmessage = (ev) => {
      if (stage === 0) {
        if (ev.data === "hello-ws") { stage = 1; ws.send(big); }
        else { clearTimeout(timer); emit(false, label, `bad text echo: ${ev.data}`); ws.close(); resolve(); }
      } else if (stage === 1) {
        const got = new Uint8Array(ev.data);
        const match = got.length === big.length && got[0] === big[0] && got[big.length - 1] === big[big.length - 1] && got[32768] === big[32768];
        if (!match) { clearTimeout(timer); emit(false, label, `bad binary echo len=${got.length}`); ws.close(); resolve(); return; }
        stage = 2;
        ws.close(1000, "done");
      }
    };
    ws.onclose = (ev) => {
      clearTimeout(timer);
      emit(stage === 2 && ev.code === 1000, label, `stage=${stage} close=${ev.code}`);
      resolve();
    };
    ws.onerror = () => {};
  });
}
function testZrV3(url, label, key) {
  return new Promise((resolve) => {
    const ws = new WebSocket(url, ["zr.v3"]);
    ws.binaryType = "arraybuffer";
    const idem = `0x${label.startsWith("wss") ? "2" : "1"}234567890abcdef1234567890abcdef`;
    const seen = { sub: false, acc1: false, acc2: false, push: false, ans: false, rej: false };
    let closeCode = 0;
    let protoOk = false;
    const timer = setTimeout(() => { emit(false, label, `timeout seen=${JSON.stringify(seen)}`); try { ws.close(); } catch {} resolve(); }, 10000);
    ws.onopen = () => {
      protoOk = ws.protocol === "zr.v3";
      ws.send(encodeMsg({ kind: 4, req: 1, key }));
    };
    ws.onmessage = (ev) => {
      const m = decodeOutbound(ev.data);
      if ((m.tag === 5 || m.tag === 13) && m.req === 1) {
        seen.sub = true;
        ws.send(encodeMsg({ kind: 1, req: 2, idem, name: "deposit", key, payload: "15" }));
      } else if (m.tag === 1 && m.req === 2 && m.body === "15") {
        seen.acc1 = true;
        ws.send(encodeMsg({ kind: 1, req: 3, idem, name: "deposit", key, payload: "15" }));
      } else if (m.tag === 1 && m.req === 3 && m.body === "15") {
        seen.acc2 = true;
        ws.send(encodeMsg({ kind: 2, req: 4, name: "balance", key }));
      } else if ((m.tag === 7 || m.tag === 12) && m.body === "deposited 15") {
        seen.push = true;
      } else if (m.tag === 3 && m.req === 4 && m.body === "15") {
        seen.ans = true;
        ws.send(encodeMsg({ kind: 1, req: 5, name: "withdraw", key, payload: "99" }));
      } else if (m.tag === 2 && m.req === 5) {
        seen.rej = true;
        // Text frame must close zr.v3 with 1003.
        ws.send("invalid-text");
      }
    };
    ws.onclose = (ev) => {
      clearTimeout(timer);
      closeCode = ev.code;
      const ok = protoOk && seen.sub && seen.acc1 && seen.acc2 && seen.push && seen.ans && seen.rej && closeCode === 1003;
      emit(ok, label, `proto=${protoOk} seen=${JSON.stringify(seen)} close=${closeCode}`);
      resolve();
    };
    ws.onerror = () => {};
  });
}
(async () => {
  await testEcho(`ws://${host}:${httpPort}/echo`, "ws:// /echo text, 70 KiB binary, 1000 close");
  await testEcho(`wss://${host}:${httpsPort}/echo`, "wss:// /echo text, 70 KiB binary, 1000 close");
  await testZrV3(`ws://${host}:${httpPort}/ws`, "ws:// /ws zr.v3 sub+cmd+dedup+push+query+reject+1003", `${runId}-ws`);
  await testZrV3(`wss://${host}:${httpsPort}/ws`, "wss:// /ws zr.v3 sub+cmd+dedup+push+query+reject+1003", `${runId}-wss`);
})();
' "$host" "$HTTP_PORT" "$HTTPS_PORT" "$run_id" > "$tmp/ws.cases" 2> "$tmp/ws.err" || true
  p_append "$tmp/ws.cases"
  p_end "node $nv"
}

# =========================================================================
# 6. SSE (curl -N + Python http.client + Node fetch)
# =========================================================================
run_sse() {
  p_begin sse
  if [ -z "$CURL_BASE" ] || [ -z "$PYTHON" ] || [ -z "$NODE" ]; then
    p_fail "sse tools present" "curl='$CURL_BASE' python3='$PYTHON' node='$NODE'"
    p_end "missing"
    return
  fi
  cv="$(tool_ver_curl "$CURL_BASE")"
  pv="$(tool_ver_python "$PYTHON")"
  nv="$(tool_ver_node "$NODE")"
  base="http://$host:$HTTP_PORT"
  k_curl="$run_id-sse-curl"

  # curl -N live stream
  : > "$tmp/sse.out"
  run_to 15 "$CURL_BASE" -sS -N --noproxy '*' -H 'Accept: text/event-stream' "$base/sub?key=$k_curl" > "$tmp/sse.out" 2> "$tmp/sse.err" &
  sse_pid=$!
  _sn=0
  while ! grep -q '^id: ' "$tmp/sse.out" 2> /dev/null && [ "$_sn" -lt 40 ]; do
    sleep 0.1
    _sn=$((_sn + 1))
  done
  run_to 10 "$CURL_BASE" -sS --noproxy '*' -X POST -d 5 "$base/c/deposit?key=$k_curl" > /dev/null 2>&1 || true
  _sn=0
  while ! grep -q 'data: deposited 5' "$tmp/sse.out" 2> /dev/null && [ "$_sn" -lt 40 ]; do
    sleep 0.1
    _sn=$((_sn + 1))
  done
  kill "$sse_pid" 2> /dev/null || true
  wait "$sse_pid" 2> /dev/null || true
  if grep -q '^id: ' "$tmp/sse.out" && grep -q '^event: push' "$tmp/sse.out" && grep -q '^data: deposited 5' "$tmp/sse.out"; then
    p_pass "curl -N SSE opening id and live push"
  else
    p_fail "curl -N SSE opening id and live push" "$(tr '\n' ' ' < "$tmp/sse.out" | head -c 160)"
  fi

  # Bad Accept -> 406
  bad_code="$(run_to 10 "$CURL_BASE" -sS --noproxy '*' -H 'Accept: application/json' -o /dev/null -w '%{http_code}' "$base/sub?key=$k_curl" 2> /dev/null || true)"
  [ "$bad_code" = 406 ] && p_pass "curl SSE Accept: application/json returns 406" || p_fail "curl SSE Accept: application/json returns 406" "code='$bad_code'"

  # Python http.client streaming + offline deposit + Last-Event-ID WAL catch-up
  run_to 25 "$PYTHON" -I - "$host" "$HTTP_PORT" "$run_id" > "$tmp/sse-py.cases" 2> "$tmp/sse-py.err" << 'PY'
import http.client, socket, sys
host, port, run_id = sys.argv[1], int(sys.argv[2]), sys.argv[3]
k = run_id + "-sse-py"

def emit(ok, name, detail=""):
    print("%s|%s|%s" % ("pass" if ok else "fail", name, str(detail).replace("|", "/")[:220]))

def read_head(sock, buf):
    while b"\r\n\r\n" not in buf:
        c = sock.recv(4096)
        if not c: raise AssertionError("EOF before head")
        buf += c
    head, rest = buf.split(b"\r\n\r\n", 1)
    return int(head.split(b"\r\n", 1)[0].split(b" ", 2)[1]), rest

def read_ev(sock, buf, want=None):
    while True:
        while b"\n\n" not in buf:
            c = sock.recv(4096)
            if not c: raise AssertionError("SSE EOF")
            buf += c
        blk, buf = buf.split(b"\n\n", 1)
        txt = blk.decode("utf-8", "replace")
        if txt.startswith(":"): continue
        eid = ev = None
        data = []
        for ln in txt.split("\n"):
            if ln.startswith("id:"): eid = ln[3:].strip()
            elif ln.startswith("event:"): ev = ln[6:].strip()
            elif ln.startswith("data:"): data.append(ln[5:].lstrip(" "))
        d = "\n".join(data)
        if want is None or want in d:
            return eid, ev, d, buf

def dep(val):
    c = http.client.HTTPConnection(host, port, timeout=10)
    c.request("POST", "/c/deposit?key=" + k, body=str(val).encode())
    r = c.getresponse(); r.read(); c.close()
    assert r.status == 200, r.status

try:
    with socket.create_connection((host, port), timeout=10) as s:
        s.sendall(("GET /sub?key=%s HTTP/1.1\r\nHost: %s:%d\r\nAccept: text/event-stream\r\n\r\n" % (k, host, port)).encode())
        st, rest = read_head(s, b"")
        assert st == 200
        open_id, _, _, rest = read_ev(s, rest)
        assert open_id
        dep(5)
        live_id, ev, d, _ = read_ev(s, rest, "deposited 5")
        assert ev == "push" and d == "deposited 5"
    dep(7)
    with socket.create_connection((host, port), timeout=10) as s:
        s.sendall(("GET /sub?key=%s HTTP/1.1\r\nHost: %s:%d\r\nAccept: text/event-stream\r\nLast-Event-ID: %s\r\n\r\n" % (k, host, port, live_id)).encode())
        st, rest = read_head(s, b"")
        assert st == 200
        _, ev2, d2, _ = read_ev(s, rest, "deposited 7")
        emit(ev2 == "push" and d2 == "deposited 7", "python SSE live push and Last-Event-ID catch-up", (ev2, d2))
except Exception as e:
    emit(False, "python SSE live push and Last-Event-ID catch-up", repr(e))
PY
  p_append "$tmp/sse-py.cases"

  # Node fetch streaming reader
  run_to 25 "$NODE" -e '
const [host, port, runId] = process.argv.slice(1);
const key = `${runId}-sse-node`;
const base = `http://${host}:${port}`;
(async () => {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 12000);
  try {
    const res = await fetch(`${base}/sub?key=${key}`, {
      headers: { Accept: "text/event-stream" },
      signal: ctrl.signal,
    });
    if (res.status !== 200) throw new Error(`status ${res.status}`);
    const reader = res.body.getReader();
    const dec = new TextDecoder();
    let buf = "", gotOpen = false, deposited = false;
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      if (!gotOpen && buf.includes("id: ") && buf.includes("\n\n")) {
        gotOpen = true;
        if (!deposited) {
          deposited = true;
          fetch(`${base}/c/deposit?key=${key}`, { method: "POST", body: "3" }).catch(() => {});
        }
      }
      if (buf.includes("event: push") && buf.includes("data: deposited 3")) {
        console.log("pass|node fetch SSE streaming push|");
        ctrl.abort();
        clearTimeout(timer);
        return;
      }
    }
    throw new Error(`stream ended without push: ${buf.slice(0, 120)}`);
  } catch (err) {
    clearTimeout(timer);
    if (err.name === "AbortError") {
      console.log("fail|node fetch SSE streaming push|timeout");
    } else {
      console.log(`fail|node fetch SSE streaming push|${String(err.message).replace(/[|\r\n]/g, " ")}`);
    }
  }
})();
' "$host" "$HTTP_PORT" "$run_id" > "$tmp/sse-node.cases" 2> "$tmp/sse-node.err" || true
  p_append "$tmp/sse-node.cases"

  p_end "curl $cv, python3 $pv, node $nv"
}

# =========================================================================
# 7. MQTT (curl mqtt:// + optional Paho interoperability suite)
# =========================================================================
run_mqtt() {
  p_begin mqtt
  if [ -z "$CURL_BASE" ]; then
    p_fail "curl present" "curl not found"
    p_end "missing"
    return
  fi
  cv="$(tool_ver_curl "$CURL_BASE")"
  clients="curl $cv"
  k="$run_id-mq"
  k_idem="$run_id-mq-idem"
  k_sub="$run_id-mq-sub"
  base="http://$host:$HTTP_PORT"

  wait_bal() {
    _wb_k="$1"
    _wb_want="$2"
    _wb_n=0
    while [ "$_wb_n" -lt 50 ]; do
      _wb_got="$(run_to 5 "$CURL_BASE" -sS --noproxy '*' "$base/q/balance?key=$_wb_k" 2> /dev/null || true)"
      if [ "$_wb_got" = "$_wb_want" ]; then
        return 0
      fi
      sleep 0.1
      _wb_n=$((_wb_n + 1))
    done
    return 1
  }

  # PUBLISH c/deposit/<key>
  run_to 10 "$CURL_BASE" -sS -d 5 "mqtt://$host:$MQTT_PORT/c/deposit/$k" > /dev/null 2> "$tmp/mq.err"
  if [ "$?" -eq 0 ] && wait_bal "$k" 5; then
    p_pass "curl MQTT PUBLISH c/deposit/<key>"
  else
    p_fail "curl MQTT PUBLISH c/deposit/<key>" "balance did not reach 5"
  fi

  # Idempotent PUBLISH c/deposit/<key>/<idem> twice
  idem_lvl="mqidem-$run_id"
  run_to 10 "$CURL_BASE" -sS -d 7 "mqtt://$host:$MQTT_PORT/c/deposit/$k_idem/$idem_lvl" > /dev/null 2> "$tmp/mq.err" || true
  run_to 10 "$CURL_BASE" -sS -d 7 "mqtt://$host:$MQTT_PORT/c/deposit/$k_idem/$idem_lvl" > /dev/null 2> "$tmp/mq.err" || true
  if wait_bal "$k_idem" 7; then
    sleep 0.2
    got="$(run_to 5 "$CURL_BASE" -sS --noproxy '*' "$base/q/balance?key=$k_idem" 2> /dev/null || true)"
    [ "$got" = 7 ] && p_pass "curl MQTT idempotent PUBLISH c/deposit/<key>/<idem>" ||
      p_fail "curl MQTT idempotent PUBLISH c/deposit/<key>/<idem>" "balance=$got, wanted 7"
  else
    p_fail "curl MQTT idempotent PUBLISH c/deposit/<key>/<idem>" "balance did not reach 7"
  fi

  # Race-free SUBSCRIBE t/<subkey> with periodic /s/ping signal
  marker="ping-$run_id"
  : > "$tmp/mq.sub"
  run_to 12 "$CURL_BASE" -sS -N --max-time 10 "mqtt://$host:$MQTT_PORT/t/$k_sub" > "$tmp/mq.sub" 2> "$tmp/mq-sub.err" &
  sub_pid=$!
  _mn=0
  while [ "$_mn" -lt 30 ]; do
    run_to 5 "$CURL_BASE" -sS -d "$marker" "mqtt://$host:$MQTT_PORT/s/ping/$k_sub" > /dev/null 2>&1 || true
    if grep -q "$marker" "$tmp/mq.sub" 2> /dev/null; then
      break
    fi
    sleep 0.2
    _mn=$((_mn + 1))
  done
  kill "$sub_pid" 2> /dev/null || true
  wait "$sub_pid" 2> /dev/null || true
  if grep -q "$marker" "$tmp/mq.sub" 2> /dev/null; then
    p_pass "curl MQTT SUBSCRIBE t/<subkey> receives s/ping signal"
  else
    p_fail "curl MQTT SUBSCRIBE t/<subkey> receives s/ping signal" "did not receive $marker"
  fi

  # Optional Paho interoperability suite (without overwriting conformance/results/mqtt.txt)
  if [ -n "$PYTHON" ]; then
    has_paho_mqtt=0
    if "$PYTHON" -B -c "import paho.mqtt.client" > /dev/null 2>&1; then
      has_paho_mqtt=1
    fi
    if [ -n "$PAHO_DIR" ]; then
      paho_rev="$(git -C "$PAHO_DIR" rev-parse --short HEAD 2> /dev/null || echo unknown)"
      clients="$clients, paho.mqtt.testing $paho_rev"
      report="$tmp/paho.report"
      (cd "$PAHO_DIR/interoperability" &&
        run_to 120 "$PYTHON" -B - "$host" "$MQTT_PORT" "$report" << 'PY'
import logging, sys, unittest, client_test
client_test.host = sys.argv[1]
client_test.port = int(sys.argv[2])
client_test.topics = ("TopicA", "TopicA/B", "Topic/C", "TopicA/C", "/TopicA")
client_test.wildtopics = ("TopicA/+", "+/C", "#", "/#", "/+", "+/+", "TopicA/#")
client_test.nosubscribe_topics = ("test/nosubscribe",)
logging.getLogger().setLevel(logging.ERROR)
suite = unittest.defaultTestLoader.loadTestsFromModule(client_test)
with open(sys.argv[3], "w") as out:
    result = unittest.TextTestRunner(stream=out, verbosity=2).run(suite)
sys.exit(0 if result.wasSuccessful() else 1)
PY
      ) > "$tmp/paho.out" 2> "$tmp/paho.err"
      paho_rc=$?
      "$PYTHON" -I "$conformance_dir/unittest_report.py" "$report" "$paho_rc" "MQTT 3.1.1" "$conformance_dir/mqtt-expected-failures.txt" \
        > "$tmp/paho.cases" 2> "$tmp/paho-parse.err" || true
      awk -F '|' '$1 == "pass" { printf "pass|paho %s (%s cases)|\n", $3, $2 }
                  $1 == "fail" { printf "fail|paho %s|%s\n", $3, $4 }' "$tmp/paho.cases" >> "$p_cases"
    fi
    if [ "$has_paho_mqtt" -eq 1 ] || [ -n "$PAHO_DIR" ]; then
      if [ "$has_paho_mqtt" -eq 1 ]; then
        pm_ver="$("$PYTHON" -B -c "import importlib.metadata as m; print(m.version('paho-mqtt'))" 2> /dev/null || echo unknown)"
        clients="$clients, paho-mqtt $pm_ver"
      fi
      breport="$tmp/mqtt-binding.report"
      CONF_HOST="$host" CONF_MQTT_PORT="$MQTT_PORT" CONFORMANCE_PAHO_TESTING="${PAHO_DIR:-}" \
        run_to 120 "$PYTHON" -B - "$conformance_dir/mqtt_binding_test.py" "$breport" << 'PY' \
        > "$tmp/mqtt-binding.out" 2> "$tmp/mqtt-binding.err"
import importlib.util, sys, unittest

spec = importlib.util.spec_from_file_location("mqtt_binding_test", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
suite = unittest.defaultTestLoader.loadTestsFromModule(mod)
with open(sys.argv[2], "w") as out:
    result = unittest.TextTestRunner(stream=out, verbosity=2).run(suite)
sys.exit(0 if result.wasSuccessful() else 1)
PY
      brc=$?
      "$PYTHON" -I "$conformance_dir/unittest_report.py" "$breport" "$brc" "MQTT 3.1.1 binding" \
        > "$tmp/mqtt-binding.cases" 2> "$tmp/mqtt-binding-parse.err" || true
      awk -F '|' '$1 == "pass" { printf "pass|mqtt binding %s (%s cases)|\n", $3, $2 }
                  $1 == "fail" { printf "fail|mqtt binding %s|%s\n", $3, $4 }' "$tmp/mqtt-binding.cases" >> "$p_cases"
    fi
  fi

  p_end "$clients"
}

# =========================================================================
# 8. JMAP (curl + Python urllib.request / http.client)
# =========================================================================
run_jmap() {
  p_begin jmap
  if [ -z "$CURL_BASE" ] || [ -z "$PYTHON" ]; then
    p_fail "jmap tools present" "curl='$CURL_BASE' python3='$PYTHON'"
    p_end "missing"
    return
  fi
  cv="$(tool_ver_curl "$CURL_BASE")"
  pv="$(tool_ver_python "$PYTHON")"
  base="http://$host:$HTTP_PORT"

  code="$(run_to 15 "$CURL_BASE" -sS --noproxy '*' -o "$tmp/jmap-wk.json" -w '%{http_code}' "$base/.well-known/jmap" 2> /dev/null || true)"
  [ "$code" = 200 ] && grep -q 'urn:ietf:params:jmap:core' "$tmp/jmap-wk.json" &&
    p_pass "curl GET /.well-known/jmap" || p_fail "curl GET /.well-known/jmap" "code='$code'"

  printf '{"using":["urn:ietf:params:jmap:core"],"methodCalls":[["Core/echo",{"x":1},"e0"]]}' > "$tmp/jmap-echo.json"
  code="$(run_to 15 "$CURL_BASE" -sS --noproxy '*' -X POST -H 'content-type: application/json' \
    --data-binary "@$tmp/jmap-echo.json" -o "$tmp/jmap-echo.out" -w '%{http_code}' "$base/jmap/api" 2> /dev/null || true)"
  [ "$code" = 200 ] && grep -q '"Core/echo"' "$tmp/jmap-echo.out" &&
    p_pass "curl POST /jmap/api Core/echo" || p_fail "curl POST /jmap/api Core/echo" "code='$code'"

  run_to 30 "$PYTHON" -I - "$host" "$HTTP_PORT" "$run_id" > "$tmp/jmap-py.cases" 2> "$tmp/jmap-py.err" << 'PY'
import http.client, json, sys, urllib.error, urllib.request
host, port, run_id = sys.argv[1], int(sys.argv[2]), sys.argv[3]
base = "http://%s:%d" % (host, port)
CORE = "urn:ietf:params:jmap:core"
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

def emit(ok, name, detail=""):
    print("%s|%s|%s" % ("pass" if ok else "fail", name, str(detail).replace("|", "/")[:220]))

def req(method, path, body=None, headers=None):
    r = urllib.request.Request(base + path, data=body, headers=dict(headers or {}), method=method)
    try:
        with OPENER.open(r, timeout=10) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()

def api(calls, using=(CORE,), extra=None, created_ids=None):
    body = {"using": list(using), "methodCalls": calls}
    if created_ids is not None: body["createdIds"] = created_ids
    hdrs = {"Content-Type": "application/json"}
    if extra: hdrs.update(extra)
    st, rh, raw = req("POST", "/jmap/api", json.dumps(body).encode(), hdrs)
    return st, rh, json.loads(raw.decode())

try:
    s1 = json.loads(req("GET", "/.well-known/jmap")[2].decode())
    s2 = json.loads(req("GET", "/jmap/session")[2].decode())
    emit(s1["state"] == s2["state"] and CORE in s1["capabilities"], "python GET /jmap/session matches /.well-known/jmap")
except Exception as e:
    emit(False, "python GET /jmap/session matches /.well-known/jmap", repr(e))

try:
    acct = run_id + "-jmap"
    cids = {"tmp": "real"}
    st, _, doc = api([
        ["Core/echo", {"ok": True}, "e0"],
        ["Balance/deposit", {"accountId": acct, "amount": 7}, "c1"],
        ["Balance/deposit", {"accountId": acct, "#amount": {"resultOf": "c1", "name": "Balance/deposit", "path": "/balance"}}, "c2"],
        ["Balance/touch", {"accountId": acct}, "c3"],
        ["Balance/get", {"accountId": acct}, "c4"],
        ["Balance/total", {"accountId": acct}, "c5"],
        ["Balance/withdraw", {"accountId": acct, "amount": 99}, "c6"],
        ["Balance/unknown", {"accountId": acct}, "c7"],
        ["Balance/deposit", {"amount": 1}, "c8"],
        ["Core/echo", {"end": 1}, "c9"],
    ], created_ids=cids)
    mr = doc["methodResponses"]
    ok = (
        st == 200
        and doc.get("createdIds") == cids
        and mr[0] == ["Core/echo", {"ok": True}, "e0"]
        and mr[1] == ["Balance/deposit", {"balance": 7}, "c1"]
        and mr[2] == ["Balance/deposit", {"balance": 14}, "c2"]
        and mr[3] == ["Balance/touch", {"balance": 14}, "c3"]
        and mr[4] == ["Balance/get", {"balance": 14}, "c4"]
        and mr[5][0] == "Balance/total" and mr[5][1]["total"] >= 14
        and mr[6][0] == "error" and mr[6][1] == {"type": "overdrawn", "balance": 14, "wanted": 99}
        and mr[7][0] == "error" and mr[7][1]["type"] == "unknownMethod"
        and mr[8][0] == "error" and mr[8][1]["type"] == "invalidArguments"
        and mr[9] == ["Core/echo", {"end": 1}, "c9"]
    )
    emit(ok, "python JMAP Core/echo, Balance/*, #amount, rejection, batch continuation, createdIds", mr)
except Exception as e:
    emit(False, "python JMAP Core/echo, Balance/*, #amount, rejection, batch continuation, createdIds", repr(e))

try:
    acct = run_id + "-jmap-idem"
    h = {"Idempotency-Key": "iop-jmap-" + run_id}
    _, _, d1 = api([["Balance/deposit", {"accountId": acct, "amount": 11}, "i1"]], extra=h)
    _, _, d2 = api([["Balance/deposit", {"accountId": acct, "amount": 11}, "i1"]], extra=h)
    emit(d1["methodResponses"][0][1] == {"balance": 11} and d2["methodResponses"][0][1] == {"balance": 11},
         "python JMAP Idempotency-Key dedup", (d1, d2))
except Exception as e:
    emit(False, "python JMAP Idempotency-Key dedup", repr(e))

try:
    conn = http.client.HTTPConnection(host, port, timeout=10)
    conn.request("POST", "/jmap/api", body=b'{"using":[],"methodCalls":[]}')
    r0 = conn.getresponse(); b0 = json.loads(r0.read().decode()); conn.close()
    st1, _, r1 = req("POST", "/jmap/api", b"{bad", {"Content-Type": "application/json"})
    st2, _, r2 = req("POST", "/jmap/api", b'{"using":["urn:ietf:params:jmap:core"]}', {"Content-Type": "application/json"})
    st3, _, r3 = req("POST", "/jmap/api", b'{"using":["urn:example:nope"],"methodCalls":[]}', {"Content-Type": "application/json"})
    ok = (
        r0.status == 400 and b0["type"].endswith(":notJSON")
        and st1 == 400 and json.loads(r1)["type"].endswith(":notJSON")
        and st2 == 400 and json.loads(r2)["type"].endswith(":notRequest")
        and st3 == 400 and json.loads(r3)["type"].endswith(":unknownCapability")
    )
    emit(ok, "python JMAP 400 notJSON/notRequest/unknownCapability", (r0.status, st1, st2, st3))
except Exception as e:
    emit(False, "python JMAP 400 notJSON/notRequest/unknownCapability", repr(e))

try:
    acct = run_id + "-jmap-blob"
    blob = b"\x00jmap-iop-" + run_id.encode() + b"\xff"
    st, _, raw = req("POST", "/jmap/upload/%s/" % acct, blob, {"Content-Type": "application/octet-stream"})
    info = json.loads(raw.decode())
    bid = info["blobId"]
    st2, rh2, got = req("GET", "/jmap/download/%s/%s/data.bin" % (acct, bid))
    emit(st == 201 and info["size"] == len(blob) and st2 == 200 and got == blob and "immutable" in rh2.get("cache-control", ""),
         "python JMAP /jmap/upload and /jmap/download round-trip", (st, st2, len(got)))
except Exception as e:
    emit(False, "python JMAP /jmap/upload and /jmap/download round-trip", repr(e))
PY
  p_append "$tmp/jmap-py.cases"
  p_end "curl $cv, python3 $pv"
}

# =========================================================================
# 9. SMTP (Python smtplib against --smtp, --smtps, --mail-accept + --mail-http)
# =========================================================================
run_smtp() {
  p_begin smtp
  if [ -z "$PYTHON" ]; then
    p_fail "python3 present" "python3 not found"
    p_end "missing"
    return
  fi
  pv="$(tool_ver_python "$PYTHON")"
  run_to 30 "$PYTHON" -I - "$host" "$SMTP_PORT" "$SMTPS_PORT" "$MAIL_PORT" "$MAIL_HTTP_PORT" "$run_id" > "$tmp/smtp.cases" 2> "$tmp/smtp.err" << 'PY'
import hashlib, re, smtplib, socket, ssl, sys, time, urllib.error, urllib.request
host, smtp_p, smtps_p, mail_p, mail_http_p = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])
run_id = sys.argv[6]
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

def emit(ok, name, detail=""):
    print("%s|%s|%s" % ("pass" if ok else "fail", name, str(detail).replace("|", "/")[:220]))

def http_get(path):
    try:
        with OPENER.open("http://%s:%d%s" % (host, mail_http_p, path), timeout=10) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()

def wait_count(mb, want):
    end = time.time() + 10
    while True:
        st, b = http_get("/q/count?key=" + mb)
        if st == 200 and int(b) == want:
            return
        if time.time() > end:
            raise AssertionError("count for %s stayed %r (wanted %d)" % (mb, b, want))
        time.sleep(0.05)

try:
    with smtplib.SMTP(host, smtp_p, timeout=10) as s:
        s.ehlo()
        assert not s.has_extn("auth"), "AUTH offered before TLS"
        code, _ = s.docmd("AUTH", "PLAIN AHNtaXRoQGNsaWVudC50ZXN0AHRva2VuLTE=")
        assert code == 502, code
        assert s.has_extn("starttls")
        assert s.starttls(context=ctx)[0] == 220
        s.ehlo()
        assert s.has_extn("auth")
        assert s.quit()[0] == 221
    emit(True, "SMTP STARTTLS and AUTH gating")
except Exception as e:
    emit(False, "SMTP STARTTLS and AUTH gating", repr(e))

try:
    with smtplib.SMTP_SSL(host, smtps_p, timeout=10, context=ctx) as s:
        s.ehlo()
        assert s.has_extn("auth")
        assert s.login("smith@client.test", "token-1")[0] == 235
        assert s.quit()[0] == 221
    emit(True, "SMTPS implicit TLS and AUTH PLAIN")
except Exception as e:
    emit(False, "SMTPS implicit TLS and AUTH PLAIN", repr(e))

try:
    mb = "iop-%s@example.test" % run_id
    content = b"Subject: iop " + run_id.encode() + b"\r\n\r\n.dot\r\n..two\r\n.\r\nend\r\n"
    wire = b"Subject: iop " + run_id.encode() + b"\r\n\r\n..dot\r\n...two\r\n..\r\nend\r\n.\r\n"
    with smtplib.SMTP(host, mail_p, timeout=10) as s:
        s.ehlo()
        assert s.starttls(context=ctx)[0] == 220
        s.ehlo()
        try:
            s.login("smith@client.test", "wrong")
            raise AssertionError("wrong password accepted")
        except smtplib.SMTPAuthenticationError as err:
            assert err.smtp_code == 535, err.smtp_code
        assert s.login("smith@client.test", "token-1")[0] == 235
        assert s.mail("a@client.test")[0] == 250
        assert s.rcpt(mb)[0] == 250
        assert s.docmd("DATA")[0] == 354
        s.send(wire)
        code, text = s.getreply()
        assert code == 250 and re.match(rb"2\.0\.0 OK \d+:\d+$", text.strip()), (code, text)
        s.quit()
    wait_count(mb, 1)
    st, blob = http_get("/blobs/%s-%d" % (hashlib.sha256(content).hexdigest(), len(content)))
    emit(st == 200 and blob == content, "mail mode 535/235 auth, dot-stuffed 250 delivery, count and unstuffed blob", (st, len(blob)))
except Exception as e:
    emit(False, "mail mode 535/235 auth, dot-stuffed 250 delivery, count and unstuffed blob", repr(e))

try:
    mb = "nobody-%s@example.test" % run_id
    with smtplib.SMTP(host, mail_p, timeout=10) as s:
        s.ehlo()
        assert s.mail("a@client.test")[0] == 250
        assert s.rcpt(mb)[0] == 250
        assert s.docmd("DATA")[0] == 354
        s.send(b"Subject: closed\r\n\r\nhi\r\n.\r\n")
        code, _ = s.getreply()
        assert code == 550, code
        s.quit()
    emit(True, "mail mode closed mailbox returns 550")
except Exception as e:
    emit(False, "mail mode closed mailbox returns 550", repr(e))
PY
  p_append "$tmp/smtp.cases"
  p_end "python3 $pv (smtplib)"
}

# =========================================================================
# 10. Native ZRW1 (Python socket + ssl ALPN zr1)
# =========================================================================
run_native() {
  p_begin native
  if [ -z "$PYTHON" ]; then
    p_fail "python3 present" "python3 not found"
    p_end "missing"
    return
  fi
  pv="$(tool_ver_python "$PYTHON")"
  run_to 30 "$PYTHON" -I - "$host" "$NATIVE_PORT" "$HTTPS_PORT" "$run_id" > "$tmp/native.cases" 2> "$tmp/native.err" << 'PY'
import hashlib, socket, ssl, struct, sys
host, native_port, tls_port, run_id = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]

def emit(ok, name, detail=""):
    print("%s|%s|%s" % ("pass" if ok else "fail", name, str(detail).replace("|", "/")[:220]))

def put_var(n):
    out = bytearray()
    while n >= 0x80:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)

def read_var(buf, pos):
    val = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, pos
        shift += 7

def put_bytes(b):
    return put_var(len(b)) + b

def read_bytes(buf, pos):
    ln, pos = read_var(buf, pos)
    return buf[pos:pos + ln], pos + ln

def recv_exact(sock, n):
    out = bytearray()
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            raise AssertionError("socket closed after %d/%d bytes" % (len(out), n))
        out.extend(chunk)
    return bytes(out)

def send_frame(sock, kind, body):
    sock.sendall(struct.pack("<IB", 1 + len(body), kind) + body)

def recv_frame(sock):
    hdr = recv_exact(sock, 5)
    ln, kind = struct.unpack("<IB", hdr)
    body = recv_exact(sock, ln - 1) if ln > 1 else b""
    return kind, body

def encode_msg(kind, req, name=b"", key=b"", cred=b"", payload=b"", idem=None):
    flags = 1 if idem is not None else 0
    out = bytearray([kind, flags])
    out.extend(put_var(req))
    if idem is not None:
        out.extend(idem.to_bytes(16, "little"))
    out.extend(put_bytes(name))
    out.extend(put_bytes(key))
    out.extend(put_bytes(cred))
    out.extend(put_bytes(payload))
    return bytes(out)

def decode_outbound(body):
    pos = 0
    tag = body[pos]; pos += 1
    req, pos = read_var(body, pos)
    if tag in (1, 3):
        pos += 12
        data, _ = read_bytes(body, pos)
        return tag, req, data
    if tag == 2:
        data, _ = read_bytes(body, pos)
        return tag, req, data
    if tag in (5, 13):
        return tag, req, b""
    if tag == 7:
        _, pos = read_bytes(body, pos)
        pos += 12
        data, _ = read_bytes(body, pos)
        return tag, req, data
    if tag == 12:
        _, pos = read_bytes(body, pos)
        pos += 12
        _, pos = read_var(body, pos)
        data, _ = read_bytes(body, pos)
        return tag, req, data
    if tag == 10:
        h = body[pos:pos + 32]; pos += 32
        ln = struct.unpack("<Q", body[pos:pos + 8])[0]
        return tag, req, (h, ln)
    if tag == 11:
        h = body[pos:pos + 32]; pos += 32
        ln = struct.unpack("<Q", body[pos:pos + 8])[0]; pos += 8
        data, _ = read_bytes(body, pos)
        return tag, req, (h, ln, data)
    return tag, req, body[pos:]

def next_outbounds(sock):
    while True:
        kind, body = recv_frame(sock)
        if kind == 1:
            return [decode_outbound(body)]
        if kind == 7:
            cnt = struct.unpack("<H", body[:2])[0]
            pos = 2
            res = []
            for _ in range(cnt):
                entry, pos = read_bytes(body, pos)
                res.append(decode_outbound(entry))
            return res
        raise AssertionError("unexpected frame kind %d" % kind)

def run_session(sock, label):
    sock.settimeout(10)
    # Preface + ClientHello (version=2, caps=CAP_BATCHES|CAP_NOT_LEADER|CAP_MARKS=19, max_frame=1MiB+16KiB)
    sock.sendall(b"ZRW1")
    hello = b"ZRHI" + struct.pack("<BII", 2, 19, (1 << 20) + (16 << 10))
    send_frame(sock, 4, hello)
    kind, body = recv_frame(sock)
    assert kind == 8 and body[0] >= 2, (kind, body[:8])

    # PING / PONG
    send_frame(sock, 4, b"ping-iop")
    kind, body = recv_frame(sock)
    assert kind == 4 and body == b"ping-iop", (kind, body)

    key = (run_id + "-" + label).encode()
    # Subscribe -> Subscribed
    send_frame(sock, 1, encode_msg(4, 1, key=key))
    obs = next_outbounds(sock)
    assert any(t in (5, 13) and r == 1 for t, r, _ in obs), obs

    # Command deposit (with idem) -> Accepted + live Push
    send_frame(sock, 1, encode_msg(1, 2, name=b"deposit", key=key, payload=b"21", idem=0xABCD))
    got_acc = got_push = False
    while not (got_acc and got_push):
        for t, r, d in next_outbounds(sock):
            if t == 1 and r == 2 and d == b"21":
                got_acc = True
            elif t in (7, 12) and d == b"deposited 21":
                got_push = True

    # Query balance -> Answer
    send_frame(sock, 1, encode_msg(2, 3, name=b"balance", key=key))
    got_ans = False
    for t, r, d in next_outbounds(sock):
        if t == 3 and r == 3 and d == b"21":
            got_ans = True
    assert got_ans

    # STORE_BLOB + LOAD_BLOB
    blob = b"\x00native-blob-" + key + b"\xff"
    send_frame(sock, 2, struct.pack("<QH", 4, 0) + blob)
    stored = None
    for t, r, d in next_outbounds(sock):
        if t == 10 and r == 4:
            stored = d
    assert stored is not None
    bhash, blen = stored
    assert blen == len(blob) and bhash == hashlib.sha256(blob).digest()
    send_frame(sock, 3, struct.pack("<Q", 5) + bhash + struct.pack("<QH", blen, 0))
    loaded = None
    for t, r, d in next_outbounds(sock):
        if t == 11 and r == 5:
            loaded = d
    assert loaded == (bhash, blen, blob), loaded

try:
    with socket.create_connection((host, native_port), timeout=10) as s:
        run_session(s, "tcp")
    emit(True, "ZRW1 TCP hello, ping, sub+cmd+push, query, blob round-trip")
except Exception as e:
    emit(False, "ZRW1 TCP hello, ping, sub+cmd+push, query, blob round-trip", repr(e))

try:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(["zr1"])
    with socket.create_connection((host, tls_port), timeout=10) as raw:
        with ctx.wrap_socket(raw, server_hostname="localhost") as s:
            assert s.selected_alpn_protocol() == "zr1", s.selected_alpn_protocol()
            run_session(s, "tls")
    emit(True, "ZRW1 TLS (ALPN zr1) hello, ping, sub+cmd+push, query, blob round-trip")
except Exception as e:
    emit(False, "ZRW1 TLS (ALPN zr1) hello, ping, sub+cmd+push, query, blob round-trip", repr(e))
PY
  p_append "$tmp/native.cases"
  p_end "python3 $pv (socket/ssl)"
}

for p in "$@"; do
  "run_$p"
done

# Verify server remained alive and healthy at the end.
if ! kill -0 "$server" 2> /dev/null; then
  echo "interop: server exited before completion; end of server.log:" >&2
  tail -n 25 "$tmp/server.log" >&2
  overall=1
elif [ -n "$CURL_BASE" ]; then
  hcode="$(run_to 10 "$CURL_BASE" -sS --noproxy '*' -o "$tmp/final-healthz.json" -w '%{http_code}' "http://$host:$HTTP_PORT/healthz" 2> /dev/null || true)"
  if [ "$hcode" != 200 ] || ! grep -q '"status":"ok"' "$tmp/final-healthz.json" || ! grep -q '"dead_edges":\[\]' "$tmp/final-healthz.json"; then
    echo "interop: final /healthz check failed (code=$hcode): $(cat "$tmp/final-healthz.json" 2> /dev/null)" >&2
    overall=1
  fi
elif [ -n "$PYTHON" ]; then
  if ! run_to 10 "$PYTHON" -I - "$host" "$HTTP_PORT" << 'PY'
import sys, urllib.request
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
with opener.open("http://%s:%s/healthz" % (sys.argv[1], sys.argv[2]), timeout=10) as r:
    body = r.read().decode("utf-8", "replace")
    sys.exit(0 if r.status == 200 and '"status":"ok"' in body and '"dead_edges":[]' in body else 1)
PY
  then
    echo "interop: final /healthz check failed (python)" >&2
    overall=1
  fi
fi

exit "$overall"
