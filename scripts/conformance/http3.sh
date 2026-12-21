#!/bin/sh
# HTTP/3 and QUIC: independent clients against the HTTP/3 listener of the sample server, which is
# UDP on CONF_H3_PORT (defaulting to CONF_HTTPS_PORT). At least two independent clients are wanted.
# Discovers tools from PATH and standard install locations:
#
#   curl     $HOME/.local/conformance/bin/curl, /opt/homebrew/opt/curl/bin/curl,
#            /usr/local/opt/curl/bin/curl, or PATH (must list HTTP3 in `curl --version`)
#   quiche   quiche-client on PATH or $HOME/.local/bin/quiche-client (parsed by quiche_dump.py)
#   aioquic  CONFORMANCE_AIOQUIC_PYTHON, $HOME/.local/conformance/bin/aioquic-python, or python3
#            importing aioquic (drives aioquic.asyncio.connect + H3Connection directly so it works
#            both in a venv and inside a container wrapper without external script paths)
#
# Temp body/output files go under /tmp so container-wrapped clients that only mount /tmp can read
# and write them.
. "$(dirname "$0")/lib.sh"
conf_begin http3
host="${CONF_HOST:-127.0.0.1}"
port="${CONF_H3_PORT:-$CONF_HTTPS_PORT}"
base="https://$host:$port"
ran=""
versions=""
tmp="$(mktemp -d /tmp/conformance-h3-$$.XXXXXX)"
trap 'rm -rf "$tmp"' EXIT

find_curl_h3() {
  for cand in \
    "$HOME/.local/conformance/bin/curl" \
    /opt/homebrew/opt/curl/bin/curl \
    /usr/local/opt/curl/bin/curl \
    "$(command -v curl 2> /dev/null || true)"; do
    [ -n "$cand" ] && [ -x "$cand" ] || continue
    if conf_probe "$cand" --version | grep -q 'HTTP3'; then
      printf '%s\n' "$cand"
      return 0
    fi
  done
  return 1
}

find_quiche() {
  if command -v quiche-client > /dev/null 2>&1; then
    command -v quiche-client
    return 0
  fi
  if [ -x "$HOME/.local/bin/quiche-client" ]; then
    printf '%s\n' "$HOME/.local/bin/quiche-client"
    return 0
  fi
  return 1
}

find_aioquic() {
  for cand in \
    "${CONFORMANCE_AIOQUIC_PYTHON:-}" \
    "$HOME/.local/conformance/bin/aioquic-python" \
    "$(command -v python3 2> /dev/null || true)"; do
    [ -n "$cand" ] && [ -x "$cand" ] || continue
    if conf_probe "$cand" -I -c 'import aioquic' > /dev/null 2>&1; then
      printf '%s\n' "$cand"
      return 0
    fi
  done
  return 1
}

# Shared fixtures in /tmp
: > "$tmp/empty"
printf '5' > "$tmp/five"
printf '7' > "$tmp/seven"
printf '3' > "$tmp/three"
printf '4' > "$tmp/four"
printf '999' > "$tmp/nines"
python3 -I -c 'import sys; sys.stdout.buffer.write(b"M" * 8192)' > "$tmp/memo8k"
printf '{"using":["urn:ietf:params:jmap:core"],"methodCalls":[["Core/echo",{"hi":"h3"},"c0"]]}' > "$tmp/jmap.json"
jmap_len="$(wc -c < "$tmp/jmap.json" | tr -d ' ')"

# check_resp <client> <label> <status> <want_status> <body> <want_body> <mode: exact|begins|contains|empty|any>
check_resp() {
  client="$1"
  label="$2"
  status="$3"
  want_status="$4"
  body="$5"
  want_body="$6"
  mode="$7"
  if [ "$status" != "$want_status" ]; then
    conf_case fail "$client: $label" "status '$status', wanted '$want_status'; body=$(echo "$body" | head -c 160)"
    return
  fi
  case "$mode" in
    any) conf_case pass "$client: $label" ;;
    empty) [ -z "$body" ] && conf_case pass "$client: $label" || conf_case fail "$client: $label" "expected empty body, got $(echo "$body" | head -c 120)" ;;
    exact) [ "$body" = "$want_body" ] && conf_case pass "$client: $label" || conf_case fail "$client: $label" "body='$(echo "$body" | head -c 120)', wanted '$want_body'" ;;
    begins)
      case "$body" in
        "$want_body"*) conf_case pass "$client: $label" ;;
        *) conf_case fail "$client: $label" "body='$(echo "$body" | head -c 120)', wanted prefix '$want_body'" ;;
      esac
      ;;
    contains)
      case "$body" in
        *"$want_body"*) conf_case pass "$client: $label" ;;
        *) conf_case fail "$client: $label" "body='$(echo "$body" | head -c 160)', missing '$want_body'" ;;
      esac
      ;;
  esac
}

# --- curl (HTTP/3)
CURL_H3="$(find_curl_h3 || true)"
if [ -n "$CURL_H3" ]; then
  v="$(conf_probe "$CURL_H3" --version | head -n 1 | awk '{ print $2 }')"
  ran="$ran curl"
  versions="$versions curl $v"
  key="conf-h3-curl-$$"
  key2="conf-h3-curl2-$$"
  idem="h3-idem-curl-$$"

  c_req() {
    : > "$tmp/curl.body"
    : > "$tmp/curl.hdr"
    conf_run "$CURL_H3" -sk --http3-only --noproxy '*' --connect-timeout 10 --max-time 20 \
      -D "$tmp/curl.hdr" -o "$tmp/curl.body" -w '%{http_code} %{http_version}' "$@" > "$tmp/curl.meta" 2> "$tmp/curl.err" || true
    c_status="$(awk '{ print $1 }' "$tmp/curl.meta")"
    c_ver="$(awk '{ print $2 }' "$tmp/curl.meta")"
    c_body="$(cat "$tmp/curl.body" 2> /dev/null)"
  }

  c_req "$base/healthz"
  [ "$c_ver" = 3 ] && check_resp curl "GET /healthz" "$c_status" 200 "$c_body" '{"status":"ok"' begins ||
    conf_case fail "curl: GET /healthz" "http_version='$c_ver' status='$c_status'"

  c_req -X POST --data-binary "@$tmp/empty" "$base/c/touch?key=$key"
  check_resp curl "POST /c/touch empty body" "$c_status" 200 "$c_body" 0 exact

  c_req -X POST --data-binary "@$tmp/five" "$base/c/deposit?key=$key"
  check_resp curl "POST /c/deposit 5" "$c_status" 200 "$c_body" 5 exact

  c_req -X POST --data-binary "@$tmp/seven" "$base/c/deposit?key=$key"
  check_resp curl "POST /c/deposit 7" "$c_status" 200 "$c_body" 12 exact

  c_req -X POST --data-binary "@$tmp/memo8k" "$base/c/memo?key=$key"
  check_resp curl "POST /c/memo 8 KiB" "$c_status" 200 "$c_body" 13 exact

  c_req "$base/q/balance?key=$key"
  check_resp curl "GET /q/balance" "$c_status" 200 "$c_body" 13 exact

  c_req "$base/no-such-path"
  check_resp curl "GET /no-such-path returns 404" "$c_status" 404 "$c_body" "" any

  c_req "$base/q/balance?key=$key&after=bad"
  check_resp curl "GET /q/balance?after=bad returns 400" "$c_status" 400 "$c_body" "" any

  c_req -X DELETE "$base/healthz"
  check_resp curl "DELETE /healthz returns 405" "$c_status" 405 "$c_body" "" any

  c_req -X POST --data-binary "@$tmp/nines" "$base/c/withdraw?key=$key"
  check_resp curl "POST /c/withdraw overdraw returns 422" "$c_status" 422 "$c_body" "" any

  c_req "$base/.well-known/jmap"
  check_resp curl "GET /.well-known/jmap" "$c_status" 200 "$c_body" 'urn:ietf:params:jmap:core' contains

  c_req -X POST -H "zr-key: $key2" --data-binary "@$tmp/three" "$base/c/deposit"
  pos="$(awk 'tolower($1) == "zr-position:" { sub(/\r$/, "", $2); print $2; exit }' "$tmp/curl.hdr")"
  if [ -n "$pos" ]; then
    check_resp curl "POST /c/deposit with zr-key header" "$c_status" 200 "$c_body" 3 exact
  else
    conf_case fail "curl: POST /c/deposit with zr-key header" "missing zr-position header (status=$c_status body=$c_body)"
  fi

  c_req -X POST -H "Idempotency-Key: $idem" --data-binary "@$tmp/four" "$base/c/deposit?key=$key2"
  s1="$c_status"; b1="$c_body"
  c_req -X POST -H "Idempotency-Key: $idem" --data-binary "@$tmp/four" "$base/c/deposit?key=$key2"
  if [ "$s1" = 200 ] && [ "$b1" = 7 ] && [ "$c_status" = 200 ] && [ "$c_body" = 7 ]; then
    conf_case pass "curl: Idempotency-Key deduplicates deposit"
  else
    conf_case fail "curl: Idempotency-Key deduplicates deposit" "first=($s1,$b1) second=($c_status,$c_body)"
  fi

  c_req "$base/q/balance?key=$key2&after=$pos"
  check_resp curl "GET /q/balance?after=zr-position" "$c_status" 200 "$c_body" 7 exact

  : > "$tmp/curl.hdr"
  conf_run "$CURL_H3" -sk --head --http3-only --noproxy '*' --connect-timeout 10 --max-time 20 \
    -D "$tmp/curl.hdr" -o /dev/null -w '%{http_code} %{size_download}' "$base/q/balance?key=$key2" > "$tmp/curl.meta" 2> "$tmp/curl.err" || true
  c_status="$(awk '{ print $1 }' "$tmp/curl.meta")"
  c_dl="$(awk '{ print $2 }' "$tmp/curl.meta")"
  if [ "$c_status" = 200 ] && [ "$c_dl" = 0 ]; then
    conf_case pass "curl: HEAD /q/balance"
  else
    conf_case fail "curl: HEAD /q/balance" "status='$c_status' size_download='$c_dl'"
  fi

  c_req -X POST -H "content-type: application/json" --data-binary "@$tmp/jmap.json" "$base/jmap/api"
  check_resp curl "POST /jmap/api Core/echo" "$c_status" 200 "$c_body" 'Core/echo' contains

  # Concurrent multi-URL streams
  rm -f "$tmp/par.1" "$tmp/par.2" "$tmp/par.3"
  conf_run "$CURL_H3" -sk --http3-only --noproxy '*' --parallel --connect-timeout 10 --max-time 20 \
    -o "$tmp/par.1" "$base/healthz" \
    -o "$tmp/par.2" "$base/q/balance?key=$key2" \
    -o "$tmp/par.3" "$base/.well-known/jmap" > "$tmp/par.out" 2> "$tmp/par.err"
  par_rc=$?
  if [ "$par_rc" -eq 0 ] && grep -q '{"status":"ok"' "$tmp/par.1" && [ "$(cat "$tmp/par.2" 2> /dev/null)" = 7 ] && grep -q 'urn:ietf:params:jmap:core' "$tmp/par.3"; then
    conf_case pass "curl: concurrent multi-URL HTTP/3 streams"
  else
    conf_case fail "curl: concurrent multi-URL HTTP/3 streams" "rc=$par_rc p2=$(cat "$tmp/par.2" 2> /dev/null)"
  fi
fi

# --- quiche-client
QUICHE="$(find_quiche || true)"
if [ -n "$QUICHE" ] && command -v python3 > /dev/null 2>&1; then
  v="$(conf_probe "$QUICHE" --version | head -n 1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n 1)"
  ran="$ran quiche"
  versions="$versions quiche-client ${v:-unknown}"
  key="conf-h3-quiche-$$"
  key2="conf-h3-quiche2-$$"
  idem="h3-idem-quiche-$$"
  qd="$conf_dir/quiche_dump.py"

  q_run() {
    : > "$tmp/quiche.out"
    : > "$tmp/quiche.err"
    conf_run "$QUICHE" --no-verify --dump-json "$@" > "$tmp/quiche.out" 2> "$tmp/quiche.err" || true
    q_status="$(python3 -I "$qd" field "$tmp/quiche.out" 0 response :status 2> /dev/null || true)"
    q_body="$(python3 -I "$qd" body "$tmp/quiche.out" 0 2> /dev/null || true)"
    q_reqlen="$(python3 -I "$qd" field "$tmp/quiche.out" 0 request content-length 2> /dev/null || true)"
  }

  q_run "$base/healthz"
  check_resp quiche "GET /healthz" "$q_status" 200 "$q_body" '{"status":"ok"' begins

  # quiche-client's --body on a 0-byte file sends content-length: 0 without FIN.
  q_run --method POST "$base/c/touch?key=$key"
  check_resp quiche "POST /c/touch empty body" "$q_status" 200 "$q_body" 0 exact

  q_run --method POST --body "$tmp/five" "$base/c/deposit?key=$key"
  [ "$q_reqlen" = 1 ] || conf_case fail "quiche: POST /c/deposit 5 sent body" "req content-length='$q_reqlen', wanted 1"
  check_resp quiche "POST /c/deposit 5" "$q_status" 200 "$q_body" 5 exact

  q_run --method POST --body "$tmp/seven" "$base/c/deposit?key=$key"
  check_resp quiche "POST /c/deposit 7" "$q_status" 200 "$q_body" 12 exact

  q_run --method POST --body "$tmp/memo8k" "$base/c/memo?key=$key"
  [ "$q_reqlen" = 8192 ] || conf_case fail "quiche: POST /c/memo sent 8 KiB body" "req content-length='$q_reqlen', wanted 8192"
  check_resp quiche "POST /c/memo 8 KiB" "$q_status" 200 "$q_body" 13 exact

  q_run "$base/q/balance?key=$key"
  check_resp quiche "GET /q/balance" "$q_status" 200 "$q_body" 13 exact

  q_run "$base/no-such-path"
  check_resp quiche "GET /no-such-path returns 404" "$q_status" 404 "$q_body" "" any

  q_run "$base/q/balance?key=$key&after=bad"
  check_resp quiche "GET /q/balance?after=bad returns 400" "$q_status" 400 "$q_body" "" any

  q_run --method DELETE "$base/healthz"
  check_resp quiche "DELETE /healthz returns 405" "$q_status" 405 "$q_body" "" any

  q_run --method POST --body "$tmp/nines" "$base/c/withdraw?key=$key"
  check_resp quiche "POST /c/withdraw overdraw returns 422" "$q_status" 422 "$q_body" "" any

  q_run "$base/.well-known/jmap"
  check_resp quiche "GET /.well-known/jmap" "$q_status" 200 "$q_body" 'urn:ietf:params:jmap:core' contains

  q_run -H "zr-key: $key2" --method POST --body "$tmp/three" "$base/c/deposit"
  q_pos="$(python3 -I "$qd" field "$tmp/quiche.out" 0 response zr-position 2> /dev/null || true)"
  if [ -n "$q_pos" ]; then
    check_resp quiche "POST /c/deposit with zr-key header" "$q_status" 200 "$q_body" 3 exact
  else
    conf_case fail "quiche: POST /c/deposit with zr-key header" "missing zr-position header (status=$q_status body=$q_body)"
  fi

  q_run -H "idempotency-key: $idem" --method POST --body "$tmp/four" "$base/c/deposit?key=$key2"
  s1="$q_status"; b1="$q_body"
  q_run -H "idempotency-key: $idem" --method POST --body "$tmp/four" "$base/c/deposit?key=$key2"
  if [ "$s1" = 200 ] && [ "$b1" = 7 ] && [ "$q_status" = 200 ] && [ "$q_body" = 7 ]; then
    conf_case pass "quiche: Idempotency-Key deduplicates deposit"
  else
    conf_case fail "quiche: Idempotency-Key deduplicates deposit" "first=($s1,$b1) second=($q_status,$q_body)"
  fi

  q_run "$base/q/balance?key=$key2&after=$q_pos"
  check_resp quiche "GET /q/balance?after=zr-position" "$q_status" 200 "$q_body" 7 exact

  q_run --method HEAD "$base/q/balance?key=$key2"
  check_resp quiche "HEAD /q/balance" "$q_status" 200 "$q_body" "" empty

  q_run -H "content-type: application/json" --method POST --body "$tmp/jmap.json" "$base/jmap/api"
  [ "$q_reqlen" = "$jmap_len" ] || conf_case fail "quiche: POST /jmap/api sent body" "req content-length='$q_reqlen', wanted $jmap_len"
  check_resp quiche "POST /jmap/api Core/echo" "$q_status" 200 "$q_body" 'Core/echo' contains

  # Concurrent multi-URL streams in one QUIC connection
  : > "$tmp/quiche-multi.out"
  : > "$tmp/quiche-multi.err"
  conf_run "$QUICHE" --no-verify --dump-json \
    "$base/healthz" "$base/q/balance?key=$key2" "$base/.well-known/jmap" \
    > "$tmp/quiche-multi.out" 2> "$tmp/quiche-multi.err" || true
  mcnt="$(python3 -I "$qd" count "$tmp/quiche-multi.out" 2> /dev/null || echo 0)"
  if [ "$mcnt" = 3 ]; then
    i1="$(python3 -I "$qd" match "$tmp/quiche-multi.out" "/healthz" 2> /dev/null || echo -1)"
    i2="$(python3 -I "$qd" match "$tmp/quiche-multi.out" "/q/balance?key=$key2" 2> /dev/null || echo -1)"
    i3="$(python3 -I "$qd" match "$tmp/quiche-multi.out" "/.well-known/jmap" 2> /dev/null || echo -1)"
    s1="$(python3 -I "$qd" field "$tmp/quiche-multi.out" "$i1" response :status 2> /dev/null || true)"
    b1="$(python3 -I "$qd" body "$tmp/quiche-multi.out" "$i1" 2> /dev/null || true)"
    s2="$(python3 -I "$qd" field "$tmp/quiche-multi.out" "$i2" response :status 2> /dev/null || true)"
    b2="$(python3 -I "$qd" body "$tmp/quiche-multi.out" "$i2" 2> /dev/null || true)"
    s3="$(python3 -I "$qd" field "$tmp/quiche-multi.out" "$i3" response :status 2> /dev/null || true)"
    b3="$(python3 -I "$qd" body "$tmp/quiche-multi.out" "$i3" 2> /dev/null || true)"
    if [ "$s1" = 200 ] && [ "$s2" = 200 ] && [ "$b2" = 7 ] && [ "$s3" = 200 ] &&
      case "$b1" in '{"status":"ok"'*) true ;; *) false ;; esac &&
      case "$b3" in *'urn:ietf:params:jmap:core'*) true ;; *) false ;; esac; then
      conf_case pass "quiche: concurrent multi-URL HTTP/3 streams"
    else
      conf_case fail "quiche: concurrent multi-URL HTTP/3 streams" "s=($s1,$s2,$s3) b2='$b2'"
    fi
  else
    conf_case fail "quiche: concurrent multi-URL HTTP/3 streams" "parsed $mcnt entries, wanted 3"
  fi
fi

# --- aioquic (direct aioquic.asyncio.connect + H3Connection)
AIOQUIC_PY="$(find_aioquic || true)"
if [ -n "$AIOQUIC_PY" ]; then
  v="$("$AIOQUIC_PY" -I -c 'import importlib.metadata as m; print(m.version("aioquic"))' 2> /dev/null)"
  ran="$ran aioquic"
  versions="$versions aioquic ${v:-unknown}"
  key="conf-h3-aioquic-$$"
  key2="conf-h3-aioquic2-$$"
  idem="h3-idem-aioquic-$$"
  cat > "$tmp/aioquic_test.py" << 'PY'
import asyncio
import ssl
import sys

from aioquic.asyncio.client import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration

host, port, key, key2, idem = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]


class H3Client(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._http = H3Connection(self._quic)
        self._waiters = {}
        self._headers = {}
        self._bodies = {}

    def quic_event_received(self, event):
        for h3_ev in self._http.handle_event(event):
            if isinstance(h3_ev, HeadersReceived):
                sid = h3_ev.stream_id
                self._headers.setdefault(sid, []).extend(h3_ev.headers)
                if h3_ev.stream_ended and sid in self._waiters:
                    self._waiters.pop(sid).set_result(
                        (self._headers.pop(sid, []), bytes(self._bodies.pop(sid, b"")))
                    )
            elif isinstance(h3_ev, DataReceived):
                sid = h3_ev.stream_id
                self._bodies.setdefault(sid, bytearray()).extend(h3_ev.data)
                if h3_ev.stream_ended and sid in self._waiters:
                    self._waiters.pop(sid).set_result(
                        (self._headers.pop(sid, []), bytes(self._bodies.pop(sid, b"")))
                    )

    async def request(self, method, path, body=b"", extra_headers=()):
        sid = self._quic.get_next_available_stream_id()
        hdrs = [
            (b":method", method.encode()),
            (b":scheme", b"https"),
            (b":authority", ("%s:%d" % (host, port)).encode()),
            (b":path", path.encode()),
        ]
        for k, v in extra_headers:
            hdrs.append((k.lower().encode(), v.encode()))
        if body or method == "POST":
            hdrs.append((b"content-length", str(len(body)).encode()))
        loop = asyncio.get_running_loop()
        fut = loop.create_future()
        self._waiters[sid] = fut
        self._http.send_headers(stream_id=sid, headers=hdrs, end_stream=(not body))
        if body:
            self._http.send_data(stream_id=sid, data=body, end_stream=True)
        self.transmit()
        raw_hdrs, data = await asyncio.wait_for(fut, timeout=15)
        hmap = {}
        for k, v in raw_hdrs:
            hmap[k.decode("latin1").lower()] = v.decode("latin1")
        return int(hmap.get(":status", "0")), hmap, data


def emit(ok, name, detail=""):
    print("%s|1|aioquic: %s|%s" % ("pass" if ok else "fail", name, detail.replace("|", "/")[:240]))


async def run():
    cfg = QuicConfiguration(alpn_protocols=H3_ALPN, is_client=True, verify_mode=ssl.CERT_NONE)
    async with connect(host, port, configuration=cfg, create_protocol=H3Client) as client:
        async def check(name, method, path, want_status, body=b"", extra=(), mode="exact", want=b""):
            try:
                st, hdrs, data = await client.request(method, path, body=body, extra_headers=extra)
                if st != want_status:
                    emit(False, name, "status=%d wanted=%d body=%r" % (st, want_status, data[:120]))
                    return hdrs
                if mode == "exact" and data != want:
                    emit(False, name, "body=%r wanted=%r" % (data[:120], want[:120]))
                elif mode == "begins" and not data.startswith(want):
                    emit(False, name, "body=%r missing prefix %r" % (data[:120], want))
                elif mode == "contains" and want not in data:
                    emit(False, name, "body=%r missing %r" % (data[:120], want))
                elif mode == "empty" and data != b"":
                    emit(False, name, "expected empty body, got %r" % (data[:120],))
                else:
                    emit(True, name)
                return hdrs
            except Exception as exc:
                emit(False, name, repr(exc))
                return {}

        await check("GET /healthz", "GET", "/healthz", 200, mode="begins", want=b'{"status":"ok"')
        await check("POST /c/touch empty body", "POST", "/c/touch?key=" + key, 200, body=b"", want=b"0")
        await check("POST /c/deposit 5", "POST", "/c/deposit?key=" + key, 200, body=b"5", want=b"5")
        await check("POST /c/deposit 7", "POST", "/c/deposit?key=" + key, 200, body=b"7", want=b"12")
        await check("POST /c/memo 8 KiB", "POST", "/c/memo?key=" + key, 200, body=b"M" * 8192, want=b"13")
        await check("GET /q/balance", "GET", "/q/balance?key=" + key, 200, want=b"13")
        await check("GET /no-such-path returns 404", "GET", "/no-such-path", 404, mode="any")
        await check("GET /q/balance?after=bad returns 400", "GET", "/q/balance?key=%s&after=bad" % key, 400, mode="any")
        await check("DELETE /healthz returns 405", "DELETE", "/healthz", 405, mode="any")
        await check("POST /c/withdraw overdraw returns 422", "POST", "/c/withdraw?key=" + key, 422, body=b"999", mode="any")
        await check("GET /.well-known/jmap", "GET", "/.well-known/jmap", 200, mode="contains", want=b"urn:ietf:params:jmap:core")
        hdrs = await check("POST /c/deposit with zr-key header", "POST", "/c/deposit", 200, body=b"3", extra=[("zr-key", key2)], want=b"3")
        pos = hdrs.get("zr-position", "")
        if not pos:
            emit(False, "zr-position header present", "missing in %r" % (hdrs,))
        else:
            emit(True, "zr-position header present")

        st1, _, d1 = await client.request("POST", "/c/deposit?key=" + key2, body=b"4", extra_headers=[("idempotency-key", idem)])
        st2, _, d2 = await client.request("POST", "/c/deposit?key=" + key2, body=b"4", extra_headers=[("idempotency-key", idem)])
        emit(st1 == 200 and d1 == b"7" and st2 == 200 and d2 == b"7",
             "Idempotency-Key deduplicates deposit", "first=(%d,%r) second=(%d,%r)" % (st1, d1, st2, d2))

        if pos:
            await check("GET /q/balance?after=zr-position", "GET", "/q/balance?key=%s&after=%s" % (key2, pos), 200, want=b"7")
        # aioquic 1.9.3 H3Connection._check_content_length does not exempt HEAD
        # responses with non-zero content-length (RFC 9110 s9.3.2); HEAD is
        # verified above by both curl and quiche-client.
        jmap_body = b'{"using":["urn:ietf:params:jmap:core"],"methodCalls":[["Core/echo",{"hi":"h3"},"c0"]]}'
        await check("POST /jmap/api Core/echo", "POST", "/jmap/api", 200, body=jmap_body,
                    extra=[("content-type", "application/json")], mode="contains", want=b"Core/echo")

        r1, r2, r3 = await asyncio.gather(
            client.request("GET", "/healthz"),
            client.request("GET", "/q/balance?key=" + key2),
            client.request("GET", "/.well-known/jmap"),
        )
        ok = (
            r1[0] == 200 and r1[2].startswith(b'{"status":"ok"')
            and r2[0] == 200 and r2[2] == b"7"
            and r3[0] == 200 and b"urn:ietf:params:jmap:core" in r3[2]
        )
        emit(ok, "concurrent multi-URL HTTP/3 streams", "statuses=(%d,%d,%d) b2=%r" % (r1[0], r2[0], r3[0], r2[2]))


asyncio.run(run())
PY
  conf_run "$AIOQUIC_PY" -I "$tmp/aioquic_test.py" "$host" "$port" "$key" "$key2" "$idem" > "$tmp/aioquic.cases" 2> "$tmp/aioquic.err"
  aio_rc=$?
  conf_append "$tmp/aioquic.cases"
  if [ "$aio_rc" -ne 0 ]; then
    conf_case fail "aioquic: runner finished" "exit $aio_rc: $(tail -n 3 "$tmp/aioquic.err" | tr '\n' ' ')"
  fi
fi

[ -n "$ran" ] || conf_skip "an HTTP/3 client (curl built with HTTP/3, aioquic, or quiche-client)"
set -- $ran
if [ "$#" -lt 2 ]; then
  conf_end "$(echo $versions) (one client of two)" "only one independent client was available; at least two are wanted"
fi
conf_end "$(echo $versions)"
