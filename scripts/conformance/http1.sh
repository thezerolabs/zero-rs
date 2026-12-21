#!/bin/sh
# HTTP/1.1: curl --http1.1 plus Python http.client and raw socket checks against the plain HTTP
# listener (CONF_HTTP_PORT) and HTTPS listener (CONF_HTTPS_PORT) of the sample server.
#
# Covers persistent keep-alive reuse, pipelining, HTTP/1.0 framing, Content-Length and chunked
# bodies (with chunk extensions and trailers), Expect: 100-continue, bare LF request head vs chunk
# size line, RFC 9112 framing refusals, CONNECT (501), unknown HTTP version (505), Idempotency-Key
# deduplication, zr-position + after= read-your-writes, blobs round-trip, and SSE + Last-Event-ID.
#
# Needs curl and python3. Without either, the script is skipped.
. "$(dirname "$0")/lib.sh"
conf_begin http1

find_curl() {
  for cand in \
    "$HOME/.local/conformance/bin/curl" \
    /opt/homebrew/opt/curl/bin/curl \
    /usr/local/opt/curl/bin/curl; do
    if [ -x "$cand" ]; then
      printf '%s\n' "$cand"
      return 0
    fi
  done
  command -v curl 2> /dev/null || return 1
}

CURL="$(find_curl || true)"
[ -n "$CURL" ] || conf_skip curl
command -v python3 > /dev/null 2>&1 || conf_skip python3

curl_ver="$(conf_probe "$CURL" --version | head -n 1 | awk '{ print $2 }')"
py_ver="$(python3 --version 2>&1 | sed 's/^Python //')"
host="${CONF_HOST:-127.0.0.1}"
http_port="$CONF_HTTP_PORT"
https_port="$CONF_HTTPS_PORT"
h3_port="${CONF_H3_PORT:-$https_port}"
base="http://$host:$http_port"
sbase="https://$host:$https_port"
tmp="$(mktemp -d /tmp/conformance-h1-$$.XXXXXX)"
trap 'rm -rf "$tmp"' EXIT

# curl_req <out-body> <out-hdr> <curl args...>: prints "<status> <http_version>".
curl_req() {
  body_f="$1"
  hdr_f="$2"
  shift 2
  : > "$body_f"
  : > "$hdr_f"
  conf_run "$CURL" -sS --http1.1 --noproxy '*' --connect-timeout 10 --max-time 20 \
    -D "$hdr_f" -o "$body_f" -w '%{http_code} %{http_version}' "$@" 2> "$tmp/curl.err" || true
}

run_id="h1-$$-$(date +%s)"

# 1. GET /healthz + alt-svc over HTTP/1.1
meta="$(curl_req "$tmp/body" "$tmp/hdr" "$base/healthz")"
code="$(echo "$meta" | awk '{ print $1 }')"
ver="$(echo "$meta" | awk '{ print $2 }')"
body="$(cat "$tmp/body")"
if [ "$code" = 200 ] && [ "$ver" = "1.1" ] && case "$body" in '{"status":"ok"'*) true ;; *) false ;; esac; then
  conf_case pass "curl: GET /healthz over HTTP/1.1"
else
  conf_case fail "curl: GET /healthz over HTTP/1.1" "status=$code ver=$ver body=$(echo "$body" | head -c 160)"
fi

if grep -qi "^alt-svc:.*h3=\":$h3_port\"" "$tmp/hdr"; then
  conf_case pass "curl: GET /healthz advertises alt-svc h3=:$h3_port"
else
  conf_case fail "curl: GET /healthz advertises alt-svc h3=:$h3_port" "hdr=$(tr '\r\n' ' ' < "$tmp/hdr" | head -c 200)"
fi

# 2. Deposit + zr-position + read-your-writes after=
k1="$run_id-main"
meta="$(curl_req "$tmp/body" "$tmp/hdr" -X POST -d 5 "$base/c/deposit?key=$k1")"
code="$(echo "$meta" | awk '{ print $1 }')"
body="$(cat "$tmp/body")"
pos="$(awk 'tolower($1) == "zr-position:" { sub(/\r$/, "", $2); print $2; exit }' "$tmp/hdr")"
if [ "$code" = 200 ] && [ "$body" = 5 ] && [ -n "$pos" ]; then
  conf_case pass "curl: POST /c/deposit returns balance and zr-position"
else
  conf_case fail "curl: POST /c/deposit returns balance and zr-position" "status=$code body=$body pos=$pos"
fi

meta="$(curl_req "$tmp/body" "$tmp/hdr" "$base/q/balance?key=$k1&after=$pos")"
code="$(echo "$meta" | awk '{ print $1 }')"
body="$(cat "$tmp/body")"
if [ "$code" = 200 ] && [ "$body" = 5 ]; then
  conf_case pass "curl: GET /q/balance?after= reads committed deposit"
else
  conf_case fail "curl: GET /q/balance?after= reads committed deposit" "status=$code body=$body"
fi

# 3. zr-key header routing + chunked body
meta="$(curl_req "$tmp/body" "$tmp/hdr" -X POST -H "zr-key: $k1" -H "Transfer-Encoding: chunked" -d 3 "$base/c/deposit")"
code="$(echo "$meta" | awk '{ print $1 }')"
body="$(cat "$tmp/body")"
if [ "$code" = 200 ] && [ "$body" = 8 ]; then
  conf_case pass "curl: POST /c/deposit with zr-key header and chunked body"
else
  conf_case fail "curl: POST /c/deposit with zr-key header and chunked body" "status=$code body=$body"
fi

# 4. Expect: 100-continue
meta="$(curl_req "$tmp/body" "$tmp/hdr" -X POST -H "Expect: 100-continue" -d 2 "$base/c/deposit?key=$k1")"
code="$(echo "$meta" | awk '{ print $1 }')"
body="$(cat "$tmp/body")"
if [ "$code" = 200 ] && [ "$body" = 10 ] && grep -qi '^HTTP/1\.1 100' "$tmp/hdr"; then
  conf_case pass "curl: POST /c/deposit with Expect: 100-continue"
else
  conf_case fail "curl: POST /c/deposit with Expect: 100-continue" "status=$code body=$body hdr=$(tr '\r\n' ' ' < "$tmp/hdr" | head -c 160)"
fi

# 5. Idempotency-Key deduplication (text key and 32-hex key)
idem_text="idem-$run_id"
m1="$(curl_req "$tmp/b1" "$tmp/h1" -X POST -H "Idempotency-Key: $idem_text" -d 7 "$base/c/deposit?key=$k1")"
m2="$(curl_req "$tmp/b2" "$tmp/h2" -X POST -H "Idempotency-Key: $idem_text" -d 7 "$base/c/deposit?key=$k1")"
c1="$(echo "$m1" | awk '{ print $1 }')"
c2="$(echo "$m2" | awk '{ print $1 }')"
b1="$(cat "$tmp/b1")"
b2="$(cat "$tmp/b2")"
if [ "$c1" = 200 ] && [ "$c2" = 200 ] && [ "$b1" = 17 ] && [ "$b2" = 17 ]; then
  conf_case pass "curl: Idempotency-Key deduplicates text key"
else
  conf_case fail "curl: Idempotency-Key deduplicates text key" "c1=$c1 b1=$b1 c2=$c2 b2=$b2"
fi

idem_hex="$(printf '%032x' "$$")"
m1="$(curl_req "$tmp/b1" "$tmp/h1" -X POST -H "Idempotency-Key: $idem_hex" -d 4 "$base/c/deposit?key=$k1")"
m2="$(curl_req "$tmp/b2" "$tmp/h2" -X POST -H "Idempotency-Key: $idem_hex" -d 4 "$base/c/deposit?key=$k1")"
c1="$(echo "$m1" | awk '{ print $1 }')"
c2="$(echo "$m2" | awk '{ print $1 }')"
b1="$(cat "$tmp/b1")"
b2="$(cat "$tmp/b2")"
if [ "$c1" = 200 ] && [ "$c2" = 200 ] && [ "$b1" = 21 ] && [ "$b2" = 21 ]; then
  conf_case pass "curl: Idempotency-Key deduplicates 32-hex key"
else
  conf_case fail "curl: Idempotency-Key deduplicates 32-hex key" "c1=$c1 b1=$b1 c2=$c2 b2=$b2"
fi

# 6. 422, 404, 405
meta="$(curl_req "$tmp/body" "$tmp/hdr" -X POST -d 999 "$base/c/withdraw?key=$k1")"
code="$(echo "$meta" | awk '{ print $1 }')"
[ "$code" = 422 ] && conf_case pass "curl: overdraw returns 422" || conf_case fail "curl: overdraw returns 422" "status=$code"

meta="$(curl_req "$tmp/body" "$tmp/hdr" "$base/no-such-route")"
code="$(echo "$meta" | awk '{ print $1 }')"
[ "$code" = 404 ] && conf_case pass "curl: unknown path returns 404" || conf_case fail "curl: unknown path returns 404" "status=$code"

meta="$(curl_req "$tmp/body" "$tmp/hdr" -X DELETE "$base/healthz")"
code="$(echo "$meta" | awk '{ print $1 }')"
if [ "$code" = 405 ] && grep -qi '^allow:' "$tmp/hdr"; then
  conf_case pass "curl: DELETE /healthz returns 405 with allow"
else
  conf_case fail "curl: DELETE /healthz returns 405 with allow" "status=$code"
fi

# 7. Blobs round-trip
printf '\000\001hello-h1-%s\377' "$run_id" > "$tmp/blob.in"
meta="$(curl_req "$tmp/blob.meta" "$tmp/hdr" -X POST --data-binary "@$tmp/blob.in" "$base/blobs")"
code="$(echo "$meta" | awk '{ print $1 }')"
blob_id="$(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))["id"])' "$tmp/blob.meta" 2> /dev/null || true)"
if [ "$code" = 201 ] && [ -n "$blob_id" ]; then
  meta2="$(curl_req "$tmp/blob.out" "$tmp/hdr" "$base/blobs/$blob_id")"
  code2="$(echo "$meta2" | awk '{ print $1 }')"
  if [ "$code2" = 200 ] && cmp -s "$tmp/blob.in" "$tmp/blob.out"; then
    conf_case pass "curl: POST /blobs and GET /blobs/{id} round-trip"
  else
    conf_case fail "curl: POST /blobs and GET /blobs/{id} round-trip" "get status=$code2 or byte mismatch"
  fi
else
  conf_case fail "curl: POST /blobs and GET /blobs/{id} round-trip" "post status=$code id=$blob_id"
fi

# 8. HTTPS over HTTP/1.1
k_tls="$run_id-tls"
meta="$(curl_req "$tmp/body" "$tmp/hdr" -k "$sbase/healthz")"
code="$(echo "$meta" | awk '{ print $1 }')"
ver="$(echo "$meta" | awk '{ print $2 }')"
if [ "$code" = 200 ] && [ "$ver" = "1.1" ]; then
  meta2="$(curl_req "$tmp/body" "$tmp/hdr" -k -X POST -d 9 "$sbase/c/deposit?key=$k_tls")"
  meta3="$(curl_req "$tmp/body" "$tmp/hdr" -k "$sbase/q/balance?key=$k_tls")"
  if [ "$(echo "$meta2" | awk '{ print $1 }')" = 200 ] && [ "$(echo "$meta3" | awk '{ print $1 }')" = 200 ] && [ "$(cat "$tmp/body")" = 9 ]; then
    conf_case pass "curl: HTTPS HTTP/1.1 healthz, deposit, balance"
  else
    conf_case fail "curl: HTTPS HTTP/1.1 healthz, deposit, balance" "m2=$meta2 m3=$meta3 body=$(cat "$tmp/body")"
  fi
else
  conf_case fail "curl: HTTPS HTTP/1.1 healthz, deposit, balance" "healthz meta=$meta"
fi

# 9. Python http.client and raw RFC 9112 framing checks
conf_run python3 -I - "$host" "$http_port" "$run_id" > "$tmp/py.cases" 2> "$tmp/py.err" << 'PY'
import http.client
import socket
import sys

host = sys.argv[1]
port = int(sys.argv[2])
run_id = sys.argv[3]
TIMEOUT = 10


def case(name, fn):
    try:
        fn()
        print("pass|1|%s|" % name)
    except Exception as exc:
        msg = " ".join(repr(exc).split()).replace("|", "/")[:280]
        print("fail|1|%s|%s" % (name, msg))


def raw_exchange(payload, wait_close=True):
    with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
        sock.settimeout(TIMEOUT)
        sock.sendall(payload)
        chunks = []
        while True:
            try:
                data = sock.recv(4096)
            except socket.timeout:
                break
            if not data:
                break
            chunks.append(data)
            if not wait_close and b"\r\n\r\n" in b"".join(chunks):
                break
        return b"".join(chunks)


def status_of(raw):
    line = raw.split(b"\r\n", 1)[0]
    parts = line.split(b" ", 2)
    if len(parts) < 2:
        raise AssertionError("no HTTP status line in %r" % (raw[:120],))
    return parts[0], int(parts[1])


def read_http_head(sock, buf):
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            raise AssertionError("EOF before response head; buf=%r" % (buf,))
        buf += chunk
    head, rest = buf.split(b"\r\n\r\n", 1)
    lines = head.decode("iso-8859-1").split("\r\n")
    status = int(lines[0].split(" ", 2)[1])
    headers = {}
    for line in lines[1:]:
        k, v = line.split(":", 1)
        headers[k.strip().lower()] = v.strip()
    return status, headers, rest


def read_http_response(sock, buf):
    status, headers, rest = read_http_head(sock, buf)
    if "content-length" in headers:
        need = int(headers["content-length"])
        while len(rest) < need:
            chunk = sock.recv(4096)
            if not chunk:
                raise AssertionError("EOF in response body")
            rest += chunk
        return status, headers, rest[:need], rest[need:]
    raise AssertionError("expected content-length in %r" % (headers,))


def read_sse_event(sock, buf, want_data_substr=None):
    while True:
        while b"\n\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                raise AssertionError("SSE closed early; buf=%r" % (buf,))
            buf += chunk
        block, buf = buf.split(b"\n\n", 1)
        text = block.decode("utf-8", "replace")
        if text.startswith(":"):
            continue
        eid = None
        ev = None
        data_lines = []
        for line in text.split("\n"):
            if line.startswith("id:"):
                eid = line[3:].strip()
            elif line.startswith("event:"):
                ev = line[6:].strip()
            elif line.startswith("data:"):
                data_lines.append(line[5:].lstrip(" "))
        data = "\n".join(data_lines)
        if want_data_substr is None or want_data_substr in data:
            return eid, ev, data, buf


def test_keepalive():
    k = "%s-ka" % run_id
    conn = http.client.HTTPConnection(host, port, timeout=TIMEOUT)
    try:
        conn.request("GET", "/healthz")
        r = conn.getresponse()
        r.read()
        assert r.status == 200 and conn.sock is not None
        fd1 = conn.sock.fileno()

        conn.request("POST", "/c/deposit?key=" + k, body=b"6")
        r = conn.getresponse()
        b = r.read()
        assert r.status == 200 and b == b"6", (r.status, b)
        assert conn.sock.fileno() == fd1

        conn.request("GET", "/q/balance?key=" + k)
        r = conn.getresponse()
        b = r.read()
        assert r.status == 200 and b == b"6", (r.status, b)
        assert conn.sock.fileno() == fd1
    finally:
        conn.close()


def test_pipelining():
    k = "%s-pipe" % run_id
    conn = http.client.HTTPConnection(host, port, timeout=TIMEOUT)
    conn.request("POST", "/c/deposit?key=" + k, body=b"12")
    r = conn.getresponse()
    assert r.status == 200 and r.read() == b"12"
    conn.close()

    with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
        req = (
            ("GET /healthz HTTP/1.1\r\nHost: %s:%d\r\n\r\n" % (host, port)).encode()
            + ("GET /q/balance?key=%s HTTP/1.1\r\nHost: %s:%d\r\nConnection: close\r\n\r\n" % (k, host, port)).encode()
        )
        sock.sendall(req)
        s1, _, b1, rest = read_http_response(sock, b"")
        s2, _, b2, _ = read_http_response(sock, rest)
        assert s1 == 200 and b1.startswith(b'{"status":"ok"'), (s1, b1[:80])
        assert s2 == 200 and b2 == b"12", (s2, b2)


def test_http10():
    raw = raw_exchange(
        ("GET /healthz HTTP/1.0\r\nHost: %s:%d\r\n\r\n" % (host, port)).encode()
    )
    ver, code = status_of(raw)
    assert ver in (b"HTTP/1.0", b"HTTP/1.1") and code == 200, (ver, code)
    assert b"connection: close" in raw.lower(), raw
    assert b"transfer-encoding: chunked" not in raw.lower()
    assert b'{"status":"ok"' in raw


def test_content_length():
    k = "%s-cl" % run_id
    raw = raw_exchange(
        (
            "POST /c/deposit?key=%s HTTP/1.1\r\nHost: %s:%d\r\nContent-Length: 2\r\nConnection: close\r\n\r\n19"
            % (k, host, port)
        ).encode()
    )
    _, code = status_of(raw)
    assert code == 200 and raw.endswith(b"\r\n\r\n19"), raw


def test_chunked_ext_trailer():
    k = "%s-chunk" % run_id
    req = (
        "POST /c/deposit?key=%s HTTP/1.1\r\n"
        "Host: %s:%d\r\n"
        "Transfer-Encoding: chunked\r\n"
        "Trailer: X-Checksum\r\n"
        "Connection: close\r\n\r\n"
        "1;ext=val\r\n8\r\n0\r\nX-Checksum: ok\r\n\r\n" % (k, host, port)
    ).encode()
    raw = raw_exchange(req)
    _, code = status_of(raw)
    assert code == 200 and raw.endswith(b"\r\n\r\n8"), raw


def test_expect_100_raw():
    k = "%s-100" % run_id
    with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
        sock.settimeout(TIMEOUT)
        head = (
            "POST /c/deposit?key=%s HTTP/1.1\r\n"
            "Host: %s:%d\r\n"
            "Content-Length: 2\r\n"
            "Expect: 100-continue\r\n"
            "Connection: close\r\n\r\n" % (k, host, port)
        ).encode()
        sock.sendall(head)
        interim, _, rest = read_http_head(sock, b"")
        assert interim == 100, interim
        sock.sendall(b"23")
        final, _, body, _ = read_http_response(sock, rest)
        assert final == 200 and body == b"23", (final, body)


def test_bare_lf_head():
    raw = raw_exchange(
        ("GET /healthz HTTP/1.1\nHost: %s:%d\nConnection: close\n\n" % (host, port)).encode()
    )
    _, code = status_of(raw)
    assert code == 200 and b'{"status":"ok"' in raw, raw[:160]


def test_bare_lf_chunk_size_refused():
    k = "%s-barelf" % run_id
    req = (
        "POST /c/deposit?key=%s HTTP/1.1\r\n"
        "Host: %s:%d\r\n"
        "Transfer-Encoding: chunked\r\n\r\n"
        "1\n5\r\n0\r\n\r\n" % (k, host, port)
    ).encode()
    raw = raw_exchange(req)
    _, code = status_of(raw)
    assert code == 400, (code, raw[:160])


def expect_status(payload, want):
    raw = raw_exchange(payload)
    _, code = status_of(raw)
    assert code == want, "got %d, wanted %d; raw=%r" % (code, want, raw[:160])


def test_sse_and_last_event_id():
    k = "%s-sse" % run_id
    with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
        sock.settimeout(TIMEOUT)
        sock.sendall(
            (
                "GET /sub?key=%s HTTP/1.1\r\nHost: %s:%d\r\nAccept: text/event-stream\r\n\r\n"
                % (k, host, port)
            ).encode()
        )
        status, headers, rest = read_http_head(sock, b"")
        assert status == 200, status
        assert "text/event-stream" in headers.get("content-type", ""), headers
        open_id, open_ev, _, rest = read_sse_event(sock, rest)
        assert open_id and open_ev is None, (open_id, open_ev)

        conn = http.client.HTTPConnection(host, port, timeout=TIMEOUT)
        conn.request("POST", "/c/deposit?key=" + k, body=b"5")
        r = conn.getresponse()
        assert r.status == 200 and r.read() == b"5"
        conn.close()

        live_id, live_ev, live_data, _ = read_sse_event(sock, rest, "deposited 5")
        assert live_id and live_ev == "push" and live_data == "deposited 5", (live_id, live_ev, live_data)

    # Offline deposit, then reconnect with Last-Event-ID
    conn = http.client.HTTPConnection(host, port, timeout=TIMEOUT)
    conn.request("POST", "/c/deposit?key=" + k, body=b"7")
    r = conn.getresponse()
    assert r.status == 200 and r.read() == b"12"
    conn.close()

    with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
        sock.settimeout(TIMEOUT)
        sock.sendall(
            (
                "GET /sub?key=%s HTTP/1.1\r\nHost: %s:%d\r\nAccept: text/event-stream\r\nLast-Event-ID: %s\r\n\r\n"
                % (k, host, port, live_id)
            ).encode()
        )
        status, _, rest = read_http_head(sock, b"")
        assert status == 200, status
        _, ev, data, _ = read_sse_event(sock, rest, "deposited 7")
        assert ev == "push" and data == "deposited 7", (ev, data)

    # Bad Accept -> 406
    conn = http.client.HTTPConnection(host, port, timeout=TIMEOUT)
    conn.request("GET", "/sub?key=" + k, headers={"Accept": "application/json"})
    r = conn.getresponse()
    r.read()
    conn.close()
    assert r.status == 406, r.status


case("python: persistent keep-alive socket reuse", test_keepalive)
case("python: pipelined requests answered in order", test_pipelining)
case("python: HTTP/1.0 response framing without chunked", test_http10)
case("python: exact Content-Length request framing", test_content_length)
case("python: chunked request with extension and trailer", test_chunked_ext_trailer)
case("python: Expect: 100-continue before body", test_expect_100_raw)
case("python: bare LF ends request head lines", test_bare_lf_head)
case("python: bare LF chunk size line refused 400", test_bare_lf_chunk_size_refused)
case("python: RFC 9112 CL+TE refused 400", lambda: expect_status(
    ("POST /c/deposit?key=%s-r1 HTTP/1.1\r\nHost: %s:%d\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n1\r\n0\r\n\r\n" % (run_id, host, port)).encode(), 400))
case("python: RFC 9112 duplicate differing CL refused 400", lambda: expect_status(
    ("POST /c/deposit?key=%s-r2 HTTP/1.1\r\nHost: %s:%d\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n12" % (run_id, host, port)).encode(), 400))
case("python: RFC 9112 non-numeric CL refused 400", lambda: expect_status(
    ("POST /c/deposit?key=%s-r3 HTTP/1.1\r\nHost: %s:%d\r\nContent-Length: abc\r\n\r\n" % (run_id, host, port)).encode(), 400))
case("python: RFC 9112 TE not ending in chunked refused 400", lambda: expect_status(
    ("POST /c/deposit?key=%s-r4 HTTP/1.1\r\nHost: %s:%d\r\nTransfer-Encoding: gzip\r\n\r\n" % (run_id, host, port)).encode(), 400))
case("python: RFC 9112 TE in HTTP/1.0 refused 400", lambda: expect_status(
    ("GET /healthz HTTP/1.0\r\nHost: %s:%d\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n" % (host, port)).encode(), 400))
case("python: missing Host refused 400", lambda: expect_status(b"GET /healthz HTTP/1.1\r\n\r\n", 400))
case("python: duplicate Host refused 400", lambda: expect_status(b"GET /healthz HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", 400))
case("python: invalid header field name refused 400", lambda: expect_status(
    ("GET /healthz HTTP/1.1\r\nHost: %s:%d\r\nBad Header: 1\r\n\r\n" % (host, port)).encode(), 400))
case("python: CONNECT returns 501", lambda: expect_status(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n", 501))
case("python: HTTP/2.0 request line returns 505", lambda: expect_status(
    ("GET /healthz HTTP/2.0\r\nHost: %s:%d\r\n\r\n" % (host, port)).encode(), 505))
case("python: SSE live push, Last-Event-ID catch-up, and 406", test_sse_and_last_event_id)
PY
py_rc=$?
conf_append "$tmp/py.cases"
if [ "$py_rc" -ne 0 ]; then
  conf_case fail "python: HTTP/1.1 runner finished" "exit $py_rc: $(tail -n 3 "$tmp/py.err" | tr '\n' ' ')"
fi

conf_end "curl $curl_ver, python3 $py_ver"
