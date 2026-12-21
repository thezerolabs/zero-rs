#!/bin/sh
# JMAP (RFC 8620 core envelope): curl and Python urllib.request/http.client checks against the
# sample server's plain HTTP listener (CONF_HTTP_PORT).
#
# Covers /.well-known/jmap, /jmap/session, HEAD, 405, 404, 413, Core/echo, Balance/* commands and
# queries, valid and invalid # result references, overdrawn rejection, unknownMethod +
# invalidArguments batch continuation, Idempotency-Key deduplication, createdIds echoing,
# notJSON / notRequest / unknownCapability / limit 400 problem details, and /jmap/upload +
# /jmap/download blob round-trips.
#
# Needs curl and python3. Without either, the script is skipped.
. "$(dirname "$0")/lib.sh"
conf_begin jmap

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
port="$CONF_HTTP_PORT"
base="http://$host:$port"
tmp="$(mktemp -d /tmp/conformance-jmap-$$.XXXXXX)"
trap 'rm -rf "$tmp"' EXIT
run_id="jmap-$$-$(date +%s)"

# Quick curl smoke checks against /.well-known/jmap and POST /jmap/api Core/echo
code="$(conf_run "$CURL" -sS --noproxy '*' --connect-timeout 10 --max-time 20 -o "$tmp/wk.json" -w '%{http_code}' "$base/.well-known/jmap" 2> "$tmp/curl.err" || true)"
if [ "$code" = 200 ] && grep -q 'urn:ietf:params:jmap:core' "$tmp/wk.json"; then
  conf_case pass "curl: GET /.well-known/jmap"
else
  conf_case fail "curl: GET /.well-known/jmap" "status=$code body=$(head -c 160 "$tmp/wk.json")"
fi

printf '{"using":["urn:ietf:params:jmap:core"],"methodCalls":[["Core/echo",{"ping":"curl"},"e0"]]}' > "$tmp/echo.json"
code="$(conf_run "$CURL" -sS --noproxy '*' --connect-timeout 10 --max-time 20 -X POST -H 'content-type: application/json' \
  --data-binary "@$tmp/echo.json" -o "$tmp/echo.out" -w '%{http_code}' "$base/jmap/api" 2> "$tmp/curl.err" || true)"
if [ "$code" = 200 ] && grep -q '"Core/echo"' "$tmp/echo.out" && grep -q '"ping":"curl"' "$tmp/echo.out"; then
  conf_case pass "curl: POST /jmap/api Core/echo"
else
  conf_case fail "curl: POST /jmap/api Core/echo" "status=$code body=$(head -c 160 "$tmp/echo.out")"
fi

# Full RFC 8620 matrix via Python urllib.request / http.client
conf_run python3 -I - "$host" "$port" "$run_id" > "$tmp/py.cases" 2> "$tmp/py.err" << 'PY'
import http.client
import json
import sys
import urllib.error
import urllib.request

host = sys.argv[1]
port = int(sys.argv[2])
run_id = sys.argv[3]
base = "http://%s:%d" % (host, port)
CORE = "urn:ietf:params:jmap:core"
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
TIMEOUT = 15


def case(name, fn):
    try:
        fn()
        print("pass|1|%s|" % name)
    except Exception as exc:
        msg = " ".join(repr(exc).split()).replace("|", "/")[:280]
        print("fail|1|%s|%s" % (name, msg))


def req(method, path, body=None, headers=None):
    hdrs = dict(headers or {})
    r = urllib.request.Request(base + path, data=body, headers=hdrs, method=method)
    try:
        with OPENER.open(r, timeout=TIMEOUT) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()


def jmap_call(method_calls, using=(CORE,), extra_headers=None, created_ids=None):
    payload = {"using": list(using), "methodCalls": method_calls}
    if created_ids is not None:
        payload["createdIds"] = created_ids
    hdrs = {"Content-Type": "application/json"}
    if extra_headers:
        hdrs.update(extra_headers)
    st, rh, raw = req("POST", "/jmap/api", json.dumps(payload).encode("utf-8"), hdrs)
    return st, rh, (json.loads(raw.decode("utf-8")) if raw else None)


def get_session():
    st, _, raw = req("GET", "/jmap/session")
    assert st == 200, st
    return json.loads(raw.decode("utf-8"))


session_cache = {}


def test_session():
    st1, h1, raw1 = req("GET", "/.well-known/jmap")
    st2, h2, raw2 = req("GET", "/jmap/session")
    assert st1 == 200 and st2 == 200, (st1, st2)
    s1 = json.loads(raw1.decode("utf-8"))
    s2 = json.loads(raw2.decode("utf-8"))
    for key in ("capabilities", "accounts", "primaryAccounts", "apiUrl", "uploadUrl", "downloadUrl", "state"):
        assert key in s1, "missing %s" % key
    assert CORE in s1["capabilities"]
    assert s1["state"] == s2["state"], (s1["state"], s2["state"])
    assert "no-store" in h1.get("cache-control", ""), h1
    session_cache.update(s1)


def test_head_405_404():
    for path in ("/.well-known/jmap", "/jmap/session"):
        st, _, raw = req("HEAD", path)
        assert st == 200 and raw == b"", (path, st, raw)
    st, h, _ = req("POST", "/.well-known/jmap")
    assert st == 405 and "GET" in h.get("allow", ""), (st, h)
    st, _, _ = req("POST", "/.well-known/jmap", b"{}", {"Content-Type": "application/json"})
    assert st == 413, st
    st, h, _ = req("GET", "/jmap/api")
    assert st == 405 and "POST" in h.get("allow", ""), (st, h)
    st, _, _ = req("GET", "/jmap/no-such-resource")
    assert st == 404, st


def test_echo_and_created_ids():
    cids = {"tmp1": "real1", "tmp2": "real2"}
    st, _, doc = jmap_call([["Core/echo", {"hello": [1, 2, 3]}, "e1"]], created_ids=cids)
    assert st == 200, (st, doc)
    assert doc["methodResponses"] == [["Core/echo", {"hello": [1, 2, 3]}, "e1"]], doc
    assert doc.get("createdIds") == cids, doc
    assert isinstance(doc.get("sessionState"), str) and doc["sessionState"], doc


def test_balance_and_result_ref():
    acct = "%s-bal" % run_id
    st, _, doc = jmap_call([
        ["Balance/deposit", {"accountId": acct, "amount": 7}, "c1"],
        ["Balance/deposit", {"accountId": acct, "#amount": {"resultOf": "c1", "name": "Balance/deposit", "path": "/balance"}}, "c2"],
        ["Balance/touch", {"accountId": acct}, "c3"],
        ["Balance/get", {"accountId": acct}, "c4"],
        ["Balance/total", {"accountId": acct}, "c5"],
    ])
    assert st == 200, (st, doc)
    mr = doc["methodResponses"]
    assert mr[0] == ["Balance/deposit", {"balance": 7}, "c1"], mr
    assert mr[1] == ["Balance/deposit", {"balance": 14}, "c2"], mr
    assert mr[2] == ["Balance/touch", {"balance": 14}, "c3"], mr
    assert mr[3] == ["Balance/get", {"balance": 14}, "c4"], mr
    assert mr[4][0] == "Balance/total" and mr[4][2] == "c5" and mr[4][1]["total"] >= 14, mr


def test_invalid_result_refs():
    acct = "%s-badref" % run_id
    st, _, doc = jmap_call([
        ["Balance/deposit", {"accountId": acct, "amount": 5}, "r0"],
        ["Balance/deposit", {"accountId": acct, "#amount": {"resultOf": "nope", "name": "Balance/deposit", "path": "/balance"}}, "r1"],
        ["Balance/deposit", {"accountId": acct, "#amount": {"resultOf": "r0", "name": "Balance/other", "path": "/balance"}}, "r2"],
        ["Balance/deposit", {"accountId": acct, "#amount": {"resultOf": "r0", "name": "Balance/deposit", "path": "no-slash"}}, "r3"],
        ["Balance/deposit", {"accountId": acct, "#amount": {"resultOf": "r0", "name": "Balance/deposit", "path": "/missing"}}, "r4"],
        ["Balance/deposit", {"accountId": acct, "amount": 1, "#amount": {"resultOf": "r0", "name": "Balance/deposit", "path": "/balance"}}, "r5"],
        ["Core/echo", {"ok": True}, "r6"],
    ])
    assert st == 200, (st, doc)
    mr = doc["methodResponses"]
    for idx in (1, 2, 3, 4):
        assert mr[idx][0] == "error" and mr[idx][1]["type"] == "invalidResultReference", mr[idx]
    assert mr[5][0] == "error" and mr[5][1]["type"] == "invalidArguments", mr[5]
    assert mr[6] == ["Core/echo", {"ok": True}, "r6"], mr[6]


def test_overdrawn_and_batch_continuation():
    acct = "%s-rej" % run_id
    st, _, doc = jmap_call([
        ["Balance/deposit", {"accountId": acct, "amount": 3}, "b0"],
        ["Balance/withdraw", {"accountId": acct, "amount": 10}, "b1"],
        ["Balance/unknown", {"accountId": acct}, "b2"],
        ["Balance/deposit", {"amount": 1}, "b3"],
        ["Core/echo", {"still": "going"}, "b4"],
    ])
    assert st == 200, (st, doc)
    mr = doc["methodResponses"]
    assert mr[0] == ["Balance/deposit", {"balance": 3}, "b0"], mr
    assert mr[1][0] == "error" and mr[1][1] == {"type": "overdrawn", "balance": 3, "wanted": 10}, mr[1]
    assert mr[2][0] == "error" and mr[2][1]["type"] == "unknownMethod", mr[2]
    assert mr[3][0] == "error" and mr[3][1]["type"] == "invalidArguments", mr[3]
    assert mr[4] == ["Core/echo", {"still": "going"}, "b4"], mr[4]


def test_idempotency():
    acct = "%s-idem" % run_id
    hdrs = {"Idempotency-Key": "jmap-idem-" + run_id}
    calls = [["Balance/deposit", {"accountId": acct, "amount": 11}, "i1"]]
    st1, _, d1 = jmap_call(calls, extra_headers=hdrs)
    st2, _, d2 = jmap_call(calls, extra_headers=hdrs)
    st3, _, d3 = jmap_call([["Balance/get", {"accountId": acct}, "i2"]])
    assert st1 == 200 and st2 == 200 and st3 == 200
    assert d1["methodResponses"][0][1] == {"balance": 11}, d1
    assert d2["methodResponses"][0][1] == {"balance": 11}, d2
    assert d3["methodResponses"][0][1] == {"balance": 11}, d3


def assert_problem(st, rh, raw, want_type, want_limit=None):
    assert st == 400, (st, raw)
    assert "application/problem+json" in rh.get("content-type", ""), rh
    doc = json.loads(raw.decode("utf-8"))
    assert doc.get("type") == want_type, doc
    assert doc.get("status") == 400, doc
    if want_limit is not None:
        assert doc.get("limit") == want_limit, doc


def test_problems():
    # Missing Content-Type -> notJSON (use http.client so urllib does not inject form Content-Type)
    conn = http.client.HTTPConnection(host, port, timeout=TIMEOUT)
    try:
        conn.request("POST", "/jmap/api", body=b'{"using":[],"methodCalls":[]}')
        resp = conn.getresponse()
        raw = resp.read()
        rh = {k.lower(): v for k, v in resp.getheaders()}
        assert_problem(resp.status, rh, raw, "urn:ietf:params:jmap:error:notJSON")
    finally:
        conn.close()

    # Wrong Content-Type -> notJSON
    st, rh, raw = req("POST", "/jmap/api", b'{"using":[],"methodCalls":[]}', {"Content-Type": "text/plain"})
    assert_problem(st, rh, raw, "urn:ietf:params:jmap:error:notJSON")

    # Syntax error -> notJSON
    st, rh, raw = req("POST", "/jmap/api", b"{not-json", {"Content-Type": "application/json"})
    assert_problem(st, rh, raw, "urn:ietf:params:jmap:error:notJSON")

    # Duplicate key (non-I-JSON) -> notJSON
    dup = b'{"a":1,"a":2,"using":["urn:ietf:params:jmap:core"],"methodCalls":[]}'
    st, rh, raw = req("POST", "/jmap/api", dup, {"Content-Type": "application/json"})
    assert_problem(st, rh, raw, "urn:ietf:params:jmap:error:notJSON")

    # Missing methodCalls -> notRequest
    nr = b'{"using":["urn:ietf:params:jmap:core"]}'
    st, rh, raw = req("POST", "/jmap/api", nr, {"Content-Type": "application/json"})
    assert_problem(st, rh, raw, "urn:ietf:params:jmap:error:notRequest")

    # Unknown capability -> unknownCapability
    uc = b'{"using":["urn:example:missing"],"methodCalls":[]}'
    st, rh, raw = req("POST", "/jmap/api", uc, {"Content-Type": "application/json"})
    assert_problem(st, rh, raw, "urn:ietf:params:jmap:error:unknownCapability")

    # maxCallsInRequest + 1 -> limit
    sess = session_cache or get_session()
    max_calls = int(sess["capabilities"][CORE]["maxCallsInRequest"])
    too_many = json.dumps({
        "using": [CORE],
        "methodCalls": [["Core/echo", {"i": i}, "c%d" % i] for i in range(max_calls + 1)],
    }).encode("utf-8")
    st, rh, raw = req("POST", "/jmap/api", too_many, {"Content-Type": "application/json"})
    assert_problem(st, rh, raw, "urn:ietf:params:jmap:error:limit", want_limit="maxCallsInRequest")


def test_413_max_size_request():
    sess = session_cache or get_session()
    max_req = int(sess["capabilities"][CORE]["maxSizeRequest"])
    if max_req > 32 * 1024 * 1024:
        return
    conn = http.client.HTTPConnection(host, port, timeout=TIMEOUT)
    try:
        conn.putrequest("POST", "/jmap/api")
        conn.putheader("Content-Type", "application/json")
        conn.putheader("Content-Length", str(max_req + 1))
        conn.endheaders()
        # Server rejects at head/limit before reading the entire body.
        resp = conn.getresponse()
        resp.read()
        assert resp.status == 413, (resp.status, max_req)
    finally:
        conn.close()


def test_upload_download_blobs():
    acct = "%s-blob" % run_id
    payload = b"\x00\x01jmap-blob-" + run_id.encode("ascii") + b"\xfe\xff"
    st, _, raw = req("POST", "/jmap/upload/%s/" % acct, payload, {"Content-Type": "text/plain; charset=utf-8"})
    assert st == 201, (st, raw)
    info = json.loads(raw.decode("utf-8"))
    assert info["accountId"] == acct and info["size"] == len(payload), info
    assert "text/plain" in info["type"], info
    blob_id = info["blobId"]

    st, rh, body = req("GET", "/jmap/download/%s/%s/report.txt" % (acct, blob_id))
    assert st == 200 and body == payload, (st, len(body))
    assert "immutable" in rh.get("cache-control", ""), rh
    assert "attachment" in rh.get("content-disposition", ""), rh

    st, rh, body = req("GET", "/jmap/download/%s/%s/report.bin?accept=application/x-custom" % (acct, blob_id))
    assert st == 200 and body == payload and rh.get("content-type") == "application/x-custom", (st, rh)

    st, _, body = req("HEAD", "/jmap/download/%s/%s/report.txt" % (acct, blob_id))
    assert st == 200 and body == b"", (st, body)


case("python: GET /.well-known/jmap and /jmap/session", test_session)
case("python: HEAD, 405 allow headers, and 404", test_head_405_404)
case("python: Core/echo and createdIds echoing", test_echo_and_created_ids)
case("python: Balance/* commands, queries, and #amount resultOf", test_balance_and_result_ref)
case("python: invalidResultReference and clashing # argument", test_invalid_result_refs)
case("python: overdrawn rejection, unknownMethod, invalidArguments batch continuation", test_overdrawn_and_batch_continuation)
case("python: Idempotency-Key deduplicates JMAP commands", test_idempotency)
case("python: 400 problem details (notJSON, notRequest, unknownCapability, limit)", test_problems)
case("python: body over maxSizeRequest returns 413", test_413_max_size_request)
case("python: /jmap/upload and /jmap/download blob round-trip", test_upload_download_blobs)
PY
py_rc=$?
conf_append "$tmp/py.cases"
if [ "$py_rc" -ne 0 ]; then
  conf_case fail "python: JMAP runner finished" "exit $py_rc: $(tail -n 3 "$tmp/py.err" | tr '\n' ' ')"
fi

conf_end "curl $curl_ver, python3 $py_ver"
