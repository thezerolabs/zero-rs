#!/bin/sh
# HTTP/2: h2spec, so that the run recorded in the decisions (h2spec 2.6.0, 145 of 146 cases over
# TLS) can be made again. The flags below are this script's own; the record does not give them.
#
# Two runs of h2spec against the sample server, targeting /q/balance?key=h2spec after seeding that
# key with POST /c/deposit?key=h2spec (1000000000, a 10-byte 200 OK body):
#   over TLS     the HTTPS listener (CONF_HTTPS_PORT), `h2spec -t -k -P '/q/balance?key=h2spec'`:
#                TLS 1.3 with ALPN h2, the self-signed certificate not checked.
#   cleartext    the plain HTTP listener (CONF_HTTP_PORT), HTTP/2 with prior knowledge
#                (`-P '/q/balance?key=h2spec'`).
#
# Why `-P '/q/balance?key=h2spec'` instead of `/` or `/healthz`: the web handler answers an
# unrouted path like `/` at its HEADERS frame with 404 and RST_STREAM(NO_ERROR) (RFC 9113
# section 8.1) before reading the body, and `/healthz` sets `body_limit() -> Some(0)` (since
# b52df302), refusing POST bodies at the head with 413 (a 23-byte response) before the carrier
# sees a malformed second HEADERS, pseudo-header trailer, or mismatched content-length DATA frame.
# On the plain binding, `Route::Query` accepts POST bodies up to `max_body` (1 MiB) and returns a
# 10-byte 200 OK body on GET/HEAD once seeded, so h2spec cases 5.1, 6.9, 6.9.1, 6.9.2/2 (negative
# flow-control window reduction), 8.1, 8.1.2.1, and 8.1.2.6 all exercise the HTTP/2 carrier.
#
# Official h2spec 2.6.0 prebuilt binaries were compiled with Go 1.12.7, where TLS 1.3 is disabled
# unless `GODEBUG=tls13=1` is set; Go 1.13+ enables TLS 1.3 by default. The server's HTTPS
# listener is TLS 1.3-only, so this script passes `GODEBUG=tls13=1` (preserving any caller value).
#
# Verified with h2spec 2.6.0: the JUnit report (`-j`) writes the suite/section in `package` (e.g.
# `http2/3.5`, `generic/3.5`, `hpack/...`), the case description in `classname` with no `name`
# attribute, and failures as `<error>` elements; junit_report.py handles this layout.
#
# The failure of 3.5/2 over cleartext is known and stays. The plain listener tells HTTP/2 from
# HTTP/1.1 by the first four bytes, `PRI `; what does not begin with them is HTTP/1.1, so the
# invalid preface of 3.5/2 is answered as a bad HTTP/1.1 request (a 400 and a close), which h2spec
# reads as a frame. A preface that begins `PRI ` and goes wrong is answered with GOAWAY and
# PROTOCOL_ERROR, as the case asks. Over TLS, where ALPN has already said `h2`, the case passes.
# This script records that one case as expected, and counts it as neither passed nor failed; any
# other case that fails, and 3.5/2 failing over TLS, is a failure of the run. The case is told apart
# by its suite: the one expected is http2/3.5, "Sends invalid connection preface".
#
# The report and h2spec's own output are kept in the folder the runner prints.
#
# Needs h2spec (github.com/summerwind/h2spec) and python3. Without them the script is skipped.
. "$(dirname "$0")/lib.sh"
conf_begin http2
command -v h2spec > /dev/null 2>&1 || conf_skip h2spec
command -v python3 > /dev/null 2>&1 || conf_skip python3
h2spec_godebug="${GODEBUG:+${GODEBUG},}tls13=1"
version="$(conf_probe env GODEBUG="$h2spec_godebug" h2spec --version | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n 1)"
host="${CONF_HOST:-127.0.0.1}"
target="/q/balance?key=h2spec"

if ! seed_err="$(python3 -I - "$host" "$CONF_HTTP_PORT" << 'PY' 2>&1
import sys, urllib.request

host, port = sys.argv[1], int(sys.argv[2])
req = urllib.request.Request(
    f"http://{host}:{port}/c/deposit?key=h2spec",
    data=b"1000000000",
    method="POST",
)
with urllib.request.urlopen(req, timeout=10) as resp:
    if resp.status != 200:
        raise RuntimeError(f"unexpected HTTP status {resp.status}")
    body = resp.read()
    if body != b"1000000000":
        raise RuntimeError(f"unexpected deposit reply {body!r}")
PY
)"; then
  conf_case fail "seed $target" "$(echo "$seed_err" | tr '\n' ' ' | sed 's/  */ /g')"
  conf_end "h2spec $version"
fi

# run_h2spec <label> <expected class> <expected name part> <argument>...: one run of h2spec, and its
# cases recorded.
run_h2spec() {
  label="$1"
  cls="$2"
  part="$3"
  shift 3
  tag="$(echo "$label" | tr ' ' '-')"
  out="$conf_work/h2spec-$tag.out"
  report="$conf_work/h2spec-$tag.junit.xml"
  conf_run env GODEBUG="$h2spec_godebug" h2spec -h "$host" -j "$report" "$@" > "$out" 2>&1
  code=$?
  if [ "$code" -eq 124 ] || [ "$code" -eq 137 ]; then
    conf_case fail "$label: h2spec finished" "it hit the limit of $conf_limit seconds"
    return
  fi
  python3 -I "$conf_dir/junit_report.py" "$report" "$code" "$label" "$cls" "$part" > "$conf_work/h2spec-$tag.cases" 2> "$conf_work/h2spec-$tag.err" ||
    conf_case fail "$label: the report was read" "the reader failed: $(tail -n 2 "$conf_work/h2spec-$tag.err" | tr '\n' ' ')"
  conf_append "$conf_work/h2spec-$tag.cases"
}

run_h2spec "over TLS" "" "" -p "$CONF_HTTPS_PORT" -t -k -P "$target"
run_h2spec "over cleartext" http2/3.5 "invalid connection preface" -p "$CONF_HTTP_PORT" -P "$target"
conf_end "h2spec $version" "run over TLS: GODEBUG=tls13=1 h2spec -t -k -P '$target' against the HTTPS listener; run over cleartext: HTTP/2 with prior knowledge (-P '$target') against the plain HTTP listener (seeded via POST /c/deposit?key=h2spec)" \
  "the failure of http2/3.5 over cleartext is expected and counts as neither passed nor failed"
