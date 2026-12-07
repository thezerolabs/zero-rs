#!/bin/sh
# HTTP/2: h2spec, so that the run recorded in the decisions (h2spec 2.6.0, 145 of 146 cases over
# TLS) can be made again. The flags below are this script's own; the record does not give them.
#
# Two runs of h2spec against the sample server, targeting /healthz (`-P /healthz`):
#   over TLS     the HTTPS listener (CONF_HTTPS_PORT), `h2spec -t -k -P /healthz`: TLS with ALPN h2,
#                the self-signed certificate not checked.
#   cleartext    the plain HTTP listener (CONF_HTTP_PORT), HTTP/2 with prior knowledge (`-P /healthz`).
#
# Why `-P /healthz` instead of the default `/`: the web handler answers an unrouted path like `/` at
# its HEADERS frame with 404 and RST_STREAM(NO_ERROR) (RFC 9113 section 8.1) before reading the body.
# h2spec cases that send HEADERS without END_STREAM expecting the stream to remain open (5.1, 6.9,
# 6.9.1, 8.1, 8.1.2.1, 8.1.2.6) then observe the early 404 DATA or RST_STREAM(NO_ERROR) rather than
# exercising the carrier's validation of the subsequent frame. `/healthz` matches the plain binding,
# whose handler waits for END_STREAM, so all 146 cases exercise the HTTP/2 carrier directly.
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
version="$(conf_probe h2spec --version | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n 1)"
host="${CONF_HOST:-127.0.0.1}"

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
  conf_run h2spec -h "$host" -j "$report" "$@" > "$out" 2>&1
  code=$?
  if [ "$code" -eq 124 ] || [ "$code" -eq 137 ]; then
    conf_case fail "$label: h2spec finished" "it hit the limit of $conf_limit seconds"
    return
  fi
  python3 -I "$conf_dir/junit_report.py" "$report" "$code" "$label" "$cls" "$part" > "$conf_work/h2spec-$tag.cases" 2> "$conf_work/h2spec-$tag.err" ||
    conf_case fail "$label: the report was read" "the reader failed: $(tail -n 2 "$conf_work/h2spec-$tag.err" | tr '\n' ' ')"
  conf_append "$conf_work/h2spec-$tag.cases"
}

run_h2spec "over TLS" "" "" -p "$CONF_HTTPS_PORT" -t -k -P /healthz
run_h2spec "over cleartext" http2/3.5 "invalid connection preface" -p "$CONF_HTTP_PORT" -P /healthz
conf_end "h2spec $version" "run over TLS: h2spec -t -k -P /healthz against the HTTPS listener; run over cleartext: HTTP/2 with prior knowledge (-P /healthz) against the plain HTTP listener" \
  "the failure of http2/3.5 over cleartext is expected and counts as neither passed nor failed"
