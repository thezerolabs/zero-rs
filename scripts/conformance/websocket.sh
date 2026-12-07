#!/bin/sh
# WebSocket: the Autobahn test suite (wstest, Autobahn|Testsuite), in its fuzzingclient mode: the
# suite is the client, and it opens one connection for each case to ws://<host>:CONF_HTTP_PORT/echo
# on the plain HTTP listener of the sample server (RFC 6455). The runner starts the sample server with
# `--ws-echo /echo`, an endpoint that sends each message back as one message of the same kind and
# gives the gateway nothing (bench/src/bin/zr-ledger.rs). /ws is not an echo endpoint: its messages
# are gateway messages, and it closes a text message with 1003.
#
# The default list is the whole suite but groups 12 and 13 (permessage-deflate: neither /ws nor the echo
# endpoint negotiates an extension). Settings:
#   CONFORMANCE_WS_CASES   the comma-separated patterns of the suite's own `cases` (`*` is all of them)
#   CONFORMANCE_WS_PATH    the path of the endpoint (default /echo)
#
# The suite compares what it gets back message by message, not frame by frame: the echo gives a
# message back whole, as the carrier puts fragments together before the session sees them, and the
# cases that send a message in fragments (group 5 and group 9 <= 1 MiB) accept the single-frame echo.
#
# Which cases are expected to fail, and why, is in websocket-expected-failures.txt (group 9's
# messages over the 1 MiB limit of the server). A case on that list that fails with an allowed close
# code is counted as expected; one that passes or fails with another close code fails the run by
# name, as in mqtt.sh. Verified against Autobahn|Testsuite 25.10.1 (Autobahn 0.10.9): every pattern
# matches at least one case, 7.9.1..7.9.9 all pass (the suite tests 1016, 1100, 2000, 2999 rather
# than 1012..1014), 9.5.* and 9.6.* send 1 MiB in chops and pass, and the 24 cases in 9.1.4..9.1.6,
# 9.2.4..9.2.6, 9.3.1..9.3.9 and 9.4.1..9.4.9 exceed 1 MiB and are rejected with 1009.
#
# A case passes when the suite gives it OK, NON-STRICT or INFORMATIONAL, for its behaviour and for its
# close. FAILED is a failure. UNIMPLEMENTED counts as neither passed nor failed. A report that cannot
# be read is a failure (autobahn_report.py). The report and the output of wstest are kept in the folder
# the runner prints.
#
# Needs wstest from the Autobahn|Testsuite and python3. Without them the script is skipped. wstest
# is Python 2 software and may be run from a container image on the machine that has the tools: then
# `wstest` on the PATH is a wrapper that does that.
. "$(dirname "$0")/lib.sh"
conf_begin websocket
command -v wstest > /dev/null 2>&1 || conf_skip wstest
command -v python3 > /dev/null 2>&1 || conf_skip python3
# `-a` prints `Autobahn <lib>` and `AutobahnTestSuite <suite>`; `--version` prints Twisted's version.
probe="$(conf_probe wstest -a)"
version="$(printf '%s\n' "$probe" | awk '/^AutobahnTestSuite / { print $2; exit }')"
[ -n "$version" ] || version="$(printf '%s\n' "$probe" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n 1)"
host="${CONF_HOST:-127.0.0.1}"
path="${CONFORMANCE_WS_PATH:-/echo}"
cases="${CONFORMANCE_WS_CASES:-1.*,2.*,3.*,4.*,5.*,6.*,7.*,9.*,10.*}"
out="$conf_work/autobahn"
mkdir -p "$out"

python3 -I - "$out/fuzzingclient.json" "$out/report" "$host" "$CONF_HTTP_PORT" "$path" "$cases" << 'PY'
import json, sys
spec_path, outdir, host, port, path, cases = sys.argv[1:7]
spec = {
    "outdir": outdir,
    "servers": [{"agent": "zero-rs", "url": "ws://%s:%s%s" % (host, port, path)}],
    "cases": cases.split(","),
    "exclude-cases": [],
    "exclude-agent-cases": {},
}
json.dump(spec, open(spec_path, "w"))
PY

conf_run wstest -m fuzzingclient -s "$out/fuzzingclient.json" > "$out/wstest.out" 2>&1
code=$?
if [ "$code" -ne 0 ]; then
  conf_case fail "wstest ran to its end" "exit $code: $(tail -n 3 "$out/wstest.out" | tr '\n' ' ')"
else
  python3 -I "$conf_dir/autobahn_report.py" "$out/report/index.json" "$cases" "$conf_dir/websocket-expected-failures.txt" > "$out/cases.txt" 2> "$out/cases.err" ||
    conf_case fail "the report was read" "the reader failed: $(tail -n 2 "$out/cases.err" | tr '\n' ' ')"
  conf_append "$out/cases.txt"
fi
conf_end "wstest ${version:-unknown} (Autobahn|Testsuite)" "cases run: $cases" \
  "the endpoint is $path of the sample server's echo mode"
