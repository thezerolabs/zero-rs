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
# The suite compares what it gets back message by message, not frame by frame, as far as the case
# descriptions say (from memory, not checked): the echo gives a message back whole, as the carrier
# puts fragments together before the session sees them, and the cases that send a message in
# fragments expect the same. If the first run shows a case that compares frames, it is listed in
# websocket-expected-failures.txt with that reason; protocols/web is not changed for it.
#
# Which cases are expected to fail, and why, is in websocket-expected-failures.txt (group 9's messages
# over the 1 MiB limit of the server, and the close codes 1012 to 1014 that ws.rs accepts). A case on
# that list that fails is counted as expected, and one that passes fails the run, by name, as in
# mqtt.sh. THE LIST AND THE DEFAULT CASES WERE WRITTEN FROM THE CODE OF THE CARRIER AND FROM MEMORY OF
# THE SUITE, WITHOUT THE TOOL: wstest is not installed where they were written.
#
# FIRST RUN, to check: how the suite reports a handshake that failed (a case where the connection was
# never made: it must show as a failed case, not be dropped); that each pattern of the list matches a
# case of the run (a pattern that matches none fails the run by name, since the suite drops it without
# a word); that the numbers in websocket-expected-failures.txt name the cases meant; and how long the
# run takes (group 9 sends messages of up to 16 MiB). With the first run, compare the outcomes with the
# list and correct it.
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
# `-a` (`--autobahnversion`) is Autobahn's own version flag, from memory; `--version` of a program built
# on Twisted's option parser is Twisted's. If `-a` says nothing the version is unknown.
version="$(conf_probe wstest -a | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n 1)"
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
  "the endpoint is $path of the sample server's echo mode; the list of expected failures was written without the tool"
