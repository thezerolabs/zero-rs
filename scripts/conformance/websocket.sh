#!/bin/sh
# WebSocket: the Autobahn test suite (wstest, Autobahn|Testsuite), in its fuzzingclient mode: the
# suite is the client, and it opens one connection for each case to ws://<host>:CONF_HTTP_PORT/ws
# on the plain HTTP listener of the sample server (RFC 6455).
#
# /ws of the sample server is not an echo server. Its messages are gateway messages: a text message
# closes the connection with 1003, a binary one that cannot be decoded with 1007. A case that sends a
# valid message first and expects it echoed before the violation would fail for that reason alone, and
# tell nothing about the framing. A later lane adds an echo endpoint to the example server; until
# then the default list is the cases that need no echo, and then the list is a setting to widen:
#   CONFORMANCE_WS_CASES   the comma-separated patterns of the suite's own `cases` (`*` is all of them)
#   CONFORMANCE_WS_PATH    the path of the endpoint (default /ws); the echo endpoint's path goes here
#
# The default list, and why each group is in it (the numbering is from memory of the suite):
#   2.*        answers to ping and pong frames: no data message is sent at all.
#   3.1 3.5-3.7  a frame with reserved bits set, sent first: the server must fail the connection.
#              (3.2 to 3.4 send a text message first and expect it echoed: left out.)
#   4.1.1 4.1.2 4.2.1 4.2.2  reserved opcodes, sent first: the server must fail the connection.
#              (4.1.3 to 4.1.5 and 4.2.3 to 4.2.5 send a text message first: left out.)
#   5.1 5.2    a ping or a pong that is fragmented: a protocol error.
#   5.9-5.14, 5.16-5.18  a continuation frame with nothing to continue, or a second text frame where a
#              continuation is due: a protocol error.
#   6.3 6.4 6.8 6.12-6.16  invalid UTF-8 in a text message: the server answers 1007 (RFC 6455 8.1)
#              before the handler would answer 1003 for any text message. Which cases of group 6 are
#              the invalid ones is from memory.
#   7.1.2-7.1.5  frames after a close, two closes, a fragment before and after a close: no echo needed.
#              (7.1.1 and 7.1.6 need an echo: left out.)
#   7.3.* 7.5.1 7.7.* 7.9.* 7.13.*  the payload and the code of close frames.
# Left out because they need an echo: groups 1, 5.3-5.8, 5.15, 5.19, 5.20, the valid cases of 6, 9 and
# 10, and 12 and 13 (the extension is not offered). The list was chosen by reading the suite's case
# descriptions from memory and is unverified until a first run with the tool.
#
# FIRST RUN, to check (from the second review): how the suite reports a handshake that failed (a case
# where the connection was never made: it must show as a failed case, not be dropped); whether groups
# 6.10 and 6.17-6.21 belong in the list (they are invalid UTF-8 or close-code cases that need no echo,
# which the list leaves out); and that each pattern of the list matches a case of the run (a pattern
# that matches none fails the run by name, since the suite drops it without a word).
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
path="${CONFORMANCE_WS_PATH:-/ws}"
cases="${CONFORMANCE_WS_CASES:-2.*,3.1,3.5,3.6,3.7,4.1.1,4.1.2,4.2.1,4.2.2,5.1,5.2,5.9,5.10,5.11,5.12,5.13,5.14,5.16,5.17,5.18,6.3.*,6.4.*,6.8.*,6.12.*,6.13.*,6.14.*,6.15.*,6.16.*,7.1.2,7.1.3,7.1.4,7.1.5,7.3.*,7.5.1,7.7.*,7.9.*,7.13.*}"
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
  python3 -I "$conf_dir/autobahn_report.py" "$out/report/index.json" "$cases" > "$out/cases.txt" 2> "$out/cases.err" ||
    conf_case fail "the report was read" "the reader failed: $(tail -n 2 "$out/cases.err" | tr '\n' ' ')"
  conf_append "$out/cases.txt"
fi
conf_end "wstest ${version:-unknown} (Autobahn|Testsuite)" "cases run: $cases" \
  "/ws is not an echo endpoint, so the cases that need an echo are not in the default list"
