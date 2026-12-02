#!/bin/sh
# WebSocket: the Autobahn test suite (wstest, Autobahn|Testsuite), in its fuzzingclient mode: the
# suite is the client, and it opens one connection for each case to ws://<host>:CONF_HTTP_PORT/ws
# on the plain HTTP listener of the sample server (RFC 6455).
#
# /ws of the sample server is not an echo server. Its messages are gateway messages, and a text
# message closes the connection with code 1003, one that cannot be decoded with 1007. The cases of
# the suite that need a message echoed back (the groups 1, 5.3 and after, 6, 9, 10, 12 and 13)
# would fail for that reason alone, and tell nothing about the framing. So by default the script
# runs the cases that need no echo: the answers to ping (2), the connections a server must fail
# for reserved bits and opcodes (3 and 4), a fragmented control frame (5.1 and 5.2), and the
# handling of close frames (7.3, 7.5.1, 7.7, 7.9 and 7.13). CONFORMANCE_WS_CASES replaces the
# list, as the comma-separated patterns of the suite's own `cases` ("*" is all of them).
#
# A case passes when the suite gives it OK, NON-STRICT or INFORMATIONAL, for its behaviour and
# for its close. FAILED is a failure. UNIMPLEMENTED (the suite could not run the case, as with an
# extension the server does not offer) counts as neither passed nor failed.
#
# The list was chosen by reading the suite's case numbers, not by running it: a case of these
# groups that sends a text message first (some of 3 and 4 do) is closed by the server with 1003 and
# will show as FAILED for that reason. Treat the list as unverified until a first run with the tool.
#
# Needs wstest from the Autobahn|Testsuite and python3 (to read its report). Without wstest the
# script is skipped.
. "$(dirname "$0")/lib.sh"
conf_begin websocket
command -v wstest > /dev/null 2>&1 || conf_skip wstest
command -v python3 > /dev/null 2>&1 || conf_skip python3
version="$(wstest --version 2>&1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n 1)"
host="${CONF_HOST:-127.0.0.1}"
cases="${CONFORMANCE_WS_CASES:-2.*,3.*,4.*,5.1,5.2,7.3.*,7.5.1,7.7.*,7.9.*,7.13.*}"
out="$conf_work/autobahn"
mkdir -p "$out"

python3 -I - "$out/fuzzingclient.json" "$out/report" "$host" "$CONF_HTTP_PORT" "$cases" << 'EOF'
import json, sys
path, outdir, host, port, cases = sys.argv[1:6]
spec = {
    "outdir": outdir,
    "servers": [{"agent": "zero-rs", "url": "ws://%s:%s/ws" % (host, port)}],
    "cases": cases.split(","),
    "exclude-cases": [],
    "exclude-agent-cases": {},
}
json.dump(spec, open(path, "w"))
EOF

conf_run wstest -m fuzzingclient -s "$out/fuzzingclient.json" > "$out/wstest.out" 2>&1
code=$?
if [ "$code" -ne 0 ]; then
  conf_case fail "wstest ran to its end" "exit $code: $(tail -n 3 "$out/wstest.out" | tr '\n' ' ')"
elif [ ! -f "$out/report/index.json" ]; then
  conf_case fail "wstest wrote its report" "no index.json"
else
  python3 -I - "$out/report/index.json" > "$out/cases.txt" << 'EOF'
import json, sys
index = json.load(open(sys.argv[1]))
good = ("OK", "NON-STRICT", "INFORMATIONAL")
for agent in index.values():
    for case, result in sorted(agent.items(), key=lambda kv: [int(p) if p.isdigit() else 0 for p in kv[0].split(".")]):
        behaviour, close = result.get("behavior"), result.get("behaviorClose")
        if "UNIMPLEMENTED" in (behaviour, close):
            print("skipped|1|%s|unimplemented" % case)
        elif behaviour in good and close in good:
            print("pass|1|%s|" % case)
        else:
            print("fail|1|%s|behaviour %s, close %s, the server's close code %s" % (case, behaviour, close, result.get("remoteCloseCode")))
EOF
  cat "$out/cases.txt" >> "$conf_cases"
  [ -s "$out/cases.txt" ] || conf_case fail "the report holds cases" "none of the patterns $cases matched"
fi
conf_end "wstest $version (Autobahn|Testsuite)" "cases run: $cases" \
  "/ws is not an echo endpoint, so the cases that need an echo are not in the default list"
