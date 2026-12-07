"""Reads the index.json of the Autobahn test suite, for scripts/conformance/websocket.sh.

    python3 -I autobahn_report.py <index.json> [<patterns> [<file of expected failures>]]

Prints one line for each case: `<pass|fail|skipped|expected>|1|<case>|<detail>`. OK, NON-STRICT and
INFORMATIONAL (for the behaviour and for the close) pass; UNIMPLEMENTED is skipped; anything else
fails. A report that is not there to read, or holds no case, is one failed case "could not read the
tool's output". <patterns> is the comma-separated list of case patterns the run was given: each that
matches no case of the report (fnmatch, as the suite reads them) is one failed case, by name, since
the suite drops such a pattern without a word.

The file of expected failures has one case on each line, `<case>|<close code>|<reason>`; blank lines and lines
that begin with # are skipped. `<close code>` is either one value (e.g. `1009`) or a comma-separated list of
allowed values (e.g. `1009,None` when a client continuing to write past a size limit can observe a TCP reset
before reading the server's Close frame). A case on the list that fails with an allowed close code (the server's
remoteCloseCode) is `expected`; one that fails with another code is `fail`. A case on the list that
passes, a case off the list that fails, and a case on the list that the run was to include (one of
its patterns matches it) and that is not in the report, are `fail`, by name. A case on the list that
no pattern of the run asks for is not looked at, so that a run of a few cases is not failed by the
list of all of them.
"""

import fnmatch
import json
import sys

patterns = sys.argv[2].split(",") if len(sys.argv) > 2 and sys.argv[2] else []
listed = {}
if len(sys.argv) > 3:
    for line in open(sys.argv[3]):
        line = line.strip()
        if line and not line.startswith("#"):
            name, _, rest = line.partition("|")
            code, _, reason = rest.partition("|")
            listed[name.strip()] = (code.strip(), reason.strip())

good = ("OK", "NON-STRICT", "INFORMATIONAL")
try:
    index = json.load(open(sys.argv[1]))
    agents = list(index.values())
except (OSError, ValueError, AttributeError) as error:
    print("fail|1|could not read the tool's output|index.json: %s" % error)
    sys.exit(0)
rows = [(case, result) for agent in agents if isinstance(agent, dict) for case, result in agent.items()]
if not rows:
    print("fail|1|could not read the tool's output|index.json holds no case")
    sys.exit(0)


def key(row):
    return [int(p) if p.isdigit() else 0 for p in row[0].split(".")]


for case, result in sorted(rows, key=key):
    behaviour, close = result.get("behavior"), result.get("behaviorClose")
    what = "behaviour %s, close %s, the server's close code %s" % (behaviour, close, result.get("remoteCloseCode"))
    if "UNIMPLEMENTED" in (behaviour, close):
        print("skipped|1|%s|unimplemented" % case)
    elif behaviour in good and close in good:
        if case in listed:
            print("fail|1|%s|it is on the list of expected failures and passed" % case)
        else:
            print("pass|1|%s|" % case)
    elif case in listed:
        allowed = {code.strip() for code in listed[case][0].split(",") if code.strip()}
        if str(result.get("remoteCloseCode")) not in allowed:
            print("fail|1|%s|it is on the list with close code %s and failed with another (%s)" % (case, listed[case][0], what))
        else:
            print("expected|1|%s|%s (%s)" % (case, listed[case][1], what))
    else:
        print("fail|1|%s|%s%s" % (case, what, ", and it is not on the list of expected failures" if len(sys.argv) > 3 else ""))
ran = {case for case, _ in rows}
for name in sorted(listed, key=lambda name: [int(p) if p.isdigit() else 0 for p in name.split(".")]):
    if name not in ran and any(fnmatch.fnmatchcase(name, pattern) for pattern in patterns):
        print("fail|1|%s|it is on the list of expected failures and no case of the run has that name" % name)
for pattern in patterns:
    if not any(fnmatch.fnmatchcase(case, pattern) for case, _ in rows):
        print("fail|1|pattern %s|matches no case of the report" % pattern)
