"""Reads the index.json of the Autobahn test suite, for scripts/conformance/websocket.sh.

    python3 -I autobahn_report.py <index.json> [<patterns>]

Prints one line for each case: `<pass|fail|skipped>|1|<case>|<detail>`. OK, NON-STRICT and
INFORMATIONAL (for the behaviour and for the close) pass; UNIMPLEMENTED is skipped; anything else
fails. A report that is not there to read, or holds no case, is one failed case "could not read the
tool's output". <patterns> is the comma-separated list of case patterns the run was given: each that
matches no case of the report (fnmatch, as the suite reads them) is one failed case, by name, since
the suite drops such a pattern without a word.
"""

import fnmatch
import json
import sys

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
    if "UNIMPLEMENTED" in (behaviour, close):
        print("skipped|1|%s|unimplemented" % case)
    elif behaviour in good and close in good:
        print("pass|1|%s|" % case)
    else:
        print("fail|1|%s|behaviour %s, close %s, the server's close code %s" % (case, behaviour, close, result.get("remoteCloseCode")))
for pattern in (sys.argv[2].split(",") if len(sys.argv) > 2 and sys.argv[2] else []):
    if not any(fnmatch.fnmatchcase(case, pattern) for case, _ in rows):
        print("fail|1|pattern %s|matches no case of the report" % pattern)
