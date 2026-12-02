"""Reads the output of a Python `unittest` run, for scripts/conformance/mqtt.sh.

    python3 -I unittest_report.py <output> <exit status> <label> [<file of expected failures>]

The file of expected failures has one case on each line, `<test name>|<reason>`; blank lines and
lines that begin with # are skipped. Prints one line for each case or group of cases:
`<pass|fail|skipped|expected>|<count>|<name>|<detail>`.

A case that is on the list and fails is `expected`. A case on the list that passes, a case off the
list that fails, and a name on the list that matches no case of the run, are all `fail`, by name. The per-case results come from the lines of a verbose
run (`test_name (module.Class.test_name) ... ok`). The summary (`Ran N tests`, then `OK` or
`FAILED (...)`) must be there and agree with the exit status and with the cases found; otherwise
one failed case, "could not read the tool's output", is printed, and never zero failures.
"""

import re
import sys

path, code, label = sys.argv[1], int(sys.argv[2]), sys.argv[3]
listed = {}
if len(sys.argv) > 4:
    for line in open(sys.argv[4]):
        line = line.strip()
        if line and not line.startswith("#"):
            name, _, reason = line.partition("|")
            listed[name.strip()] = reason.strip()


def unreadable(why):
    print("fail|1|%s: could not read the tool's output|%s" % (label, why))
    sys.exit(0)


text = open(path, errors="replace").read()
ran = re.findall(r"^Ran (\d+) tests? in ", text, re.M)
final = re.findall(r"^(OK|FAILED)(?: \((.*)\))?\s*$", text, re.M)
if not ran or not final:
    unreadable("no `Ran N tests` line and `OK` or `FAILED` line")
total = int(ran[-1])
verdict, detail = final[-1]
counts = {}
for key, number in re.findall(r"(?:^|, )([a-z ]+)=(\d+)", detail or ""):
    counts[key] = int(number)
failures, errors = counts.get("failures", 0), counts.get("errors", 0)
skipped = counts.get("skipped", 0)
if (verdict == "OK") != (code == 0):
    unreadable("the summary says %s and the exit status is %d" % (verdict, code))
if verdict == "FAILED" and failures + errors == 0:
    unreadable("FAILED, and no count of failures or errors")
results = {}
for name, outcome in re.findall(r"^(\w+) \([\w.]+\)(?:\n.*)? \.\.\. (ok|FAIL|ERROR|skipped.*|expected failure|unexpected success)\s*$", text, re.M):
    results[name] = outcome
if not results:
    unreadable("no per-case line (`name (class) ... ok`): is a verbose run accepted? A run of no case is not a pass")
bad = [n for n, o in results.items() if o in ("FAIL", "ERROR")]
if len(results) != total or len(bad) != failures + errors:
    unreadable("%d cases run, %d lines of results, %d failed, the summary counts %d" % (total, len(results), len(bad), failures + errors))
named = set(re.findall(r"^(?:FAIL|ERROR): (\w+) ", text, re.M))
if named != set(bad):
    unreadable("the report names %s as failed and the case lines say %s" % (sorted(named), sorted(bad)))
passed = 0
for name, outcome in sorted(results.items()):
    if outcome.startswith("skipped"):
        print("skipped|1|%s: %s|" % (label, name))
    elif outcome in ("FAIL", "ERROR") and name in listed:
        print("expected|1|%s: %s|%s" % (label, name, listed[name]))
    elif outcome in ("FAIL", "ERROR"):
        print("fail|1|%s: %s|%s, and it is not on the list of expected failures" % (label, name, outcome))
    elif name in listed:
        print("fail|1|%s: %s|it is on the list of expected failures and passed" % (label, name))
    else:
        passed += 1
for name in sorted(listed):
    if name not in results:
        print("fail|1|%s: %s|it is on the list of expected failures and no case of the run has that name" % (label, name))
print("pass|%d|%s: the cases that passed|" % (passed, label))
