"""Reads the JUnit report of h2spec (`h2spec -j <file>`) for scripts/conformance/http2.sh.

    python3 -I junit_report.py <report> <exit status of h2spec> <label> [<class> <name part>]

Prints one line for each group of cases, as the scripts of this folder record them:
`<pass|fail|skipped|expected>|<count>|<name>|<detail>`. A case is named by the group of the
report (its `classname`, such as `http2/3.5`, in which h2spec numbers the cases of the http2, generic and
hpack suites apart) and its description. The one case whose class is <class> and whose name holds
<name part> is the failure that is expected and kept: it is printed as `expected`. A report that
cannot be read, that holds no case, or that says nothing failed while h2spec exited with a failure,
is printed as one failed case "could not read the tool's output", never as zero failures.
"""

import sys
import xml.etree.ElementTree as ET

report, code, label = sys.argv[1], int(sys.argv[2]), sys.argv[3]
want_class = sys.argv[4] if len(sys.argv) > 4 else ""
want_name = sys.argv[5] if len(sys.argv) > 5 else ""


def unreadable(why):
    print("fail|1|%s: could not read the tool's output|%s" % (label, why))
    sys.exit(0)


try:
    root = ET.parse(report).getroot()
except (ET.ParseError, OSError) as error:
    unreadable("the JUnit report: %s" % error)
cases = list(root.iter("testcase"))
if not cases:
    unreadable("the JUnit report holds no case")
passed = skipped = 0
failed = []
for case in cases:
    name = (case.get("classname") or "?") + ": " + (case.get("name") or "?")
    bad = case.find("failure")
    if bad is None:
        bad = case.find("error")
    if bad is not None:
        text = " ".join((bad.get("message") or bad.text or "").split())[:200]
        failed.append((case.get("classname") or "", case.get("name") or "", name, text))
    elif case.find("skipped") is not None:
        skipped += 1
    else:
        passed += 1
if code not in (0, 124, 137) and not failed:
    unreadable("h2spec exited with %d and the report names no failed case" % code)
print("pass|%d|%s: the cases that passed|" % (passed, label))
if skipped:
    print("skipped|%d|%s: the cases h2spec skipped|" % (skipped, label))
for cls, short, name, text in failed:
    if want_class and cls == want_class and want_name in short:
        print("expected|1|%s: %s|known and kept: bytes that do not begin PRI are HTTP/1.1 on the plain listener" % (label, name))
    else:
        print("fail|1|%s: %s|%s" % (label, name, text.replace("|", "/")))
