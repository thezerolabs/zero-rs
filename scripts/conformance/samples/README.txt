Most files here are small fixtures for `run.sh selftest` covering edge cases of the three output
readers (`junit_report.py`, `autobahn_report.py`, `unittest_report.py`). `h2spec-real.junit.xml`
captures the exact XML layout emitted by h2spec 2.6.0 (`package`, `classname` holding the case
description with no `name` attribute, and `<error>` elements). `autobahn-multicode.json` matches
Autobahn|Testsuite 25.10.1's `index.json` entries for integer and `null` `remoteCloseCode` values.
