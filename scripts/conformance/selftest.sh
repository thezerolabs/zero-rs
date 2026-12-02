#!/bin/sh
# Tries the readers of the tools' output on the samples in samples/, which are written by hand (see
# samples/README.txt): each reader is given a sample and what it prints is compared with the
# `.expected` file beside it. Needs python3 and nothing else; starts no server. Run it as
# `scripts/conformance/run.sh selftest`. Prints `conformance: selftest: passed <n>, failed <n>`.
here="$(cd "$(dirname "$0")" && pwd)"
s="$here/samples"
passed=0
failed=0
# check <name> <expected file> <command>...: runs the command and compares its output.
check() {
  name="$1"
  expected="$2"
  shift 2
  if "$@" 2> /dev/null | diff - "$s/$expected" > /dev/null; then
    passed=$((passed + 1))
  else
    failed=$((failed + 1))
    echo "conformance: selftest: failed case: $name"
    "$@" 2>&1 | diff - "$s/$expected" | head -n 10
  fi
}
py="python3 -I"
check "h2spec over TLS" h2spec-tls.expected $py "$here/junit_report.py" "$s/h2spec-tls.junit.xml" 0 "over TLS"
check "h2spec over cleartext, the known failure and another" h2spec-cleartext.expected \
  $py "$here/junit_report.py" "$s/h2spec-cleartext.junit.xml" 1 "over cleartext" http2/3.5 "invalid connection preface"
check "h2spec report that is not XML" h2spec-garbage.expected $py "$here/junit_report.py" "$s/h2spec-garbage.xml" 1 "over TLS"
check "unittest output with a list of expected failures" paho-verbose.expected \
  $py "$here/unittest_report.py" "$s/paho-verbose.txt" 1 "MQTT 3.1.1" "$s/paho-list.txt"
check "unittest output with no verdict" paho-noverdict.expected $py "$here/unittest_report.py" "$s/paho-noverdict.txt" 0 "MQTT 3.1.1"
check "Autobahn index" autobahn-index.expected $py "$here/autobahn_report.py" "$s/autobahn-index.json"
check "Autobahn index with no case" autobahn-empty.expected $py "$here/autobahn_report.py" "$s/autobahn-empty.json"
echo "conformance: selftest: passed $passed, failed $failed"
[ "$failed" -eq 0 ]
