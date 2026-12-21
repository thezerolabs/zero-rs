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
check "unittest list holds a name that no case has" paho-stale.expected \
  $py "$here/unittest_report.py" "$s/paho-verbose.txt" 1 "MQTT 3.1.1" "$s/paho-stale-list.txt"
check "unittest run of no case" paho-zero.expected $py "$here/unittest_report.py" "$s/paho-zero.txt" 0 "MQTT 3.1.1"
check "h2spec report without the expected case" h2spec-noexpected.expected \
  $py "$here/junit_report.py" "$s/h2spec-noexpected.junit.xml" 0 "over cleartext" http2/3.5 "invalid connection preface"
check "h2spec report where the expected case passed" h2spec-expected-passed.expected \
  $py "$here/junit_report.py" "$s/h2spec-expected-passed.junit.xml" 1 "over cleartext" http2/3.5 "invalid connection preface"
check "Autobahn pattern that matches no case" autobahn-pattern.expected $py "$here/autobahn_report.py" "$s/autobahn-index.json" "2.*,5.9,9.9.*"
check "Autobahn index with no case" autobahn-empty.expected $py "$here/autobahn_report.py" "$s/autobahn-empty.json"
check "Autobahn index with a list of expected failures" autobahn-expected.expected \
  $py "$here/autobahn_report.py" "$s/autobahn-index.json" "*" "$s/autobahn-list.txt"
check "Autobahn expected failure with another close code" autobahn-wrongcode.expected \
  $py "$here/autobahn_report.py" "$s/autobahn-index.json" "*" "$s/autobahn-list-wrongcode.txt"
check "h2spec 2.6.0 JUnit shape (package, classname description, error element)" h2spec-real.expected \
  $py "$here/junit_report.py" "$s/h2spec-real.junit.xml" 1 "over cleartext" http2/3.5 "invalid connection preface"
check "Autobahn comma-separated allowed close codes" autobahn-multicode.expected \
  $py "$here/autobahn_report.py" "$s/autobahn-multicode.json" "9.3.*" "$s/autobahn-multicode-list.txt"
check "quiche_dump single stream" quiche-single.expected $py "$here/quiche_dump.py" summary "$s/quiche-single.json"
check "quiche_dump multi stream" quiche-multi.expected $py "$here/quiche_dump.py" summary "$s/quiche-multi.json"
check "quiche_dump multi-KB body" quiche-large.expected $py "$here/quiche_dump.py" summary "$s/quiche-large.json"
# quiche_dump malformed JSON must fail non-zero.
if $py "$here/quiche_dump.py" summary "$s/quiche-malformed.json" > /dev/null 2>&1; then
  failed=$((failed + 1))
  echo "conformance: selftest: failed case: quiche_dump malformed JSON did not fail"
else
  passed=$((passed + 1))
fi
# quiche_dump match finds stream index by :path even out of order.
match_idx="$($py "$here/quiche_dump.py" match "$s/quiche-multi.json" "/missing" 2> /dev/null || true)"
if [ "$match_idx" = 2 ]; then
  passed=$((passed + 1))
else
  failed=$((failed + 1))
  echo "conformance: selftest: failed case: quiche_dump match returned '$match_idx', wanted '2'"
fi
# CONFORMANCE_REQUIRE turns a missing tool into a failure (exit 1).
work="$(mktemp -d)"
req_out="$(CONF_WORK="$work" CONFORMANCE_RESULTS="$work" CONFORMANCE_REQUIRE="selftest" sh -c '. "$1/lib.sh"; conf_begin selftest; conf_skip "fake-tool"' sh "$here")"
req_rc=$?
rm -rf "$work"
if [ "$req_rc" -eq 1 ] && echo "$req_out" | grep -q "failed: fake-tool missing, and CONFORMANCE_REQUIRE asks for this protocol"; then
  passed=$((passed + 1))
else
  failed=$((failed + 1))
  echo "conformance: selftest: failed case: CONFORMANCE_REQUIRE missing-tool did not fail (status $req_rc)"
fi
# POSIX syntax check across conformance scripts and scripts/interop.sh.
for sh_file in "$here"/*.sh "$here/../interop.sh"; do
  [ -f "$sh_file" ] || continue
  if sh -n "$sh_file" 2> /dev/null; then
    passed=$((passed + 1))
  else
    failed=$((failed + 1))
    echo "conformance: selftest: failed case: sh -n $(basename "$sh_file")"
  fi
done
# A report in which nothing passed (h2spec-nopass.junit.xml: its one case is the expected failure) goes
# through the reader and then conf_end, which must fail it by the name "no case passed".
work="$(mktemp -d)"
python3 -I "$here/junit_report.py" "$s/h2spec-nopass.junit.xml" 1 "over cleartext" http2/3.5 "invalid connection preface" > "$work/lines"
nothing="$(CONF_WORK="$work" CONFORMANCE_RESULTS="$work" sh -c '. "$1/lib.sh"; conf_begin selftest; conf_append "$2/lines"; conf_end "a tool"' sh "$here" "$work")"
rc=$?
rm -rf "$work"
if [ "$rc" -ne 0 ] && echo "$nothing" | grep -q "failed case: no case passed"; then
  passed=$((passed + 1))
else
  failed=$((failed + 1))
  echo "conformance: selftest: failed case: a report in which nothing passed did not fail (status $rc)"
fi
echo "conformance: selftest: passed $passed, failed $failed"
[ "$failed" -eq 0 ]
