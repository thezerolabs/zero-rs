#!/bin/sh
# MQTT: the interoperability tests of the Eclipse Paho project (paho.mqtt.testing), against the MQTT
# listener of the sample server (CONF_MQTT_PORT). They are Python unittest modules that drive a
# broker as a client, one for MQTT 3.1.1 (interoperability/client_test.py) and one for MQTT 5.0
# (interoperability/client_test5.py); each that is in the checkout is run.
#
# The checkout is the owner's to make: CONFORMANCE_PAHO_TESTING names the folder that holds
# `interoperability/`. Nothing is downloaded by this script. Without the folder, or without python3,
# the script is skipped.
#
# The modules use the standard `unittest` runner, so the counts are read from its summary: the
# cases run, those that failed (FAIL), those that raised an error (ERROR) and those it skipped.
# Each failed or errored case is recorded under its name. The tests of the suite expect what a
# general broker does (retained messages, will messages, shared subscriptions, topic aliases),
# and the sample server maps an MQTT publish to a command of the application, so the failures are
# to be read case by case in the result, against what the server's documentation says it supports.
. "$(dirname "$0")/lib.sh"
conf_begin mqtt
suite="${CONFORMANCE_PAHO_TESTING:-}"
if [ -z "$suite" ] || [ ! -d "$suite/interoperability" ]; then
  conf_skip "the Paho interoperability suite (paho.mqtt.testing; CONFORMANCE_PAHO_TESTING names its folder)"
fi
command -v python3 > /dev/null 2>&1 || conf_skip python3
host="${CONF_HOST:-127.0.0.1}"
revision="$(git -C "$suite" rev-parse --short HEAD 2> /dev/null || echo unknown)"
pyversion="$(python3 --version 2>&1 | sed 's/^Python //')"
ranany=""

# run_module <file> <label>: one module of the suite, and its cases recorded.
run_module() {
  file="$1"
  label="$2"
  [ -f "$suite/interoperability/$file" ] || return 0
  ranany=yes
  out="$conf_work/paho-$label.out"
  (cd "$suite/interoperability" &&
    conf_run python3 "$file" --hostname "$host" --port "$CONF_MQTT_PORT") > "$out" 2>&1
  code=$?
  if [ "$code" -eq 124 ] || [ "$code" -eq 137 ]; then
    conf_case fail "$label: the suite finished" "it hit the limit of $conf_limit seconds"
    return 0
  fi
  total="$(sed -n 's/^Ran \([0-9]*\) tests* in .*/\1/p' "$out" | tail -n 1)"
  if [ -z "$total" ]; then
    conf_case fail "$label: the suite finished" "no summary; exit $code: $(tail -n 3 "$out" | tr '\n' ' ')"
    return 0
  fi
  line="$(grep -E '^(OK|FAILED)' "$out" | tail -n 1)"
  failures="$(echo "$line" | sed -n 's/.*failures=\([0-9]*\).*/\1/p')"
  errors="$(echo "$line" | sed -n 's/.*errors=\([0-9]*\).*/\1/p')"
  skipped="$(echo "$line" | sed -n 's/.*skipped=\([0-9]*\).*/\1/p')"
  failures="${failures:-0}"
  errors="${errors:-0}"
  skipped="${skipped:-0}"
  conf_cases_n pass "$((total - failures - errors - skipped))" "$label: the cases that passed"
  [ "$skipped" -eq 0 ] || conf_cases_n skipped "$skipped" "$label: the cases the suite skipped"
  # `FAIL: test_name (module.Class.test_name)` and `ERROR: ...` start the report of each.
  named="$(grep -cE '^(FAIL|ERROR): ' "$out" || true)"
  grep -E '^(FAIL|ERROR): ' "$out" | while IFS= read -r l; do
    conf_cases_n fail 1 "$label: ${l#*: }" "${l%%:*} of the suite"
  done
  # What the summary counts and the report does not name still counts as failed.
  unnamed=$((failures + errors - named))
  if [ "$unnamed" -gt 0 ]; then
    conf_cases_n fail "$unnamed" "$label: cases that failed and were not named in the report"
  fi
}

run_module client_test.py "MQTT 3.1.1"
run_module client_test5.py "MQTT 5.0"
[ -n "$ranany" ] || conf_skip "client_test.py and client_test5.py in the Paho interoperability suite"
conf_end "paho.mqtt.testing $revision (python3 $pyversion)"
