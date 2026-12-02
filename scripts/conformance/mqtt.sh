#!/bin/sh
# MQTT: the interoperability tests of the Eclipse Paho project (paho.mqtt.testing), against the MQTT
# listener of the sample server (CONF_MQTT_PORT). Only the MQTT 3.1.1 tests are run
# (interoperability/client_test.py): the carrier speaks 3.1.1 alone and answers any other protocol
# level with return code 1, so every case of client_test5.py would fail for that reason.
#
# The checkout is the owner's to make: CONFORMANCE_PAHO_TESTING names the folder that holds
# `interoperability/`. Nothing is downloaded by this script. Without the folder, or without python3,
# the script is skipped.
#
# The suite expects what a general broker does (fixed topics, wildcards, wills, retained messages),
# and the plain binding of the carrier takes only c/<name>/<key>, s/<name>/<key> and t/<key>. So many
# cases fail by design. mqtt-expected-failures.txt, in this folder, lists them one on a line with the
# reason taken from protocols/mqtt/src/lib.rs. A case on the list that fails is `expected` and counts
# as neither passed nor failed; a case on the list that passes, and a case off it that fails, fail the
# run, by name. THE LIST WAS WRITTEN FROM THE CODE WITHOUT THE TOOL, and must be corrected on the first
# real run.
#
# The result is read by unittest_report.py from the verbose output of the unittest runner. `-v` after the
# port, and the `--hostname` and `--port` options, are from memory of the suite and are on the list for
# the first run. The output goes to the folder the runner prints.
#
# FIRST RUN, to check (from the second review): that Paho's standard output and unittest's standard error
# are what they are assumed to be here (the report on standard error: if the suite prints its report on
# standard output the reader finds no `Ran N tests` and fails with "could not read"); that `-v` and the
# options are accepted; and that the name `test_retained_message` on the list is right (the reviewer
# recalls `test_retained_messages`; a name that matches no case fails the run by name).
. "$(dirname "$0")/lib.sh"
conf_begin mqtt
suite="${CONFORMANCE_PAHO_TESTING:-}"
if [ -z "$suite" ] || [ ! -d "$suite/interoperability" ]; then
  conf_skip "the Paho interoperability suite (paho.mqtt.testing; CONFORMANCE_PAHO_TESTING names its folder)"
fi
command -v python3 > /dev/null 2>&1 || conf_skip python3
[ -f "$suite/interoperability/client_test.py" ] || conf_skip "client_test.py in the Paho interoperability suite"
host="${CONF_HOST:-127.0.0.1}"
revision="$(git -C "$suite" rev-parse --short HEAD 2> /dev/null || echo unknown)"
pyversion="$(python3 --version 2>&1 | sed 's/^Python //')"
label="MQTT 3.1.1"
# -B: nothing is written into the owner's checkout. Paho's own output and the runner's are kept apart
# in two files; the runner of unittest writes its report (the case lines, the summary) to standard
# error, and that is what the reader is given.
out="$conf_work/paho-mqtt-3.1.1.err"
(cd "$suite/interoperability" &&
  conf_run python3 -B client_test.py --hostname "$host" --port "$CONF_MQTT_PORT" -v) > "$conf_work/paho-mqtt-3.1.1.out" 2> "$out"
code=$?
if [ "$code" -eq 124 ] || [ "$code" -eq 137 ]; then
  conf_case fail "$label: the suite finished" "it hit the limit of $conf_limit seconds"
else
  python3 -I "$conf_dir/unittest_report.py" "$out" "$code" "$label" "$conf_dir/mqtt-expected-failures.txt" \
    > "$conf_work/paho.cases" 2> "$conf_work/paho.err" ||
    conf_case fail "$label: the output was read" "the reader failed: $(tail -n 2 "$conf_work/paho.err" | tr '\n' ' ')"
  conf_append "$conf_work/paho.cases"
fi
conf_end "paho.mqtt.testing $revision (python3 $pyversion)" "only MQTT 3.1.1 is run; the list of expected failures was written without the tool"
