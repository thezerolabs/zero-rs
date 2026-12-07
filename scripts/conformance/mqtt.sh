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
# and the plain binding of the carrier takes only c/<name>/<key>, s/<name>/<key> and t/<key>. So
# eight of the ten unittest cases fail by design. mqtt-expected-failures.txt, in this folder, lists
# them one on a line with the reason taken from protocols/mqtt/src/lib.rs. A case on the list that
# fails is `expected` and counts as neither passed nor failed; a case on the list that passes, and a
# case off it that fails, fail the run, by name.
#
# Verified against paho.mqtt.testing fdab9d2: running `client_test.py --hostname ... --port ... -v`
# directly fails in two places upstream: its own `getopt.gnu_getopt` rejects `-v`, and it then calls
# `unittest.main()` without stripping `--hostname`/`--port` from `sys.argv`. Importing `client_test`,
# setting the same module globals as its `__main__` block, and running `unittest.TextTestRunner` with
# `verbosity=2` onto a dedicated report file runs the unmodified suite cleanly and keeps Paho's own
# `traceback.print_exc()` calls and Python deprecation warnings in `.err` so per-case lines stay intact.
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
# -B: nothing is written into the owner's checkout. Paho's stdout, Paho's stderr (tracebacks, logging,
# warnings), and unittest's verbose report are written to separate files.
# Resolve the report path to an absolute path before changing into the Paho suite directory so
# relative CONF_WORK paths still write back to the caller's working directory.
report="$(CDPATH= cd -- "$conf_work" && pwd)/paho-mqtt-3.1.1.report"
: > "$report"
(cd "$suite/interoperability" &&
  conf_run python3 -B - "$host" "$CONF_MQTT_PORT" "$report" << 'PY'
import logging, sys, unittest, client_test

client_test.host = sys.argv[1]
client_test.port = int(sys.argv[2])
client_test.topics = ("TopicA", "TopicA/B", "Topic/C", "TopicA/C", "/TopicA")
client_test.wildtopics = ("TopicA/+", "+/C", "#", "/#", "/+", "+/+", "TopicA/#")
client_test.nosubscribe_topics = ("test/nosubscribe",)
logging.getLogger().setLevel(logging.ERROR)
suite = unittest.defaultTestLoader.loadTestsFromModule(client_test)
with open(sys.argv[3], "w") as out:
    result = unittest.TextTestRunner(stream=out, verbosity=2).run(suite)
sys.exit(0 if result.wasSuccessful() else 1)
PY
) > "$conf_work/paho-mqtt-3.1.1.out" 2> "$conf_work/paho-mqtt-3.1.1.err"
code=$?
if [ "$code" -eq 124 ] || [ "$code" -eq 137 ]; then
  conf_case fail "$label: the suite finished" "it hit the limit of $conf_limit seconds"
else
  python3 -I "$conf_dir/unittest_report.py" "$report" "$code" "$label" "$conf_dir/mqtt-expected-failures.txt" \
    > "$conf_work/paho.cases" 2> "$conf_work/paho.err" ||
    conf_case fail "$label: the output was read" "the reader failed: $(tail -n 2 "$conf_work/paho.err" | tr '\n' ' ')"
  conf_append "$conf_work/paho.cases"
fi
conf_end "paho.mqtt.testing $revision (python3 $pyversion)" "only MQTT 3.1.1 is run"
