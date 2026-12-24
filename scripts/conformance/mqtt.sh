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
if [ -z "$suite" ] && [ -n "${HOME:-}" ] && [ -f "$HOME/.local/conformance/paho.mqtt.testing/interoperability/client_test.py" ]; then
  suite="$HOME/.local/conformance/paho.mqtt.testing"
fi
command -v python3 > /dev/null 2>&1 || conf_skip python3
has_paho_testing=0
if [ -n "$suite" ] && [ -f "$suite/interoperability/client_test.py" ]; then
  has_paho_testing=1
fi
has_paho_mqtt=0
if python3 -B -c "import paho.mqtt.client" > /dev/null 2>&1; then
  has_paho_mqtt=1
fi
if [ "$has_paho_testing" -eq 0 ] && [ "$has_paho_mqtt" -eq 0 ]; then
  conf_skip "the Paho interoperability suite (paho.mqtt.testing or paho-mqtt)"
fi
host="${CONF_HOST:-127.0.0.1}"
pyversion="$(python3 --version 2>&1 | sed 's/^Python //')"
tools=""
if [ "$has_paho_testing" -eq 1 ]; then
  revision="$(git -C "$suite" rev-parse --short HEAD 2> /dev/null || echo unknown)"
  tools="paho.mqtt.testing $revision"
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
fi

# Binding-aware MQTT 3.1.1 tests (uses paho-mqtt when installed, else mqtt.clients.V311).
blabel="MQTT 3.1.1 binding"
breport="$(CDPATH= cd -- "$conf_work" && pwd)/mqtt-binding.report"
: > "$breport"
if [ "$has_paho_mqtt" -eq 1 ]; then
  pm_ver="$(python3 -B -c "import importlib.metadata as m; print(m.version('paho-mqtt'))" 2> /dev/null || echo unknown)"
  tools="${tools:+$tools, }paho-mqtt $pm_ver"
elif [ "$has_paho_testing" -eq 1 ]; then
  tools="${tools:+$tools }mqtt.clients.V311"
fi
CONF_HOST="$host" CONF_MQTT_PORT="$CONF_MQTT_PORT" CONFORMANCE_PAHO_TESTING="$suite" \
  conf_run python3 -B - "$conf_dir/mqtt_binding_test.py" "$breport" << 'PY' \
  > "$conf_work/mqtt-binding.out" 2> "$conf_work/mqtt-binding.err"
import importlib.util, sys, unittest

spec = importlib.util.spec_from_file_location("mqtt_binding_test", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
suite = unittest.defaultTestLoader.loadTestsFromModule(mod)
with open(sys.argv[2], "w") as out:
    result = unittest.TextTestRunner(stream=out, verbosity=2).run(suite)
sys.exit(0 if result.wasSuccessful() else 1)
PY
bcode=$?
if [ "$bcode" -eq 124 ] || [ "$bcode" -eq 137 ]; then
  conf_case fail "$blabel: the suite finished" "it hit the limit of $conf_limit seconds"
else
  python3 -I "$conf_dir/unittest_report.py" "$breport" "$bcode" "$blabel" \
    > "$conf_work/binding.cases" 2> "$conf_work/binding.err" ||
    conf_case fail "$blabel: the output was read" "the reader failed: $(tail -n 2 "$conf_work/binding.err" | tr '\n' ' ')"
  conf_append "$conf_work/binding.cases"
fi
conf_end "$tools (python3 $pyversion)" "only MQTT 3.1.1 is run"
