# Shared by the scripts of scripts/conformance/. Sourced, never run.
#
# A script of one protocol follows this order:
#
#   . "$(dirname "$0")/lib.sh"
#   conf_begin <protocol>
#   ... find its tool with `command -v`; if it is missing: conf_skip "<what is missing>"
#   ... run the tool under `conf_run`, and record each case with `conf_case`
#   conf_end "<tool> <version>"
#
# `conf_skip` and `conf_end` write scripts/conformance/results/<protocol>.txt and print the
# protocol's line on standard output, which is `conformance: <protocol>: passed <n>, failed <n>,
# tool <name> <version>` or `conformance: <protocol>: skipped: <tool> missing`. A failed case is
# printed after it on a line of its own that begins `conformance: <protocol>: failed case:`.
# Nothing else goes to standard output: the rest goes to standard error or into the working
# directory (CONF_WORK), which the runner removes.
#
# Where the listeners are comes from the runner, in CONF_HOST, CONF_HTTP_PORT, CONF_HTTPS_PORT
# (TCP for HTTPS, and UDP for HTTP/3 on the same number), CONF_MQTT_PORT, CONF_SMTP_PORT and
# CONF_SMTPS_PORT, and for the sample server's mail mode CONF_MAIL_PORT (SMTP, which takes mail) and
# CONF_MAIL_HTTP_PORT (HTTP: the count of a mailbox and the content of a mail). The echo endpoint is
# on the HTTP listener, at /echo. CONFORMANCE_REQUIRE makes a missing tool a failure (see run.sh). How long one run of a tool may take is CONFORMANCE_TOOL_SECONDS (default 900).
# A script exits 0 when it passed or was skipped, 1 when a case failed, and 2 for its own error.

conf_dir="$(cd "$(dirname "$0")" && pwd)"
conf_root="$(cd "$conf_dir/../.." && pwd)"
conf_results="${CONFORMANCE_RESULTS:-$conf_dir/results}"
conf_limit="${CONFORMANCE_TOOL_SECONDS:-900}"

# conf_commit: the commit this run is of, from CONFORMANCE_COMMIT or else the clone it runs in.
conf_commit() {
  if [ -n "${CONFORMANCE_COMMIT:-}" ]; then
    echo "$CONFORMANCE_COMMIT"
  else
    git -C "$conf_root" rev-parse --short HEAD 2> /dev/null || echo unknown
  fi
}

# conf_begin <protocol>: starts the record of one protocol.
conf_begin() {
  conf_protocol="$1"
  conf_work="${CONF_WORK:-$(mktemp -d)}"
  conf_cases="$conf_work/$conf_protocol.cases"
  : > "$conf_cases"
  mkdir -p "$conf_results"
}

# conf_run <command>...: runs a tool under a time limit. Status 124 is a run that hit it.
conf_run() {
  timeout -k 10 "$conf_limit" "$@"
}

# conf_probe <command>...: runs the short run of a tool that tells its version, under a time limit.
conf_probe() {
  timeout -k 5 30 "$@" 2>&1
}

# conf_case <pass|fail|expected> <name> [<detail>]: records one case. An `expected` case is one that
# is known to fail and why: it counts as neither passed nor failed, and the detail says why.
conf_case() {
  conf_cases_n "$1" 1 "$2" "${3:-}"
}

# conf_cases_n <pass|fail|expected> <count> <name> [<detail>]: records a count of cases of a tool
# that gives only a total, under one name.
conf_cases_n() {
  printf '%s|%s|%s|%s\n' "$1" "$2" "$3" "${4:-}" >> "$conf_cases"
}

# conf_count <pass|fail|expected>: how many cases of that kind were recorded.
conf_count() {
  awk -F '|' -v kind="$1" '$1 == kind { n += $2 } END { print n + 0 }' "$conf_cases"
}

# conf_write <result line> <tool> [<note>...]: the file of the protocol, from the cases so far.
conf_write() {
  line="$1"
  tool="$2"
  shift 2
  {
    echo "protocol: $conf_protocol"
    echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "commit: $(conf_commit)"
    [ -n "$tool" ] && echo "tool: $tool"
    echo "result: $line"
    for note in "$@"; do
      echo "note: $note"
    done
    awk -F '|' '{
      detail = $4; for (i = 5; i <= NF; i++) detail = detail "|" $i
      printf "%s: %s%s%s\n", $1, $3, ($2 == 1 ? "" : " [" $2 " cases]"), (detail == "" ? "" : " (" detail ")")
    }' "$conf_cases"
  } > "$conf_results/$conf_protocol.txt"
}

# conf_required: whether a missing tool is a failure for this protocol, as CONFORMANCE_REQUIRE says:
# `all`, or the protocols' names separated by spaces or commas.
conf_required() {
  for r in $(echo "${CONFORMANCE_REQUIRE:-}" | tr ',' ' '); do
    if [ "$r" = all ] || [ "$r" = "$conf_protocol" ]; then
      return 0
    fi
  done
  return 1
}

# conf_skip <what is missing>: the tool is not there. Prints the skipped line, records it and exits
# 0; with the protocol in CONFORMANCE_REQUIRE it is a failure instead, and exits 1.
conf_skip() {
  if conf_required; then
    echo "conformance: $conf_protocol: failed: $1 missing, and CONFORMANCE_REQUIRE asks for this protocol"
    conf_write "failed: $1 missing, and CONFORMANCE_REQUIRE asks for this protocol" ""
    exit 1
  fi
  echo "conformance: $conf_protocol: skipped: $1 missing"
  conf_write "skipped: $1 missing" ""
  exit 0
}

# conf_append <file>: adds the case lines a reader of a tool's output printed.
conf_append() {
  cat "$1" >> "$conf_cases"
}

# conf_end <tool and version> [<note>...]: counts the cases, records them, prints the line, and
# exits 1 if one failed, or if none passed.
conf_end() {
  tool="$1"
  shift
  passed="$(conf_count pass)"
  if [ "$passed" -eq 0 ]; then
    # The tool ran and not one case passed: that is a failure, whatever else was recorded.
    conf_case fail "no case passed" "the tool ran, and nothing it reported passed"
  fi
  failed="$(conf_count fail)"
  conf_write "passed $passed, failed $failed" "$tool" "$@"
  echo "conformance: $conf_protocol: passed $passed, failed $failed, tool $tool"
  awk -F '|' -v p="$conf_protocol" '$1 == "fail" {
    detail = $4; for (i = 5; i <= NF; i++) detail = detail "|" $i
    printf "conformance: %s: failed case: %s%s\n", p, $3, (detail == "" ? "" : " (" detail ")")
  }' "$conf_cases"
  [ "$failed" -eq 0 ] || exit 1
  exit 0
}
