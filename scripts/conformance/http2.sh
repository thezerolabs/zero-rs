#!/bin/sh
# HTTP/2: h2spec, so that the run recorded in the decisions (h2spec 2.6.0, 145 of 146 cases over
# TLS) can be made again. The flags below are this script's own; the record does not give them.
#
# Two runs of h2spec against the sample server:
#   over TLS     the HTTPS listener (CONF_HTTPS_PORT), `h2spec -t -k`: TLS with ALPN h2, the
#                self-signed certificate not checked. Recorded: 146 cases, 145 passed, 1 skipped
#                (6.9.2/2 needs an answer longer than the window it sets), none failed.
#   cleartext    the plain HTTP listener (CONF_HTTP_PORT), HTTP/2 with prior knowledge. Recorded:
#                144 passed, 1 skipped and 1 failed, the case 3.5/2.
#
# The failure of 3.5/2 over cleartext is known and stays. The plain listener tells HTTP/2 from
# HTTP/1.1 by the first four bytes, `PRI `; what does not begin with them is HTTP/1.1, so the
# invalid preface of 3.5/2 is answered as a bad HTTP/1.1 request (a 400 and a close), which h2spec
# reads as a frame. A preface that begins `PRI ` and goes wrong is answered with GOAWAY and
# PROTOCOL_ERROR, as the case asks. Over TLS, where ALPN has already said `h2`, the case passes.
# This script records that one case as expected, and counts it as neither passed nor failed; any
# other case that fails, and 3.5/2 failing over TLS, is a failure of the run.
#
# Needs h2spec (github.com/summerwind/h2spec). Without it the script is skipped.
. "$(dirname "$0")/lib.sh"
conf_begin http2
command -v h2spec > /dev/null 2>&1 || conf_skip h2spec
version="$(h2spec --version 2>&1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n 1)"
host="${CONF_HOST:-127.0.0.1}"

# the_failures <output>: the case of each failure in the output of h2spec, once each, as
# <section>/<number> (3.5/2): the section is the last line that begins with a number, dots and a
# final dot (at any depth), and the case is a line with a cross, its number before the colon.
the_failures() {
  awk '
    /^ +[0-9]+(\.[0-9]+)*\. / { section = $1; sub(/\.$/, "", section) }
    /^ +(×|✖|✗|X) [0-9]+:/ { n = $2; sub(/:$/, "", n); print section "/" n }
  ' "$1" | sort -u
}

# run_h2spec <label> <expected failures> <argument>...: one run of h2spec, and its cases recorded.
run_h2spec() {
  label="$1"
  expected="$2"
  shift 2
  out="$conf_work/h2spec-$label.out"
  conf_run h2spec -h "$host" "$@" > "$out" 2>&1
  code=$?
  summary="$(grep -E '^[0-9]+ tests, [0-9]+ passed, [0-9]+ skipped, [0-9]+ failed' "$out" | tail -n 1)"
  if [ "$code" -eq 124 ] || [ "$code" -eq 137 ]; then
    conf_case fail "$label: h2spec finished" "it hit the limit of $conf_limit seconds"
    return
  fi
  if [ -z "$summary" ]; then
    conf_case fail "$label: h2spec finished" "no summary line; exit $code: $(tail -n 3 "$out" | tr '\n' ' ')"
    return
  fi
  passed="$(echo "$summary" | sed 's/^[0-9]* tests, \([0-9]*\) passed.*/\1/')"
  skipped="$(echo "$summary" | sed 's/.*, \([0-9]*\) skipped.*/\1/')"
  failed="$(echo "$summary" | sed 's/.*, \([0-9]*\) failed.*/\1/')"
  conf_cases_n pass "$passed" "$label: the cases that passed"
  [ "$skipped" -eq 0 ] || conf_cases_n skipped "$skipped" "$label: the cases h2spec skipped"
  failures="$(the_failures "$out")"
  unexplained="$failed"
  for id in $failures; do
    if [ "$id" = "$expected" ]; then
      conf_cases_n expected 1 "$label: $id" \
        "known and kept: bytes that do not begin PRI are HTTP/1.1 on the plain listener"
      unexplained=$((unexplained - 1))
    else
      conf_cases_n fail 1 "$label: $id" "see h2spec's own report"
      unexplained=$((unexplained - 1))
    fi
  done
  [ "$unexplained" -ge 0 ] || unexplained=0
  if [ "$unexplained" -gt 0 ]; then
    conf_cases_n fail "$unexplained" "$label: cases that failed and were not named in the output" \
      "the cases of h2spec's report could not be read"
  fi
  sed -n '/^Failures:/,$p' "$out" | head -n 60 >> "$conf_work/h2spec-failures.txt"
}

run_h2spec "over TLS" none -p "$CONF_HTTPS_PORT" -t -k
run_h2spec "over cleartext" 3.5/2 -p "$CONF_HTTP_PORT"
conf_end "h2spec $version" "run over TLS: h2spec -t -k against the HTTPS listener; run over cleartext: HTTP/2 with prior knowledge against the plain HTTP listener" \
  "the failure of 3.5/2 over cleartext is expected and counts as neither passed nor failed"
