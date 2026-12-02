#!/bin/sh
# SMTP: a round trip with a client from outside the project, Python's smtplib (the standard
# library of python3), against two listeners of the sample server: the plain one on
# CONF_SMTP_PORT (the greeting, EHLO, STARTTLS and the commands of one mail) and SMTPS on
# CONF_SMTPS_PORT (TLS from the first byte, AUTH PLAIN, and a mail). The sample application has no
# command for mail, so it refuses a message after DATA with a 4xx or 5xx: the script takes that
# final reply, or a 250, as the server's answer, and checks that the session goes on after it.
# What each case checks is in smtp_roundtrip.py. Without python3 the script is skipped.
. "$(dirname "$0")/lib.sh"
conf_begin smtp
command -v python3 > /dev/null 2>&1 || conf_skip python3
version="$(python3 --version 2>&1 | sed 's/^Python //')"
conf_run python3 -I "$conf_dir/smtp_roundtrip.py" "${CONF_HOST:-127.0.0.1}" \
  "$CONF_SMTP_PORT" "$CONF_SMTPS_PORT" > "$conf_work/smtp.out" 2> "$conf_work/smtp.err"
code=$?
while IFS='|' read -r status name detail; do
  conf_case "$status" "$name" "$detail"
done < "$conf_work/smtp.out"
if [ "$code" -ne 0 ]; then
  conf_case fail "the client ran to its end" \
    "exit $code: $(tail -n 3 "$conf_work/smtp.err" | tr '\n' ' ')"
fi
conf_end "python3 $version (smtplib)"
