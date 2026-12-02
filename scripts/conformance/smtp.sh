#!/bin/sh
# SMTP: a round trip with a client from outside the project, Python's smtplib (the standard
# library of python3), against two listeners of the sample server: the plain one on
# CONF_SMTP_PORT (the greeting, EHLO, STARTTLS and the commands of one mail) and SMTPS on
# CONF_SMTPS_PORT (TLS from the first byte, AUTH PLAIN, and a mail). The sample application has no
# command for mail, so it refuses a message after the end of the data: a refused message is not a sent
# mail, and the cases that send one check the reply codes exactly (354 to DATA, then a 250 or a 4xx or
# 5xx with an enhanced status code). The script also checks what the server documents and no accepting
# server is needed for: PIPELINING, SIZE, 8BITMIME, the command line length, a bare LF in the data,
# STARTTLS followed by a command in one packet, AUTH before TLS, and commands out of order. What each
# case checks is in smtp_roundtrip.py. Dot-stuffing and the content of a message wait for an example
# server that accepts mail (a later lane). Without python3 the script is skipped.
. "$(dirname "$0")/lib.sh"
conf_begin smtp
command -v python3 > /dev/null 2>&1 || conf_skip python3
version="$(python3 --version 2>&1 | sed 's/^Python //')"
conf_run python3 -I "$conf_dir/smtp_roundtrip.py" "${CONF_HOST:-127.0.0.1}" \
  "$CONF_SMTP_PORT" "$CONF_SMTPS_PORT" > "$conf_work/smtp.out" 2> "$conf_work/smtp.err"
code=$?
conf_append "$conf_work/smtp.out"
if [ "$code" -ne 0 ]; then
  conf_case fail "the client ran to its end" \
    "exit $code: $(tail -n 3 "$conf_work/smtp.err" | tr '\n' ' ')"
fi
conf_end "python3 $version (smtplib)"
