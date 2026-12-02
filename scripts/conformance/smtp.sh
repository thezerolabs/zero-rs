#!/bin/sh
# SMTP: a round trip with a client from outside the project, Python's smtplib (the standard
# library of python3), against three listeners of the sample server. The plain one on CONF_SMTP_PORT (the
# greeting, EHLO, STARTTLS and the commands of one mail) and SMTPS on CONF_SMTPS_PORT (TLS from the first
# byte, AUTH PLAIN, and a mail) belong to the ledger, whose application has no command for mail, so it
# refuses a message after the end of the data: a refused message is not a sent mail, and the cases that
# send one check the reply codes exactly (354 to DATA, then a 250 or a 4xx or 5xx with an enhanced status
# code). The third is the mail mode (`--mail-accept`, CONF_MAIL_PORT, and CONF_MAIL_HTTP_PORT for its HTTP
# listener): an inbox that takes mail and a check that knows one credential. Against it the script shows a
# mail taken with 250 and a position, counted, and its content read back with dot-stuffing undone, a mail
# to a closed mailbox refused with 550, data with a bare LF . LF turned down, and AUTH that decides (a
# credential that is not known refused with 535, the known one taken). It also checks what the server
# documents and no accepting server is needed for: PIPELINING, SIZE, 8BITMIME, the command line length,
# STARTTLS followed by a command in one packet, AUTH before TLS, and commands out of order. What each
# case checks is in smtp_roundtrip.py. Without python3 the script is skipped.
. "$(dirname "$0")/lib.sh"
conf_begin smtp
command -v python3 > /dev/null 2>&1 || conf_skip python3
version="$(python3 --version 2>&1 | sed 's/^Python //')"
conf_run python3 -I "$conf_dir/smtp_roundtrip.py" "${CONF_HOST:-127.0.0.1}" \
  "$CONF_SMTP_PORT" "$CONF_SMTPS_PORT" "$CONF_MAIL_PORT" "$CONF_MAIL_HTTP_PORT" > "$conf_work/smtp.out" 2> "$conf_work/smtp.err"
code=$?
conf_append "$conf_work/smtp.out"
if [ "$code" -ne 0 ]; then
  conf_case fail "the client ran to its end" \
    "exit $code: $(tail -n 3 "$conf_work/smtp.err" | tr '\n' ' ')"
fi
conf_end "python3 $version (smtplib)"
