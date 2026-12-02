"""The cases of scripts/conformance/smtp.sh, run with smtplib against the sample server.

    python3 -I smtp_roundtrip.py <host> <smtp port> <smtps port>

Prints one line for each case: `pass|<name>|` or `fail|<name>|<what happened>`. The reply codes
checked are those of RFC 5321 (section 4.2.1 and 4.2.4 for the codes, 4.1.1 for the commands) and
of RFC 3207 for STARTTLS and RFC 4954 for AUTH.
"""

import smtplib
import ssl
import sys

host, smtp_port, smtps_port = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
TIMEOUT = 20
MESSAGE = b"From: a@client.test\r\nTo: b@server.test\r\nSubject: hi\r\n\r\nhello\r\n.dot line\r\n"

# The certificate of the sample server is self-signed, for `localhost`.
context = ssl.create_default_context()
context.check_hostname = False
context.verify_mode = ssl.CERT_NONE


def case(name, body):
    try:
        body()
        print("pass|%s|" % name)
    except Exception as error:  # a failed check or a client error is one failed case
        text = " ".join(repr(error).split())
        print("fail|%s|%s" % (name, text.replace("|", "/")[:300]))
    sys.stdout.flush()


def expect(got, wanted, what):
    code = got[0] if isinstance(got, tuple) else got
    if code not in wanted:
        raise AssertionError("%s: got %r, wanted one of %r" % (what, got, wanted))


def send_one_mail(smtp):
    """MAIL, RCPT and DATA. The final reply to the data is the server's own to give: 250 if the
    application takes mail, else a 4xx or 5xx (the sample ledger has no command for mail)."""
    expect(smtp.mail("a@client.test"), (250,), "MAIL FROM")
    expect(smtp.rcpt("b@server.test"), (250, 251), "RCPT TO")
    try:
        smtp.data(MESSAGE)
    except smtplib.SMTPDataError as error:
        if not 400 <= error.smtp_code < 600:
            raise AssertionError("the final reply to DATA was %d" % error.smtp_code)


def plain_greeting_and_ehlo():
    with smtplib.SMTP(host, smtp_port, timeout=TIMEOUT) as smtp:
        expect(smtp.ehlo(), (250,), "EHLO")
        if not smtp.has_extn("starttls"):
            raise AssertionError("STARTTLS is not offered: %r" % smtp.esmtp_features)


def starttls_then_ehlo_offers_auth():
    with smtplib.SMTP(host, smtp_port, timeout=TIMEOUT) as smtp:
        smtp.ehlo()
        expect(smtp.starttls(context=context), (220,), "STARTTLS")
        expect(smtp.ehlo(), (250,), "EHLO after STARTTLS")
        if not smtp.has_extn("auth"):
            raise AssertionError("AUTH is not offered over TLS: %r" % smtp.esmtp_features)


def a_mail_over_plain_tcp_and_the_session_goes_on():
    with smtplib.SMTP(host, smtp_port, timeout=TIMEOUT) as smtp:
        smtp.ehlo()
        send_one_mail(smtp)
        expect(smtp.rset(), (250,), "RSET")
        expect(smtp.noop(), (250,), "NOOP")
        expect(smtp.quit(), (221,), "QUIT")


def a_mail_after_starttls():
    with smtplib.SMTP(host, smtp_port, timeout=TIMEOUT) as smtp:
        smtp.ehlo()
        smtp.starttls(context=context)
        smtp.ehlo()
        send_one_mail(smtp)
        expect(smtp.quit(), (221,), "QUIT")


def rcpt_before_mail_is_a_bad_sequence():
    with smtplib.SMTP(host, smtp_port, timeout=TIMEOUT) as smtp:
        smtp.ehlo()
        expect(smtp.docmd("RCPT", "TO:<b@server.test>"), (503,), "RCPT before MAIL")


def an_unknown_command_is_a_syntax_error():
    with smtplib.SMTP(host, smtp_port, timeout=TIMEOUT) as smtp:
        smtp.ehlo()
        expect(smtp.docmd("FROB"), (500,), "an unknown command")


def smtps_greeting_auth_and_a_mail():
    with smtplib.SMTP_SSL(host, smtps_port, timeout=TIMEOUT, context=context) as smtp:
        expect(smtp.ehlo(), (250,), "EHLO over SMTPS")
        if not smtp.has_extn("auth"):
            raise AssertionError("AUTH is not offered: %r" % smtp.esmtp_features)
        expect(smtp.login("smith@client.test", "token-1"), (235,), "AUTH")
        send_one_mail(smtp)
        expect(smtp.quit(), (221,), "QUIT")


case("a greeting, EHLO, and STARTTLS offered on the plain listener", plain_greeting_and_ehlo)
case("STARTTLS upgrades the session and AUTH is then offered", starttls_then_ehlo_offers_auth)
case("a mail over plain TCP, then RSET, NOOP and QUIT", a_mail_over_plain_tcp_and_the_session_goes_on)
case("a mail after STARTTLS", a_mail_after_starttls)
case("RCPT before MAIL is 503", rcpt_before_mail_is_a_bad_sequence)
case("an unknown command is 500", an_unknown_command_is_a_syntax_error)
case("SMTPS: EHLO, AUTH PLAIN and a mail", smtps_greeting_auth_and_a_mail)
