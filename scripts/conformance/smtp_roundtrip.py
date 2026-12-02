"""The cases of scripts/conformance/smtp.sh, run against the sample server.

    python3 -I smtp_roundtrip.py <host> <smtp port> <smtps port>

Prints one line for each case: `pass|1|<name>|` or `fail|1|<name>|<what happened>`. Most cases use
smtplib, a client from outside the project; the cases that need bytes smtplib would not send (several
commands in one write, a command after STARTTLS in the same packet, a bare LF in data, a line that is
too long) use a plain socket. The replies expected are those of RFC 5321 (4.2, 4.5.3.1.4), RFC 3207,
RFC 4954, RFC 2920 (PIPELINING), RFC 1870 (SIZE), RFC 6152 (8BITMIME) and the carrier's own account
of itself in protocols/smtp/src/lib.rs, which says what it answers where the RFCs leave it open.

What is not checked here, because the sample server accepts no mail (its application has no command
for it, so it refuses every message after the end of the data): that dot-stuffing is undone, that the
content arrives as it was sent, and that AUTH does anything (any credential is let through where the
gateway has no check). A message that the server refuses is not a sent mail; the cases that send one
say "the sample server refuses it" and check the reply code.
"""

import re
import smtplib
import socket
import ssl
import sys

host, smtp_port, smtps_port = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
TIMEOUT = 20
BODY = b"From: a@client.test\r\nTo: b@server.test\r\nSubject: hi\r\n\r\nhello\r\n"
SIZE_LIMIT = 16 * 1024 * 1024  # SmtpConfig::max_message_size, which EHLO announces
COMMAND_LINE_LIMIT = 512  # SmtpConfig::max_command_line

# The certificate of the sample server is self-signed, for `localhost`.
context = ssl.create_default_context()
context.check_hostname = False
context.verify_mode = ssl.CERT_NONE


def case(name, body):
    try:
        body()
        print("pass|1|%s|" % name)
    except Exception as error:  # a failed check or a client error is one failed case
        text = " ".join(repr(error).split())
        print("fail|1|%s|%s" % (name, text.replace("|", "/")[:300]))
    sys.stdout.flush()


def code_of(got):
    return got[0] if isinstance(got, tuple) else got


def expect(got, wanted, what):
    """The reply code must be one of those wanted, exactly."""
    if code_of(got) not in wanted:
        raise AssertionError("%s: got %r, wanted %r" % (what, got, wanted))


def enhanced(text):
    return re.match(r"\d\.\d{1,3}\.\d{1,3}( |$)", text if isinstance(text, str) else text.decode()) is not None


class Raw:
    """A plain (or later TLS) socket that reads SMTP replies."""

    def __init__(self, port):
        self.sock = socket.create_connection((host, port), timeout=TIMEOUT)
        self.buf = b""

    def send(self, data):
        self.sock.sendall(data)

    def reply(self):
        """The next reply: its code and the lines of its text."""
        lines = []
        while True:
            while b"\r\n" not in self.buf:
                chunk = self.sock.recv(4096)
                if not chunk:
                    raise AssertionError("the connection closed; read so far: %r" % self.buf)
                self.buf += chunk
            line, _, self.buf = self.buf.partition(b"\r\n")
            lines.append(line.decode("ascii", "replace"))
            if len(line) < 4 or line[3:4] != b"-":
                return int(line[:3]), lines

    def silent(self, seconds=1.0):
        """True if nothing arrives within the time."""
        self.sock.settimeout(seconds)
        try:
            return not self.sock.recv(1, socket.MSG_PEEK)
        except socket.timeout:
            return True
        finally:
            self.sock.settimeout(TIMEOUT)

    def close(self):
        self.sock.close()


def raw_session():
    raw = Raw(smtp_port)
    expect(raw.reply()[0], (220,), "the greeting")
    raw.send(b"EHLO client.test\r\n")
    expect(raw.reply()[0], (250,), "EHLO")
    return raw


def refused_message(smtp):
    """MAIL, RCPT, DATA (which must be a 354) and a message. The sample server refuses the message
    after the end of the data with a 4xx or a 5xx that carries an enhanced status code: that is its
    answer, and the message is not sent."""
    expect(smtp.mail("a@client.test"), (250,), "MAIL FROM")
    expect(smtp.rcpt("b@server.test"), (250,), "RCPT TO")
    expect(smtp.docmd("DATA"), (354,), "DATA")
    smtp.send(BODY + b".\r\n")
    code, text = smtp.getreply()
    if code != 250 and not (400 <= code < 600 and enhanced(text)):
        raise AssertionError("the reply to the end of the data was %d %r" % (code, text))


def plain_greeting_and_ehlo():
    with smtplib.SMTP(host, smtp_port, timeout=TIMEOUT) as smtp:
        expect(smtp.ehlo(), (250,), "EHLO")
        if not smtp.has_extn("starttls"):
            raise AssertionError("STARTTLS is not offered: %r" % smtp.esmtp_features)


def ehlo_announces_the_extensions():
    with smtplib.SMTP(host, smtp_port, timeout=TIMEOUT) as smtp:
        smtp.ehlo()
        for name in ("pipelining", "8bitmime", "enhancedstatuscodes", "size"):
            if not smtp.has_extn(name):
                raise AssertionError("%s is not announced: %r" % (name, smtp.esmtp_features))
        if smtp.esmtp_features["size"] != str(SIZE_LIMIT):
            raise AssertionError("SIZE is %r" % smtp.esmtp_features["size"])
        if smtp.has_extn("auth"):
            raise AssertionError("AUTH is offered before TLS")


def starttls_then_ehlo_offers_auth():
    with smtplib.SMTP(host, smtp_port, timeout=TIMEOUT) as smtp:
        smtp.ehlo()
        expect(smtp.starttls(context=context), (220,), "STARTTLS")
        expect(smtp.ehlo(), (250,), "EHLO after STARTTLS")
        if not smtp.has_extn("auth"):
            raise AssertionError("AUTH is not offered over TLS: %r" % smtp.esmtp_features)
        if smtp.has_extn("starttls"):
            raise AssertionError("STARTTLS is offered again over TLS")


def starttls_after_tls_is_a_bad_sequence():
    with smtplib.SMTP(host, smtp_port, timeout=TIMEOUT) as smtp:
        smtp.ehlo()
        smtp.starttls(context=context)
        smtp.ehlo()
        expect(smtp.docmd("STARTTLS"), (503,), "STARTTLS over TLS")


def starttls_with_parameters_is_a_syntax_error():
    with smtplib.SMTP(host, smtp_port, timeout=TIMEOUT) as smtp:
        smtp.ehlo()
        expect(smtp.docmd("STARTTLS", "now"), (501,), "STARTTLS now")


def a_message_over_plain_tcp_and_the_session_goes_on():
    with smtplib.SMTP(host, smtp_port, timeout=TIMEOUT) as smtp:
        smtp.ehlo()
        refused_message(smtp)
        expect(smtp.rset(), (250,), "RSET")
        expect(smtp.noop(), (250,), "NOOP")
        expect(smtp.quit(), (221,), "QUIT")


def a_message_after_starttls():
    with smtplib.SMTP(host, smtp_port, timeout=TIMEOUT) as smtp:
        smtp.ehlo()
        smtp.starttls(context=context)
        smtp.ehlo()
        refused_message(smtp)
        expect(smtp.quit(), (221,), "QUIT")


def replies_carry_enhanced_status_codes():
    with smtplib.SMTP(host, smtp_port, timeout=TIMEOUT) as smtp:
        smtp.ehlo()
        for got in (smtp.mail("a@client.test"), smtp.rcpt("b@server.test"), smtp.rset(), smtp.noop()):
            if not enhanced(got[1]):
                raise AssertionError("no enhanced status code in %r" % (got,))


def rcpt_before_mail_is_a_bad_sequence():
    with smtplib.SMTP(host, smtp_port, timeout=TIMEOUT) as smtp:
        smtp.ehlo()
        expect(smtp.docmd("RCPT", "TO:<b@server.test>"), (503,), "RCPT before MAIL")


def data_before_rcpt_is_a_bad_sequence():
    with smtplib.SMTP(host, smtp_port, timeout=TIMEOUT) as smtp:
        smtp.ehlo()
        expect(smtp.docmd("DATA"), (503,), "DATA before MAIL")
        expect(smtp.mail("a@client.test"), (250,), "MAIL FROM")
        expect(smtp.docmd("DATA"), (503,), "DATA before RCPT")


def an_unknown_command_is_a_syntax_error():
    with smtplib.SMTP(host, smtp_port, timeout=TIMEOUT) as smtp:
        smtp.ehlo()
        expect(smtp.docmd("FROB"), (500,), "an unknown command")


def an_unknown_mail_parameter_is_555():
    with smtplib.SMTP(host, smtp_port, timeout=TIMEOUT) as smtp:
        smtp.ehlo()
        expect(smtp.docmd("MAIL", "FROM:<a@client.test> FROB=1"), (555,), "an unknown MAIL parameter")


def a_declared_size_over_the_limit_is_552():
    with smtplib.SMTP(host, smtp_port, timeout=TIMEOUT) as smtp:
        smtp.ehlo()
        expect(smtp.docmd("MAIL", "FROM:<a@client.test> SIZE=%d" % (SIZE_LIMIT + 1)), (552,), "SIZE over the limit")
        expect(smtp.docmd("MAIL", "FROM:<a@client.test> SIZE=1000"), (250,), "SIZE within the limit")


def body_8bitmime_is_accepted():
    with smtplib.SMTP(host, smtp_port, timeout=TIMEOUT) as smtp:
        smtp.ehlo()
        expect(smtp.docmd("MAIL", "FROM:<a@client.test> BODY=8BITMIME"), (250,), "BODY=8BITMIME")


def a_command_line_that_is_too_long_is_refused():
    raw = raw_session()
    try:
        raw.send(b"NOOP " + b"a" * (COMMAND_LINE_LIMIT + 100) + b"\r\n")
        expect(raw.reply()[0], (500,), "a line over %d bytes" % COMMAND_LINE_LIMIT)
    finally:
        raw.close()


def pipelined_commands_are_answered_in_order():
    raw = raw_session()
    try:
        raw.send(b"MAIL FROM:<a@client.test>\r\nRCPT TO:<b@server.test>\r\nDATA\r\n")
        got = [raw.reply()[0] for _ in range(3)]
        if got != [250, 250, 354]:
            raise AssertionError("replies in order were %r, wanted [250, 250, 354]" % got)
        raw.send(BODY + b".\r\n")
        code, text = raw.reply()
        if code != 250 and not (400 <= code < 600 and enhanced(text[0][4:])):
            raise AssertionError("the reply to the end of the data was %d %r" % (code, text))
    finally:
        raw.close()


def a_bare_lf_dot_lf_does_not_end_the_data():
    raw = raw_session()
    try:
        raw.send(b"MAIL FROM:<a@client.test>\r\nRCPT TO:<b@server.test>\r\nDATA\r\n")
        for _ in range(3):
            raw.reply()
        raw.send(b"line\n.\nMAIL FROM:<smuggled@client.test>\r\n")
        if not raw.silent():
            raise AssertionError("the server answered a bare LF . LF, which does not end the data: %r" % raw.buf)
        raw.send(b"\r\n.\r\n")
        code, text = raw.reply()
        if code != 250 and not (400 <= code < 600):
            raise AssertionError("the reply to the end of the data was %d" % code)
    finally:
        raw.close()


def a_command_after_starttls_in_the_same_packet_is_not_run():
    raw = raw_session()
    try:
        raw.send(b"STARTTLS\r\nNOOP\r\n")
        expect(raw.reply()[0], (220,), "STARTTLS")
        if raw.buf:
            raise AssertionError("bytes sit in the clear after the 220: %r" % raw.buf)
        raw.sock = context.wrap_socket(raw.sock, server_hostname="localhost")
        raw.send(b"EHLO client.test\r\n")
        code, lines = raw.reply()
        if code != 250 or len(lines) < 2:
            raise AssertionError("the first reply over TLS was %d %r, not that of EHLO" % (code, lines))
    finally:
        raw.close()


def auth_before_tls_is_502():
    raw = raw_session()
    try:
        raw.send(b"AUTH PLAIN AHNtaXRoQGNsaWVudC50ZXN0AHRva2VuLTE=\r\n")
        expect(raw.reply()[0], (502,), "AUTH before TLS")
    finally:
        raw.close()


def smtps_greeting_auth_and_a_message():
    with smtplib.SMTP_SSL(host, smtps_port, timeout=TIMEOUT, context=context) as smtp:
        expect(smtp.ehlo(), (250,), "EHLO over SMTPS")
        if not smtp.has_extn("auth"):
            raise AssertionError("AUTH is not offered: %r" % smtp.esmtp_features)
        expect(smtp.login("smith@client.test", "token-1"), (235,), "AUTH")
        refused_message(smtp)
        expect(smtp.quit(), (221,), "QUIT")


case("a greeting, EHLO, and STARTTLS offered on the plain listener", plain_greeting_and_ehlo)
case("EHLO announces SIZE, 8BITMIME, PIPELINING and enhanced status codes, and no AUTH before TLS", ehlo_announces_the_extensions)
case("STARTTLS upgrades the session and AUTH is then offered", starttls_then_ehlo_offers_auth)
case("STARTTLS over TLS is 503", starttls_after_tls_is_a_bad_sequence)
case("STARTTLS with a parameter is 501", starttls_with_parameters_is_a_syntax_error)
case("a message over plain TCP is taken to 354 and answered (the sample server refuses it), then RSET, NOOP, QUIT", a_message_over_plain_tcp_and_the_session_goes_on)
case("a message after STARTTLS", a_message_after_starttls)
case("replies carry enhanced status codes", replies_carry_enhanced_status_codes)
case("RCPT before MAIL is 503", rcpt_before_mail_is_a_bad_sequence)
case("DATA before MAIL, and before RCPT, is 503", data_before_rcpt_is_a_bad_sequence)
case("an unknown command is 500", an_unknown_command_is_a_syntax_error)
case("an unknown MAIL parameter is 555", an_unknown_mail_parameter_is_555)
case("a declared SIZE over the limit is 552, within it 250", a_declared_size_over_the_limit_is_552)
case("BODY=8BITMIME is accepted", body_8bitmime_is_accepted)
case("a command line over 512 bytes is 500", a_command_line_that_is_too_long_is_refused)
case("pipelined MAIL, RCPT and DATA are answered in order", pipelined_commands_are_answered_in_order)
case("a bare LF . LF does not end the data", a_bare_lf_dot_lf_does_not_end_the_data)
case("a command in the same packet as STARTTLS is not run (CVE-2011-0411)", a_command_after_starttls_in_the_same_packet_is_not_run)
case("AUTH before TLS is 502", auth_before_tls_is_502)
case("SMTPS: EHLO, AUTH PLAIN and a message", smtps_greeting_auth_and_a_message)
