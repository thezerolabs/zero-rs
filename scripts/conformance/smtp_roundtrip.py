"""The cases of scripts/conformance/smtp.sh, run against the sample server.

    python3 -I smtp_roundtrip.py <host> <smtp port> <smtps port> <mail port> <mail http port>

Prints one line for each case: `pass|1|<name>|` or `fail|1|<name>|<what happened>`. Most cases use
smtplib, a client from outside the project; the cases that need bytes smtplib would not send (several
commands in one write, a command after STARTTLS in the same packet, a bare LF in data, a line that is
too long) use a plain socket. The replies expected are those of RFC 5321 (4.2, 4.5.3.1.4), RFC 3207,
RFC 4954, RFC 2920 (PIPELINING), RFC 1870 (SIZE), RFC 6152 (8BITMIME) and the carrier's own account
of itself in protocols/smtp/src/lib.rs, which says what it answers where the RFCs leave it open.

The first two listeners are of the sample server's ledger, whose application has no command for mail: it
refuses every message after the end of the data, and a refused message is not a sent mail. The cases
that send one there say "the sample server refuses it" and check the reply code; any credential is let
through there, since the gateway has no check.

The mail port is the sample server's mail mode (`--mail-accept`): an inbox that takes mail, and a check
that knows one credential (the password `token-1`) and refuses any other. The mail http port is its HTTP
listener, where `GET /q/count?key=<mailbox>` says how many mails a mailbox holds and `GET
/blobs/<sha256 of the content in hex>-<length>` gives the content of a mail as it was stored (the
sample server keeps the blobs under their plain SHA-256). The cases against it check that a mail is
taken and counted, that its content arrives as it was sent with dot-stuffing undone, that data with a
bare LF is turned down and counted for nothing, and that AUTH decides: a credential that is not known is
refused with 535 and the known one taken.
"""

import hashlib
import re
import smtplib
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request

host, smtp_port, smtps_port = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
mail_port, mail_http_port = int(sys.argv[4]), int(sys.argv[5])
# A mailbox for each run, so that a count starts at zero whatever the server held before.
RUN = "%d" % (time.time() * 1000)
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


def raw_session(port=None):
    raw = Raw(port or smtp_port)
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


# ---- the mail mode of the sample server ----


NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def http_get(path):
    """The status and the body of a GET on the mail mode's HTTP listener."""
    try:
        # No proxy: whatever http_proxy says, the request stays on this machine.
        with NO_PROXY.open("http://%s:%d%s" % (host, mail_http_port, path), timeout=TIMEOUT) as reply:
            return reply.status, reply.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()


def count_of(mailbox):
    status, body = http_get("/q/count?key=" + mailbox)
    if status != 200:
        raise AssertionError("the count of %s: status %d, %r" % (mailbox, status, body))
    return int(body)


def wait_for_count(mailbox, wanted):
    """The count of a mailbox is read from the state the mail was applied to, which may be a moment
    behind the reply to the mail."""
    until = time.time() + TIMEOUT
    while True:
        got = count_of(mailbox)
        if got == wanted:
            return
        if time.time() > until:
            raise AssertionError("%s holds %d mails, wanted %d" % (mailbox, got, wanted))
        time.sleep(0.05)


def stored(content):
    """The content of a mail as the server holds it, or None if it holds no such blob."""
    status, body = http_get("/blobs/%s-%d" % (hashlib.sha256(content).hexdigest(), len(content)))
    if status == 200:
        return body
    if 400 <= status < 500:
        return None
    raise AssertionError("the blob of %d bytes: status %d, %r" % (len(content), status, body))


def send_data(raw, rcpt, data, sender="a@client.test"):
    """MAIL, RCPT and DATA on a session of the mail mode, then the data as given (which holds the
    line that ends it), and the reply to it."""
    for line, wanted in (("MAIL FROM:<%s>" % sender, 250), ("RCPT TO:<%s>" % rcpt, 250), ("DATA", 354)):
        raw.send(line.encode() + b"\r\n")
        expect(raw.reply()[0], (wanted,), line)
    raw.send(data)
    return raw.reply()


def a_mail_is_accepted_with_a_position_and_counted():
    mailbox = "ann-%s@example.test" % RUN
    wait_for_count(mailbox, 0)
    with smtplib.SMTP(host, mail_port, timeout=TIMEOUT) as smtp:
        smtp.ehlo()
        expect(smtp.mail("a@client.test"), (250,), "MAIL FROM")
        expect(smtp.rcpt(mailbox), (250,), "RCPT TO")
        expect(smtp.docmd("DATA"), (354,), "DATA")
        smtp.send(BODY + b".\r\n")
        code, text = smtp.getreply()
        # `250 2.0.0 OK` and the position in the log, as <partition>:<lsn>
        if code != 250 or re.match(rb"2\.0\.0 OK \d+:\d+$", text.strip()) is None:
            raise AssertionError("the reply to the end of the data was %d %r" % (code, text))
        expect(smtp.quit(), (221,), "QUIT")
    wait_for_count(mailbox, 1)


def a_mail_to_a_closed_mailbox_is_550():
    mailbox = "nobody-%s@example.test" % RUN
    raw = raw_session(mail_port)
    try:
        code, lines = send_data(raw, mailbox, BODY + b".\r\n")
        if code != 550 or not lines[0].startswith("550 5.7.1 "):
            raise AssertionError("the reply to the end of the data was %d %r" % (code, lines))
    finally:
        raw.close()
    wait_for_count(mailbox, 0)


def the_content_arrives_as_it_was_sent_with_dot_stuffing_undone():
    mailbox = "dots-%s@example.test" % RUN
    subject = b"Subject: dots " + RUN.encode() + b"\r\n\r\n"
    content = subject + b".starts with a dot\r\n..two dots\r\n.\r\nplain\r\n"
    # On the wire each line that begins with a dot has one more; the line of one dot alone, which would
    # end the data, is sent as two.
    wire = subject + b"..starts with a dot\r\n...two dots\r\n..\r\nplain\r\n.\r\n"
    if stored(content) is not None:
        raise AssertionError("the content was held before it was sent")
    raw = raw_session(mail_port)
    try:
        code, lines = send_data(raw, mailbox, wire)
        expect(code, (250,), "the end of the data")
    finally:
        raw.close()
    wait_for_count(mailbox, 1)
    got = stored(content)
    if got != content:
        raise AssertionError("the content as stored was %r, wanted %r" % (got, content))


def a_mail_whose_data_has_a_bare_lf_dot_lf_is_turned_down_and_not_counted():
    mailbox = "bare-%s@example.test" % RUN
    raw = raw_session(mail_port)
    try:
        for line, wanted in (("MAIL FROM:<a@client.test>", 250), ("RCPT TO:<%s>" % mailbox, 250), ("DATA", 354)):
            raw.send(line.encode() + b"\r\n")
            expect(raw.reply()[0], (wanted,), line)
        raw.send(b"line\n.\nMAIL FROM:<smuggled@client.test>\r\n")
        if not raw.silent():
            raise AssertionError("the server answered a bare LF . LF, which does not end the data: %r" % raw.buf)
        raw.send(b"\r\n.\r\n")
        code, lines = raw.reply()
        # A bare LF spoils the message: it is turned down at the end of the data, and nothing is kept.
        if not (400 <= code < 600 and enhanced(lines[0][4:])):
            raise AssertionError("the reply to the end of the data was %d %r" % (code, lines))
        # What came after the bare LF was data and not a command: the one reply was to the data.
        if not raw.silent():
            raise AssertionError("a second reply came, as to a command: %r" % raw.buf)
    finally:
        raw.close()
    wait_for_count(mailbox, 0)


def auth_with_a_credential_that_is_not_known_is_535_and_the_known_one_is_taken():
    mailbox = "auth-%s@example.test" % RUN
    with smtplib.SMTP(host, mail_port, timeout=TIMEOUT) as smtp:
        smtp.ehlo()
        expect(smtp.starttls(context=context), (220,), "STARTTLS")
        smtp.ehlo()
        if not smtp.has_extn("auth"):
            raise AssertionError("AUTH is not offered over TLS: %r" % smtp.esmtp_features)
        try:
            smtp.login("smith@client.test", "wrong")
        except smtplib.SMTPAuthenticationError as error:
            expect(error.smtp_code, (535,), "AUTH with a credential that is not known")
        else:
            raise AssertionError("AUTH with a credential that is not known was taken")
        # The refused credential is not kept: the client may try again.
        expect(smtp.login("smith@client.test", "token-1"), (235,), "AUTH with the known credential")
        expect(smtp.mail("smith@client.test"), (250,), "MAIL FROM")
        expect(smtp.rcpt(mailbox), (250,), "RCPT TO")
        expect(smtp.docmd("DATA"), (354,), "DATA")
        smtp.send(BODY + b".\r\n")
        expect(smtp.getreply(), (250,), "the end of the data")
        expect(smtp.quit(), (221,), "QUIT")
    wait_for_count(mailbox, 1)


def auth_is_let_through_where_the_gateway_has_no_check():
    with smtplib.SMTP_SSL(host, smtps_port, timeout=TIMEOUT, context=context) as smtp:
        smtp.ehlo()
        expect(smtp.login("smith@client.test", "any password at all"), (235,), "AUTH")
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
case("the mail mode: a mail is accepted with 250 and a position in the log, and counted", a_mail_is_accepted_with_a_position_and_counted)
case("the mail mode: a mail to a mailbox that is closed is 550 5.7.1", a_mail_to_a_closed_mailbox_is_550)
case("the mail mode: the content is stored as sent, with dot-stuffing undone", the_content_arrives_as_it_was_sent_with_dot_stuffing_undone)
case("the mail mode: data with a bare LF . LF is turned down, nothing after it is run, and it is not counted", a_mail_whose_data_has_a_bare_lf_dot_lf_is_turned_down_and_not_counted)
case("the mail mode: AUTH with a credential that is not known is 535, the known one 235, and a mail follows", auth_with_a_credential_that_is_not_known_is_535_and_the_known_one_is_taken)
case("a ledger with no check lets any AUTH credential through", auth_is_let_through_where_the_gateway_has_no_check)
