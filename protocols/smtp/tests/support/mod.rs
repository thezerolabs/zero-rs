//! A harness for driving the carrier in memory, and the replies to drive it
//! with.

#![allow(dead_code)]

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use zero_rs_smtp::{SmtpCarrier, SmtpConfig};
use zr_core::{BlobRef, Lsn, Nanos, Position, Refusal, RefusalCode, hash64};
use zr_gateway::testing::{MemConn, Recorder};
use zr_gateway::{
    Carrier, CloseReason, ConnEvent, Connection, Message, Outbound, Read, Reply, RequestId,
    StreamId, Transport,
};

/// One second, in nanoseconds.
pub const SECOND: Nanos = 1_000_000_000;

/// The name the server under test gives itself.
pub const HOST: &str = "mx.example";

/// The greeting of the server under test.
pub const GREETING: &str = "220 mx.example ESMTP Service ready\r\n";

/// Its reply to EHLO, with the default limits.
pub const EHLO_REPLY: &str = "250-mx.example\r\n\
                              250-SIZE 16777216\r\n\
                              250-8BITMIME\r\n\
                              250-PIPELINING\r\n\
                              250 ENHANCEDSTATUSCODES\r\n";

/// Its reply to EHLO on a plain connection that can start TLS, with the
/// default limits.
pub const EHLO_STARTTLS_REPLY: &str = "250-mx.example\r\n\
                                       250-SIZE 16777216\r\n\
                                       250-8BITMIME\r\n\
                                       250-PIPELINING\r\n\
                                       250-STARTTLS\r\n\
                                       250 ENHANCEDSTATUSCODES\r\n";

/// Its reply to STARTTLS.
pub const TLS_READY: &str = "220 2.0.0 Ready to start TLS\r\n";

/// Its reply to QUIT.
pub const BYE: &str = "221 2.0.0 mx.example Service closing transmission channel\r\n";

/// Its reply to a client that took too long.
pub const TIMED_OUT: &str = "421 4.4.2 mx.example Timeout, closing transmission channel\r\n";

/// Its reply to a client that made too many mistakes.
pub const TOO_MANY_ERRORS: &str =
    "421 4.7.0 mx.example Too many errors, closing transmission channel\r\n";

/// What it tells a client when the server shuts down.
pub const SHUTTING_DOWN: &str =
    "421 4.3.2 mx.example Service not available, closing transmission channel\r\n";

/// Its reply to a message whose content did not fit the server's memory
/// budget.
pub const NO_ROOM: &str = "452 4.3.1 Insufficient system storage\r\n";

/// Its reply to DATA.
pub const GO_AHEAD: &str = "354 Start mail input; end with <CRLF>.<CRLF>\r\n";

/// Its reply to a command out of order.
pub const BAD_SEQUENCE: &str = "503 5.5.1 Bad sequence of commands\r\n";

/// Its reply to a message, or a declared size, over the limit.
pub const TOO_BIG: &str = "552 5.3.4 Message size exceeds fixed maximum message size\r\n";

/// Its reply to a message with a CR or an LF that is not part of a CRLF.
pub const BARE_LINE_ENDING: &str =
    "554 5.6.0 Message has a CR or LF that is not part of a CRLF\r\n";

/// Its reply to a message with a line longer than the limit.
pub const DATA_LINE_TOO_LONG: &str = "554 5.6.0 Message has a line that is too long\r\n";

/// Its reply to RSET, NOOP and anything else that simply worked.
pub const OK: &str = "250 2.0.0 OK\r\n";

/// Its reply to a MAIL it accepts.
pub const SENDER_OK: &str = "250 2.1.0 OK\r\n";

/// Its reply to a RCPT it accepts.
pub const RECIPIENT_OK: &str = "250 2.1.5 OK\r\n";

/// Its reply to VRFY.
pub const CANNOT_VERIFY: &str =
    "252 2.5.0 Cannot VRFY user, but will accept message and attempt delivery\r\n";

/// Its reply when the gateway answers with something that fits nothing.
pub const LOCAL_ERROR: &str = "451 4.3.0 Requested action aborted: local error in processing\r\n";

/// Its reply to a recipient over the limit.
pub const TOO_MANY_RECIPIENTS: &str = "452 4.5.3 Too many recipients\r\n";

/// Its reply to a command it does not know.
pub const UNRECOGNIZED: &str = "500 5.5.2 Syntax error, command unrecognized\r\n";

/// Its reply to a command line with a byte that is not printable ASCII.
pub const BAD_CHARACTER: &str = "500 5.5.2 Syntax error, invalid character\r\n";

/// Its reply to a command line that is too long.
pub const LINE_TOO_LONG: &str = "500 5.5.2 Line too long\r\n";

/// Its reply to malformed arguments.
pub const BAD_ARGUMENTS: &str = "501 5.5.4 Syntax error in parameters or arguments\r\n";

/// Its reply to a malformed reverse-path.
pub const BAD_SENDER: &str = "501 5.1.7 Bad sender address syntax\r\n";

/// Its reply to a malformed forward-path.
pub const BAD_RECIPIENT: &str = "501 5.1.3 Bad recipient address syntax\r\n";

/// Its reply to a command it knows and does not offer.
pub const NOT_IMPLEMENTED: &str = "502 5.5.1 Command not implemented\r\n";

/// Its reply to a MAIL or RCPT parameter it does not have.
pub const UNKNOWN_PARAMETER: &str =
    "555 5.5.4 MAIL FROM/RCPT TO parameters not recognized or not implemented\r\n";

/// Its reply to EHLO on a connection that runs over TLS, with the default
/// limits.
pub const EHLO_SECURE_REPLY: &str = "250-mx.example\r\n\
                                     250-SIZE 16777216\r\n\
                                     250-8BITMIME\r\n\
                                     250-PIPELINING\r\n\
                                     250-AUTH PLAIN OAUTHBEARER XOAUTH2\r\n\
                                     250 ENHANCEDSTATUSCODES\r\n";

/// Its reply to an AUTH whose credential it takes.
pub const AUTH_TAKEN: &str = "235 2.7.0 Credential accepted, checked with each message\r\n";

/// Its request for the client's response to AUTH.
pub const AUTH_GO_AHEAD: &str = "334 \r\n";

/// Its reply to a client that gives up on AUTH.
pub const AUTH_CANCELLED: &str = "501 5.7.0 Authentication cancelled\r\n";

/// Its reply to an AUTH response that is not base64.
pub const AUTH_NOT_BASE64: &str = "501 5.5.2 Cannot decode the response\r\n";

/// Its reply to an AUTH PLAIN response of the wrong form.
pub const AUTH_INVALID: &str = "535 5.7.8 Authentication credentials invalid\r\n";

/// Its reply to AUTH with a mechanism it does not offer.
pub const AUTH_UNKNOWN_MECHANISM: &str = "504 5.5.4 Unrecognized authentication type\r\n";

/// Its reply to an AUTH response that is too long.
pub const AUTH_LINE_TOO_LONG: &str = "500 5.5.6 Authentication exchange line is too long\r\n";

/// Its error for an OAUTHBEARER or XOAUTH2 response of the wrong form: a
/// 334 with `{"status":"invalid_request"}` in base64 (RFC 7628 section
/// 3.2.2). The client's next line ends the exchange.
pub const AUTH_BEARER_ERROR: &str = "334 eyJzdGF0dXMiOiJpbnZhbGlkX3JlcXVlc3QifQ==\r\n";

/// An AUTH PLAIN response: the three parts, NUL between them, in base64.
pub fn plain(authzid: &str, authcid: &str, passwd: &str) -> String {
    STANDARD.encode(format!("{authzid}\0{authcid}\0{passwd}"))
}

/// An OAUTHBEARER response (RFC 7628): the GS2 header with `user` as the
/// identity to act as, and `token` as the bearer token, in base64.
pub fn oauthbearer(user: &str, token: &str) -> String {
    STANDARD.encode(format!("n,a={user},\x01auth=Bearer {token}\x01\x01"))
}

/// An XOAUTH2 response: `user` and the bearer `token`, in base64.
pub fn xoauth2(user: &str, token: &str) -> String {
    STANDARD.encode(format!("user={user}\x01auth=Bearer {token}\x01\x01"))
}

/// The default settings, under the name [`HOST`].
pub fn config() -> SmtpConfig {
    SmtpConfig {
        hostname: HOST.to_string(),
        ..SmtpConfig::default()
    }
}

/// The same, putting up with any number of mistakes.
pub fn patient() -> SmtpConfig {
    SmtpConfig {
        max_errors: usize::MAX,
        ..config()
    }
}

/// How the server's side of the stream stands, as the client sees it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Tail {
    /// Open: more may come.
    Open,
    /// The server finished its side cleanly.
    Ended,
    /// The connection was closed.
    Closed,
}

/// A carrier, the two ends of its connection and a gateway that records.
pub struct Harness {
    pub carrier: SmtpCarrier,
    pub client: MemConn,
    pub server: MemConn,
    pub gateway: Recorder,
    pub now: Nanos,
    tail: Tail,
    closed: Option<(u64, String)>,
}

impl Harness {
    /// A carrier on a new connection. Nothing has been driven yet.
    pub fn new(config: SmtpConfig) -> Harness {
        Harness::on(config, MemConn::pair_single())
    }

    /// A carrier on the server end of a connection made by the test.
    pub fn on(config: SmtpConfig, (client, server): (MemConn, MemConn)) -> Harness {
        Harness {
            carrier: SmtpCarrier::new(config),
            client,
            server,
            gateway: Recorder::new(),
            now: 0,
            tail: Tail::Open,
            closed: None,
        }
    }

    /// A carrier on a new connection that runs over TLS. Nothing has been
    /// driven yet.
    pub fn secure(config: SmtpConfig) -> Harness {
        let (client, mut server) = MemConn::pair_single();
        server.info_mut().transport = Transport::Tls;
        Harness::on(config, (client, server))
    }

    /// The same, once the client has been greeted, has said EHLO and has
    /// read the reply.
    pub fn secure_greeted(config: SmtpConfig) -> Harness {
        let mut h = Harness::secure(config);
        h.drive();
        assert!(h.read().starts_with("220 "));
        assert!(h.say("EHLO client.example").starts_with("250-"));
        h
    }

    /// A carrier on a new plain connection that can start TLS, as on an
    /// SMTP listener that has a certificate. Nothing has been driven yet.
    pub fn tls_offered(config: SmtpConfig) -> Harness {
        let (client, mut server) = MemConn::pair_single();
        server.offer_tls();
        Harness::on(config, (client, server))
    }

    /// Plays the client's part of the TLS handshake that STARTTLS began,
    /// and drives the carrier.
    pub fn finish_tls(&mut self) {
        self.server.finish_tls();
        self.drive();
    }

    /// A carrier that has greeted its client.
    pub fn started(config: SmtpConfig) -> Harness {
        let mut h = Harness::new(config);
        h.drive();
        assert!(h.read().starts_with("220 "));
        h
    }

    /// A carrier whose client has said EHLO and has read the reply.
    pub fn greeted(config: SmtpConfig) -> Harness {
        let mut h = Harness::started(config);
        assert!(h.say("EHLO client.example").starts_with("250-"));
        h
    }

    /// A carrier whose client has started a message from `from` to each of
    /// `to` and has been told to go ahead with its content.
    pub fn in_data(config: SmtpConfig, from: &str, to: &[&str]) -> Harness {
        let mut h = Harness::greeted(config);
        h.envelope(from, to);
        h
    }

    /// Sends MAIL, RCPT for each recipient and DATA, and checks that each
    /// is accepted.
    pub fn envelope(&mut self, from: &str, to: &[&str]) {
        assert_eq!(self.say(&format!("MAIL FROM:<{from}>")), "250 2.1.0 OK\r\n");
        for recipient in to {
            assert_eq!(
                self.say(&format!("RCPT TO:<{recipient}>")),
                "250 2.1.5 OK\r\n"
            );
        }
        assert_eq!(self.say("DATA"), GO_AHEAD);
    }

    /// Drives the carrier at the current time.
    pub fn drive(&mut self) {
        self.carrier
            .drive(&mut self.server, &mut self.gateway, self.now);
    }

    /// Sends bytes from the client, a few thousand at a time or as many as
    /// the connection takes, and drives the carrier after each lot. Panics
    /// if the carrier stops reading before all of them are sent.
    pub fn write(&mut self, bytes: &[u8]) {
        let mut sent = 0;
        let mut stalled = 0;
        while sent < bytes.len() {
            let piece = &bytes[sent..bytes.len().min(sent + 4096)];
            let n = self
                .client
                .write(StreamId::SINGLE, piece)
                .expect("the connection is closed");
            sent += n;
            stalled = if n == 0 { stalled + 1 } else { 0 };
            assert!(stalled < 2, "the carrier is not reading");
            self.drive();
        }
        if bytes.is_empty() {
            self.drive();
        }
    }

    /// Sends a line from the client, drives the carrier and returns what
    /// the server sent back.
    pub fn say(&mut self, line: &str) -> String {
        self.write(line.as_bytes());
        self.write(b"\r\n");
        self.read()
    }

    /// Tells the carrier that the server is shutting down. Returns its
    /// answer: whether it will tell the client itself.
    pub fn shutdown(&mut self) -> bool {
        self.carrier
            .shutdown(&mut self.server, &mut self.gateway, self.now)
    }

    /// Hands the carrier a reply.
    pub fn deliver(&mut self, request: RequestId, reply: Reply) {
        let out = Outbound::new(request, reply);
        self.carrier
            .deliver(&mut self.server, &mut self.gateway, out, self.now);
    }

    /// Takes the one piece of content the gateway was asked to store.
    pub fn stored(&mut self) -> (RequestId, Bytes) {
        assert_eq!(self.gateway.stored.len(), 1, "{:?}", self.gateway.stored);
        self.gateway.stored.remove(0)
    }

    /// Plays the gateway storing the content it was handed. Returns the
    /// content and the name it was stored under.
    pub fn store(&mut self) -> (Bytes, BlobRef) {
        let (request, content) = self.stored();
        let blob = blob_of(&content);
        self.deliver(request, Reply::BlobStored { blob });
        (content, blob)
    }

    /// Takes the one message the gateway was handed.
    pub fn command(&mut self) -> Message {
        let mut messages = self.gateway.take();
        assert_eq!(messages.len(), 1, "{messages:?}");
        messages.remove(0)
    }

    /// Plays the gateway for one message: stores its content and answers
    /// its command with `reply`. Returns the content and the command.
    pub fn settle(&mut self, reply: Reply) -> (Bytes, Message) {
        let (content, _) = self.store();
        let message = self.command();
        self.deliver(message.request, reply);
        (content, message)
    }

    /// Plays a gateway that stores and accepts everything, until the
    /// carrier asks for nothing more. Returns what was stored and the
    /// commands, in order.
    pub fn answer_all(&mut self) -> (Vec<Bytes>, Vec<Message>) {
        let mut contents = Vec::new();
        let mut commands = Vec::new();
        loop {
            let stored = std::mem::take(&mut self.gateway.stored);
            let messages = self.gateway.take();
            if stored.is_empty() && messages.is_empty() {
                return (contents, commands);
            }
            for (request, content) in stored {
                let blob = blob_of(&content);
                self.deliver(request, Reply::BlobStored { blob });
                contents.push(content);
            }
            for message in messages {
                self.deliver(message.request, accepted());
                commands.push(message);
            }
        }
    }

    /// What the server has sent that the client has not read yet, without
    /// driving the carrier.
    pub fn read_now(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match self.client.read(StreamId::SINGLE, &mut buf) {
                Ok(Read::Data(n)) => out.extend_from_slice(&buf[..n]),
                Ok(Read::Blocked) => return out,
                Ok(Read::End) => {
                    self.tail = Tail::Ended;
                    return out;
                }
                Err(_) => {
                    self.tail = Tail::Closed;
                    return out;
                }
            }
        }
    }

    /// Everything the server has to send: reads what it has sent, and lets
    /// it send the rest for as long as reading makes room for more.
    pub fn read(&mut self) -> String {
        let mut out = Vec::new();
        loop {
            let more = self.read_now();
            if more.is_empty() {
                break;
            }
            out.extend_from_slice(&more);
            self.drive();
        }
        String::from_utf8(out).expect("the server sent something that is not text")
    }

    /// How the server's side of the stream stands. Everything sent must have
    /// been read already.
    pub fn tail(&mut self) -> Tail {
        let unread = self.read();
        assert!(unread.is_empty(), "unread output: {unread:?}");
        self.tail
    }

    /// The code and reason the server closed the connection with, if it did.
    pub fn closed(&mut self) -> Option<(u64, String)> {
        for event in self.client.events() {
            if let ConnEvent::Closed {
                reason: CloseReason::Peer { code, reason },
            } = event
            {
                self.closed = Some((code, String::from_utf8_lossy(&reason).into_owned()));
            }
        }
        self.closed.clone()
    }

    /// Sends bytes from the client while reading what the server sends, as
    /// a client on a connection with little room would, and plays a gateway
    /// that stores and accepts everything. Returns what the server sent.
    pub fn exchange(&mut self, bytes: &[u8]) -> String {
        let mut sent = 0;
        let mut out = Vec::new();
        let mut idle = 0;
        while idle < 3 {
            let n = match bytes.get(sent..) {
                Some(rest) if !rest.is_empty() => {
                    self.client.write(StreamId::SINGLE, rest).unwrap_or(0)
                }
                _ => 0,
            };
            sent += n;
            self.drive();
            let read = self.read_now();
            out.extend_from_slice(&read);
            let (stored, commands) = self.answer_all();
            let quiet = n == 0 && read.is_empty() && stored.is_empty() && commands.is_empty();
            idle = if quiet { idle + 1 } else { 0 };
        }
        assert_eq!(sent, bytes.len(), "the carrier stopped reading");
        String::from_utf8(out).expect("the server sent something that is not text")
    }

    /// Checks that the carrier gave the connection up for the reason given.
    pub fn assert_closed(&mut self, why: &str) {
        assert_eq!(self.closed(), Some((1, why.to_string())));
        assert!(self.carrier.is_done());
        assert_eq!(self.carrier.next_timeout(), None);
    }

    /// Checks that the carrier ended the connection cleanly: it finished
    /// its side of the stream and closed nothing.
    pub fn assert_ended(&mut self) {
        assert_eq!(self.tail(), Tail::Ended);
        assert_eq!(self.closed(), None);
        assert!(self.carrier.is_done());
        assert_eq!(self.carrier.next_timeout(), None);
    }

    /// Calls `drive` whenever the carrier asks for it, with nothing else
    /// happening, until it asks no more. Returns how many times that was.
    pub fn follow_timer(&mut self) -> usize {
        let mut rounds = 0;
        while let Some(at) = self.carrier.next_timeout() {
            self.now = self.now.max(at);
            self.drive();
            rounds += 1;
            assert!(rounds < 16, "the timer never runs out");
        }
        rounds
    }
}

/// A stand-in for the name a gateway would store `content` under: not a
/// real SHA-256, but the same for the same content and different otherwise.
pub fn blob_of(content: &[u8]) -> BlobRef {
    let mut hash = [0u8; 32];
    for (i, part) in hash.chunks_mut(8).enumerate() {
        let mut input = vec![i as u8];
        input.extend_from_slice(content);
        part.copy_from_slice(&hash64(&input).to_be_bytes());
    }
    BlobRef {
        hash,
        len: content.len() as u64,
    }
}

/// The reply to a command that was accepted, at position `3:41`.
pub fn accepted() -> Reply {
    Reply::Accepted {
        position: Position {
            partition: 3,
            lsn: Lsn(41),
        },
        body: Bytes::from_static(b"done"),
    }
}

/// The reply the server gives to a message answered with [`accepted`].
pub const ACCEPTED: &str = "250 2.0.0 OK 3:41\r\n";

/// The reply to a command the application turned down, with its text.
pub fn rejected(text: &str) -> Reply {
    Reply::Rejected {
        body: Bytes::copy_from_slice(text.as_bytes()),
    }
}

/// A refusal.
pub fn refused(code: RefusalCode) -> Reply {
    Reply::Refused(refusal(code))
}

/// The details of a refusal.
pub fn refusal(code: RefusalCode) -> Refusal {
    Refusal::new(code, "said the gateway")
}

/// Each refusal with the start of the reply it becomes.
pub const REFUSALS: [(RefusalCode, &str); 12] = [
    (RefusalCode::Overloaded, "452 4.3.1 "),
    (RefusalCode::Stopped, "451 4.3.2 "),
    (RefusalCode::TooEarly, "451 4.3.2 "),
    (RefusalCode::RateLimited, "451 4.3.2 "),
    (RefusalCode::ShuttingDown, "451 4.3.2 "),
    (RefusalCode::Internal, "451 4.3.2 "),
    (RefusalCode::TooLarge, "552 5.3.4 "),
    (RefusalCode::Unauthorized, "554 5.7.1 "),
    (RefusalCode::Forbidden, "554 5.7.1 "),
    (RefusalCode::BadMessage, "554 5.7.1 "),
    (RefusalCode::Unsupported, "554 5.7.1 "),
    (RefusalCode::NotFound, "554 5.7.1 "),
];

/// Splits what the server sent into its reply lines, checking that each is
/// well formed: a code from 200 to 559, a space or a hyphen, printable
/// text, CRLF, and no more than 512 bytes in all.
pub fn reply_lines(output: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let mut rest = output;
    while !rest.is_empty() {
        let end = rest
            .find("\r\n")
            .unwrap_or_else(|| panic!("a reply line without its end: {rest:?}"));
        let line = &rest[..end];
        let bytes = line.as_bytes();
        let well_formed = end + 2 <= 512
            && bytes.len() >= 4
            && (b'2'..=b'5').contains(&bytes[0])
            && (b'0'..=b'5').contains(&bytes[1])
            && bytes[2].is_ascii_digit()
            && (bytes[3] == b' ' || bytes[3] == b'-')
            && bytes[4..].iter().all(|b| (0x20..=0x7e).contains(b));
        assert!(well_formed, "a malformed reply line: {line:?}");
        lines.push(line);
        rest = &rest[end + 2..];
    }
    lines
}

/// The codes of the replies in what the server sent, one for each reply
/// whatever its number of lines.
pub fn reply_codes(output: &str) -> Vec<&str> {
    reply_lines(output)
        .into_iter()
        .filter(|line| line.as_bytes()[3] == b' ')
        .map(|line| &line[..3])
        .collect()
}

/// A small deterministic generator of pseudo-random numbers.
pub struct Rng(pub u64);

impl Rng {
    /// The next number.
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    /// A number below `n`.
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}
