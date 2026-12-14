//! The connection state machine.

use bytes::Bytes;
use zr_core::{BlobRef, IdemDomain, Nanos, Refusal};
use zr_gateway::{
    Carrier, Charge, ConnEvent, Connection, Dispatch, Message, Outbound, Pace, Read, Reply,
    RequestId, StreamId, StreamKind,
};

use crate::address;
use crate::auth::{self, AuthError, Mechanism};
use crate::command::{self, Command, CommandError, Offers};
use crate::config::SmtpConfig;
use crate::data::{Body, Dropped, Unstuffer};
use crate::envelope;
use crate::line::{LineEnd, LineReader};
use crate::reply;

/// How much is read from the connection at a time.
const READ_CHUNK: usize = 8 * 1024;

/// The code given to `Connection::close` when the connection is given up
/// rather than ended cleanly.
const ABANDONED: u64 = 1;

/// Why a connection is given up when the server's memory budget has no
/// room for what it holds, once the content of a message is let go.
const SHORT_OF_MEMORY: &[u8] = b"the server is short of memory";

/// By how many bytes the SIZE and 8BITMIME extensions let a MAIL command
/// grow: 26 and 17.
const EXTENSION_ALLOWANCE: usize = 26 + 17;

/// By how many more bytes the AUTH parameter lets a MAIL command grow, where
/// AUTH is offered (RFC 4954 section 5).
const AUTH_ALLOWANCE: usize = 500;

/// The longest line of an AUTH exchange, counting its CRLF: the AUTH command
/// with its initial response, or a response sent after a 334. RFC 4954 holds
/// 12288 bytes to be enough for the mechanisms in use.
const AUTH_LINE: usize = 12 * 1024;

/// The most output that may wait for the connection to take it. No command
/// is read while a reply waits, so only a few replies can ever wait at once
/// and this is never reached by a client that reads.
const MAX_PENDING_OUTPUT: usize = 4 * 1024;

/// The name used when the configured one cannot stand in a reply.
const FALLBACK_HOSTNAME: &str = "localhost";

/// What the carrier is doing.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Phase {
    /// Nothing has been sent yet. The greeting comes first.
    Greeting,
    /// Waiting for a command.
    Command,
    /// Reading mail data.
    Data,
    /// The gateway is storing the content of a message.
    Storing,
    /// The gateway has the command for a message and has not answered it.
    Deciding,
    /// STARTTLS has been answered. TLS starts once the answer is written.
    StartingTls,
    /// TLS is starting. Nothing is read until its handshake is over.
    Upgrading,
    /// Everything to send is queued. The connection ends once it is written.
    Closing,
    /// Finished.
    Done,
}

/// Where an AUTH exchange stands while the client has the next word.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Exchange {
    /// AUTH has been answered with 334: the next line is the client's
    /// response.
    Response(Mechanism),
    /// The response was answered with an error in a 334, as the bearer
    /// mechanisms do: the next line ends the exchange, whatever it says.
    Failing,
}

/// Why output could not be sent.
enum SendError {
    /// The connection failed.
    Failed,
    /// More would have to wait than is allowed.
    Full,
}

/// Output the connection has not taken yet.
#[derive(Default)]
struct Outbox {
    buf: Vec<u8>,
    /// How much of `buf` the connection has taken.
    written: usize,
    /// A write was cut short and no `Writable` has followed yet.
    blocked: bool,
}

impl Outbox {
    /// The number of bytes waiting.
    fn pending(&self) -> usize {
        self.buf.len() - self.written
    }

    /// Sends `bytes`: straight to the connection for as long as it takes
    /// them, into the buffer after that. Nothing is buffered if that would
    /// leave more than `limit` bytes waiting. Returns how many bytes the
    /// connection took.
    fn send(
        &mut self,
        conn: &mut dyn Connection,
        bytes: &[u8],
        limit: usize,
    ) -> Result<usize, SendError> {
        let mut taken = 0;
        if self.pending() == 0 {
            while !self.blocked && taken < bytes.len() {
                let rest = &bytes[taken..];
                let n = conn
                    .write(StreamId::SINGLE, rest)
                    .map_err(|_| SendError::Failed)?
                    .min(rest.len());
                self.blocked = n < rest.len();
                taken += n;
            }
        }
        let rest = &bytes[taken..];
        if rest.is_empty() {
            return Ok(taken);
        }
        if self.pending() + rest.len() > limit {
            return Err(SendError::Full);
        }
        if self.written > 0 {
            self.buf.drain(..self.written);
            self.written = 0;
        }
        self.buf.extend_from_slice(rest);
        Ok(taken)
    }

    /// Writes as much of the buffer as the connection takes. Returns how
    /// many bytes it took.
    fn flush(&mut self, conn: &mut dyn Connection) -> Result<usize, SendError> {
        let mut taken = 0;
        while !self.blocked && self.written < self.buf.len() {
            let waiting = &self.buf[self.written..];
            let n = conn
                .write(StreamId::SINGLE, waiting)
                .map_err(|_| SendError::Failed)?
                .min(waiting.len());
            taken += n;
            self.blocked = n < waiting.len();
            self.written += n;
        }
        if self.written == self.buf.len() {
            self.written = 0;
            self.buf.clear();
        }
        Ok(taken)
    }
}

/// SMTP on one connection, as the receiving side.
///
/// It greets the client, takes its commands off a single-stream
/// [`Connection`], reads each message, has the gateway store its content,
/// and submits one command for it. The reply to that command becomes the
/// reply to the message. See the [crate documentation](crate) for its
/// rules.
///
/// STARTTLS is offered on a plain connection that can turn into TLS, and
/// AUTH on one that is encrypted: the password of PLAIN, or the bearer token
/// of OAUTHBEARER or XOAUTH2, is the credential of every message after it,
/// once the gateway's checks have let it through. Each recipient is judged
/// by the checks where it is named, before any content is taken.
pub struct SmtpCarrier {
    config: SmtpConfig,
    /// The name the server gives itself: the configured one, if it can
    /// stand in a reply.
    host: String,
    phase: Phase,
    /// `drive` has been called at least once.
    started: bool,
    /// The longest command line taken, counting its CRLF.
    command_line: usize,
    lines: LineReader,
    /// The connection is encrypted, so AUTH is offered. Learnt at the first
    /// `drive`, or when STARTTLS has done its work.
    offers_auth: bool,
    /// The connection is plain and can turn into TLS, so STARTTLS is
    /// offered. Learnt at the first `drive`.
    offers_tls: bool,
    /// STARTTLS turned the connection into TLS.
    upgraded: bool,
    /// The AUTH exchange under way, if the next line belongs to one rather
    /// than being a command.
    exchange: Option<Exchange>,
    /// The password or the token the client gave with AUTH and the
    /// gateway's checks let through, or nothing. It is the credential of
    /// every message after it, to the end of the session.
    credential: Bytes,
    /// Bytes read and not yet handled, kept while reading is held back.
    carry: Vec<u8>,
    /// When the bytes currently in `carry` were read from the connection.
    carry_at: Option<Nanos>,
    /// Whether the bytes in `carry` arrived as early data.
    carry_early: bool,
    /// When the first byte of the current command line or mail body was read.
    request_at: Option<Nanos>,
    /// Start time of the request whose reply is waiting in `out`.
    response_at: Option<Nanos>,
    /// The stream may have bytes: it has not said `Blocked` since the last
    /// `Readable`.
    readable: bool,
    out: Outbox,
    /// The name the client gave itself with HELO or EHLO, once it has.
    helo: Option<Bytes>,
    /// The sender of the message being put together, once MAIL has been
    /// accepted. Empty for the null reverse-path.
    from: Option<Bytes>,
    /// The recipients accepted for it so far.
    to: Vec<Bytes>,
    unstuffer: Unstuffer,
    /// The content of the message being read.
    body: Body,
    /// Some of the message being put together arrived as early data.
    early: bool,
    /// How many commands have been turned down in the session, and messages
    /// at the end of their data.
    errors: usize,
    /// How many messages the client has been told to go ahead with.
    messages: usize,
    /// How many command lines the client has sent.
    commands: usize,
    /// When the session has lasted as long as it may. Known from the first
    /// `drive`.
    ends: Nanos,
    /// The client's time to send: a whole command, counted from the reply
    /// to the one before, or mail data, which moves it on only by what the
    /// bytes are worth at the minimum rate (DX11650).
    input: Pace,
    /// The client's time to take the output that waits for it, if any
    /// does. What it takes moves it on in the same way.
    stall: Option<Pace>,
    /// How many request ids have been handed out.
    requests: u64,
    /// The request the gateway has yet to answer, while a message is being
    /// stored or decided.
    waiting: RequestId,
    /// What the carrier holds for the client between calls, charged to the
    /// server's memory budget (D213, D242): its output.
    charge: Charge,
    /// What it holds of what the client sent, charged as input, which
    /// leaves the budget's reserve free.
    input_charge: Charge,
    /// The server is shutting down while the gateway has a message. The
    /// client is told so once it has the reply to that message.
    leaving: bool,
}

impl SmtpCarrier {
    /// A carrier for a new connection.
    pub fn new(config: SmtpConfig) -> SmtpCarrier {
        let mut config = config;
        // With a limit of zero no message could ever be sent.
        config.max_message_size = config.max_message_size.max(1);
        config.max_recipients = config.max_recipients.max(1);
        config.max_messages = config.max_messages.max(1);
        let host = if address::is_host(config.hostname.as_bytes()) {
            config.hostname.clone()
        } else {
            String::from(FALLBACK_HOSTNAME)
        };
        let command_line = config.max_command_line.saturating_add(EXTENSION_ALLOWANCE);
        SmtpCarrier {
            lines: LineReader::new(command_line),
            command_line,
            offers_auth: false,
            offers_tls: false,
            upgraded: false,
            exchange: None,
            credential: Bytes::new(),
            config,
            host,
            phase: Phase::Greeting,
            started: false,
            carry: Vec::new(),
            carry_at: None,
            carry_early: false,
            request_at: None,
            response_at: None,
            readable: true,
            out: Outbox::default(),
            helo: None,
            from: None,
            to: Vec::new(),
            unstuffer: Unstuffer::new(0),
            body: Body::new(0),
            early: false,
            errors: 0,
            messages: 0,
            commands: 0,
            ends: Nanos::MAX,
            input: Pace::start(0, 0),
            stall: None,
            requests: 0,
            waiting: 0,
            charge: Charge::new(),
            input_charge: Charge::new(),
            leaving: false,
        }
    }

    /// Whether commands or mail data are being taken from the client.
    fn reading(&self) -> bool {
        matches!(self.phase, Phase::Command | Phase::Data)
    }

    /// Whether reading is held back: until the gateway answers, or until
    /// the client has taken the reply it is owed.
    fn paused(&self) -> bool {
        !self.reading() || self.out.pending() > 0
    }

    /// Whether bytes read and not yet handled are kept, to be handled once
    /// reading goes on. They are not once the connection is on its way out,
    /// nor once STARTTLS has been answered: what the client sent after it
    /// came in the clear, and is never taken as commands (RFC 3207 section
    /// 4.2).
    fn keeps_input(&self) -> bool {
        !matches!(
            self.phase,
            Phase::StartingTls | Phase::Upgrading | Phase::Closing | Phase::Done
        )
    }

    /// When the client has taken too long, or the session has lasted as
    /// long as it may, if that is being counted. It is not while the
    /// gateway has a message, nor while a reply waits to be written: the
    /// stall deadline covers that. While TLS starts it is counted from the
    /// answer to STARTTLS, so that a handshake that never ends is given up
    /// even where nothing else bounds it.
    fn deadline(&self) -> Option<Nanos> {
        let counting = matches!(
            self.phase,
            Phase::Greeting | Phase::Command | Phase::Data | Phase::Upgrading
        ) && self.out.pending() == 0;
        counting.then(|| self.input.deadline().min(self.ends))
    }

    /// Does everything that can be done now: writes, reads, commands.
    fn pump(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch, now: Nanos) {
        // The reads of one turn share a buffer, made at the first of them,
        // so it is zeroed once a turn rather than once a read: the last read
        // of a turn mostly finds nothing (D214).
        let mut buf = None;
        loop {
            if self.phase == Phase::Done || !self.flush(conn, gateway, now) {
                return;
            }
            if self.phase == Phase::Closing {
                if self.out.pending() == 0 {
                    // An error here means the connection is already gone.
                    let _ = conn.finish(StreamId::SINGLE);
                    self.finished();
                }
                return;
            }
            if self.phase == Phase::StartingTls {
                if self.out.pending() == 0 {
                    self.start_tls(conn);
                }
                return;
            }
            if !self.advance(conn, gateway, now, &mut buf) {
                return;
            }
        }
    }

    /// Handles what has been read, or reads more into `buf`, which is made
    /// if it is not there yet. Returns whether anything came of it.
    fn advance(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
        buf: &mut Option<[u8; READ_CHUNK]>,
    ) -> bool {
        if self.paused() {
            return false;
        }
        if !self.carry.is_empty() {
            let mut data = std::mem::take(&mut self.carry);
            let read_at = self.carry_at.unwrap_or(now);
            let early = self.carry_early;
            let used = self.consume(&data, read_at, early, conn, gateway, now);
            if used < data.len() && self.keeps_input() {
                data.drain(..used);
                self.carry = data;
                self.carry_at = Some(read_at);
            } else {
                self.carry_at = None;
            }
            return true;
        }
        if !self.readable {
            return false;
        }
        let buf = buf.get_or_insert_with(|| [0; READ_CHUNK]);
        match conn.read(StreamId::SINGLE, buf) {
            Ok(Read::Data(n)) if n > 0 => {
                let n = n.min(buf.len());
                let early = conn.in_early_data();
                let used = self.consume(&buf[..n], now, early, conn, gateway, now);
                if used < n && self.keeps_input() {
                    self.carry.extend_from_slice(&buf[used..n]);
                    self.carry_at = Some(now);
                    self.carry_early = early;
                }
                true
            }
            Ok(Read::Data(_) | Read::Blocked) => {
                self.readable = false;
                false
            }
            // The client went away without QUIT. A message it was in the
            // middle of is dropped.
            Ok(Read::End) => {
                self.readable = false;
                self.close();
                true
            }
            Err(_) => {
                self.abandon(conn, b"read failed");
                false
            }
        }
    }

    /// Takes commands and mail data out of `data` until it runs out or
    /// reading has to stop. `early` says whether `data` arrived as early
    /// data. Returns how much of `data` was used.
    fn consume(
        &mut self,
        data: &[u8],
        read_at: Nanos,
        early: bool,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
    ) -> usize {
        let mut used = 0;
        while used < data.len() && !self.paused() {
            // Whatever message this is part of, some of it arrived early.
            self.early |= early;
            if self.phase == Phase::Data {
                let (read, ended) = self.unstuffer.feed(&data[used..], &mut self.body);
                used += read;
                if read > 0 && self.request_at.is_none() {
                    self.request_at = Some(read_at);
                }
                // A command line buys no time, and mail data only what it
                // is worth at the minimum rate.
                self.input
                    .moved(now, read, self.config.min_rate, self.config.command_timeout);
                if ended {
                    self.on_message(conn, gateway, now);
                } else if self.body.excess() > self.config.oversize_margin {
                    // Too far past the limit to go on reading for an end
                    // that may never come.
                    self.say(conn, gateway, reply::TOO_BIG, now);
                    self.close();
                }
                continue;
            }
            let (read, end) = self.lines.feed(&data[used..]);
            used += read;
            if read > 0 && self.request_at.is_none() {
                self.request_at = Some(read_at);
            }
            if end.is_some() {
                self.commands = self.commands.saturating_add(1);
                if self.commands > self.config.max_commands {
                    self.lines.take();
                    self.exchange = None;
                    self.part(conn, gateway, "Too many commands in one session", now);
                    continue;
                }
            }
            match end {
                Some(LineEnd::Complete) => {
                    let line = self.lines.take();
                    if line.len() + 2 > self.longest(&line) {
                        self.too_long(conn, gateway, now);
                    } else {
                        self.on_line(&line, conn, gateway, now);
                    }
                    self.lines.give_back(line);
                }
                Some(LineEnd::TooLong) => {
                    self.lines.take();
                    self.too_long(conn, gateway, now);
                }
                None => {}
            }
        }
        used
    }

    /// The longest that `line` may be, counting its CRLF. Where AUTH is
    /// offered the reader keeps lines as long as an AUTH exchange needs, and
    /// this holds every other line to its own limit.
    fn longest(&self, line: &[u8]) -> usize {
        let verb = |name: &[u8]| {
            line.get(..name.len())
                .is_some_and(|v| v.eq_ignore_ascii_case(name))
        };
        if !self.offers_auth {
            self.command_line
        } else if self.exchange.is_some() || verb(b"AUTH ") {
            AUTH_LINE.max(self.command_line)
        } else if verb(b"MAIL ") {
            self.command_line.saturating_add(AUTH_ALLOWANCE)
        } else {
            self.command_line
        }
    }

    /// The longest any line may be.
    fn longest_any(&self) -> usize {
        let mail = self.command_line.saturating_add(AUTH_ALLOWANCE);
        AUTH_LINE.max(mail)
    }

    /// Turns down a line that is too long. A response to AUTH that is too
    /// long ends the exchange.
    fn too_long(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch, now: Nanos) {
        if self.exchange.take().is_some() {
            self.fail(conn, gateway, reply::AUTH_LINE_TOO_LONG, now);
        } else {
            self.fail(conn, gateway, reply::LINE_TOO_LONG, now);
        }
    }

    /// Handles one command line.
    fn on_line(
        &mut self,
        line: &[u8],
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
    ) {
        match self.exchange.take() {
            Some(Exchange::Response(mechanism)) => {
                return self.on_auth_response(mechanism, line, false, conn, gateway, now);
            }
            Some(Exchange::Failing) => return self.on_auth_failing(line, conn, gateway, now),
            None => {}
        }
        let offers = Offers {
            auth: self.offers_auth,
            // Once it has done its work it is known, and turned down.
            start_tls: self.offers_tls || self.upgraded,
        };
        let command = match command::parse(line, offers) {
            Ok(command) => command,
            Err(error) => {
                let reply = match error {
                    CommandError::BadCharacter => reply::BAD_CHARACTER,
                    CommandError::Unknown => reply::UNRECOGNIZED,
                    CommandError::NotImplemented => reply::NOT_IMPLEMENTED,
                    CommandError::BadArguments => reply::BAD_ARGUMENTS,
                    CommandError::BadSender => reply::BAD_SENDER,
                    CommandError::BadRecipient => reply::BAD_RECIPIENT,
                    CommandError::UnknownParameter => reply::UNKNOWN_PARAMETER,
                    CommandError::UnknownMechanism => reply::UNKNOWN_MECHANISM,
                };
                return self.fail(conn, gateway, reply, now);
            }
        };
        match command {
            Command::Helo(name) => {
                self.hello(name);
                let reply = format!("250 {}\r\n", self.host);
                self.say(conn, gateway, reply.as_bytes(), now);
            }
            Command::Ehlo(name) => {
                self.hello(name);
                let tls = if self.offers_tls {
                    "250-STARTTLS\r\n"
                } else {
                    ""
                };
                let auth = if self.offers_auth {
                    "250-AUTH PLAIN OAUTHBEARER XOAUTH2\r\n"
                } else {
                    ""
                };
                let reply = format!(
                    "250-{}\r\n\
                     250-SIZE {}\r\n\
                     250-8BITMIME\r\n\
                     250-PIPELINING\r\n\
                     {tls}\
                     {auth}\
                     250 ENHANCEDSTATUSCODES\r\n",
                    self.host, self.config.max_message_size
                );
                self.say(conn, gateway, reply.as_bytes(), now);
            }
            Command::Mail { from, size } => {
                let limit = self.config.max_message_size as u64;
                if self.helo.is_none() || self.from.is_some() {
                    self.fail(conn, gateway, reply::BAD_SEQUENCE, now);
                } else if self.messages >= self.config.max_messages {
                    self.part(conn, gateway, "Too many messages in one session", now);
                } else if size.is_some_and(|size| size > limit) {
                    self.say(conn, gateway, reply::TOO_BIG, now);
                } else {
                    // Copied, so that it outlives the line it came in.
                    self.from = Some(Bytes::copy_from_slice(from));
                    self.say(conn, gateway, reply::SENDER_OK, now);
                }
            }
            Command::Rcpt(to) => {
                if self.from.is_none() {
                    self.fail(conn, gateway, reply::BAD_SEQUENCE, now);
                } else if self.to.len() >= self.config.max_recipients {
                    // The recipients before this one stay, and the client
                    // sends the rest in another message.
                    self.say(conn, gateway, reply::TOO_MANY_RECIPIENTS, now);
                } else {
                    // Copied, so that it outlives the line it came in.
                    let to = Bytes::copy_from_slice(to);
                    match self.judge_recipient(&to, gateway) {
                        Ok(()) => {
                            self.to.push(to);
                            self.say(conn, gateway, reply::RECIPIENT_OK, now);
                        }
                        // The recipients before this one stay. A refused
                        // one counts as an error, so that a client cannot
                        // try names without end (DX11659).
                        Err(refusal) => {
                            let authenticated = !self.credential.is_empty();
                            let reply = reply::recipient_refused(&refusal, authenticated);
                            self.fail(conn, gateway, reply.as_bytes(), now);
                        }
                    }
                }
            }
            Command::Data => {
                if self.from.is_none() || self.to.is_empty() {
                    self.fail(conn, gateway, reply::BAD_SEQUENCE, now);
                } else {
                    self.body = Body::new(self.config.max_message_size);
                    self.unstuffer = Unstuffer::new(self.config.max_data_line);
                    self.phase = Phase::Data;
                    self.messages += 1;
                    self.say(conn, gateway, reply::START_INPUT, now);
                }
            }
            Command::Rset => {
                self.reset();
                self.say(conn, gateway, reply::OK, now);
            }
            Command::Noop => self.say(conn, gateway, reply::OK, now),
            Command::Vrfy => self.say(conn, gateway, reply::CANNOT_VERIFY, now),
            // AUTH comes after HELO or EHLO, outside a mail transaction, and
            // once a credential is taken there is no other (RFC 4954).
            Command::Auth(..)
                if self.helo.is_none() || self.from.is_some() || !self.credential.is_empty() =>
            {
                self.fail(conn, gateway, reply::BAD_SEQUENCE, now);
            }
            Command::Auth(mechanism, Some(response)) => {
                self.on_auth_response(mechanism, response, true, conn, gateway, now);
            }
            Command::Auth(mechanism, None) => {
                self.exchange = Some(Exchange::Response(mechanism));
                self.say(conn, gateway, reply::AUTH_GO_AHEAD, now);
            }
            // TLS starts once, and not in the middle of a message.
            Command::StartTls if self.upgraded || self.from.is_some() => {
                self.fail(conn, gateway, reply::BAD_SEQUENCE, now);
            }
            Command::StartTls => {
                // Nothing after this line is read until TLS is running.
                self.phase = Phase::StartingTls;
                self.say(conn, gateway, reply::TLS_READY, now);
            }
            Command::Quit => {
                let reply = format!(
                    "221 2.0.0 {} Service closing transmission channel\r\n",
                    self.host
                );
                self.say(conn, gateway, reply.as_bytes(), now);
                self.close();
            }
        }
    }

    /// Asks the gateway's checks whether `to` may be a recipient of the
    /// message being put together: a query that is judged and not sent on,
    /// with the sender, this recipient and the client's name, and with the
    /// session's credential (DX11659).
    fn judge_recipient(&self, to: &Bytes, gateway: &mut dyn Dispatch) -> Result<(), Refusal> {
        let from = self.from.as_deref().unwrap_or_default();
        let helo = self.helo.as_deref().unwrap_or_default();
        let mut ask = Message::query(
            0,
            envelope::ENVELOPE_NAME,
            envelope::routing_key(std::slice::from_ref(to)),
            envelope::judged(from, to, helo),
        );
        ask.credential = self.credential.clone();
        ask.early = self.early;
        gateway.judge(ask)
    }

    /// Handles the client's response to AUTH. `initial` says whether it
    /// came on the AUTH line. The credential in it is kept, and the client
    /// told so, only once the gateway's checks have let it through; they
    /// judge it again with each message (DX11660).
    fn on_auth_response(
        &mut self,
        mechanism: Mechanism,
        response: &[u8],
        initial: bool,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
    ) {
        match auth::credential(mechanism, response, initial) {
            Ok(credential) => {
                let mut ask = Message::query(0, envelope::AUTH_NAME, Bytes::new(), Bytes::new());
                ask.credential = credential.clone();
                ask.early = self.early;
                match gateway.judge(ask) {
                    Ok(()) => {
                        self.credential = credential;
                        self.say(conn, gateway, reply::AUTH_TAKEN, now);
                    }
                    // Nothing is said of why: what a check says of a
                    // credential is not for whoever is guessing one.
                    Err(refusal) if reply::may_pass(refusal.code) => {
                        self.fail(conn, gateway, reply::AUTH_TEMPORARY, now);
                    }
                    // A bearer token's error goes in a challenge, as one of
                    // the wrong form does below.
                    Err(_) if mechanism.reports_errors() => {
                        self.exchange = Some(Exchange::Failing);
                        self.say(conn, gateway, reply::AUTH_BEARER_REFUSED, now);
                    }
                    Err(_) => self.fail(conn, gateway, reply::AUTH_INVALID, now),
                }
            }
            // The error goes in a challenge, and the exchange fails once
            // the client has answered it (RFC 7628 section 3.2.3).
            Err(AuthError::Invalid) if mechanism.reports_errors() => {
                self.exchange = Some(Exchange::Failing);
                self.say(conn, gateway, reply::AUTH_BEARER_ERROR, now);
            }
            Err(error) => self.fail(conn, gateway, auth_failure(error), now),
        }
    }

    /// Ends an exchange whose response was answered with an error. The
    /// client's answer is not looked at beyond what RFC 4954 asks: a `*`
    /// gives up, and a line that is not base64 is answered as such.
    fn on_auth_failing(
        &mut self,
        line: &[u8],
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
    ) {
        let error = auth::decode(line, false)
            .err()
            .unwrap_or(AuthError::Invalid);
        self.fail(conn, gateway, auth_failure(error), now);
    }

    /// Turns the connection into TLS, now that the answer to STARTTLS has
    /// been written.
    fn start_tls(&mut self, conn: &mut dyn Connection) {
        if conn.start_tls() {
            self.phase = Phase::Upgrading;
        } else {
            self.abandon(conn, b"TLS could not start");
        }
    }

    /// Starts the session again over TLS, as RFC 3207 section 4.2 has it:
    /// what the client said before is forgotten, and it says EHLO again.
    /// AUTH is offered from here on, and STARTTLS no more.
    fn secured(&mut self, now: Nanos) {
        self.phase = Phase::Command;
        self.upgraded = true;
        self.offers_tls = false;
        self.offers_auth = true;
        self.helo = None;
        self.reset();
        self.exchange = None;
        self.credential = Bytes::new();
        self.carry = Vec::new();
        self.carry_at = None;
        self.carry_early = false;
        self.request_at = None;
        self.lines = LineReader::new(self.longest_any());
        self.readable = true;
        self.listen(now);
    }

    /// Takes the client's name. A message being put together is dropped, as
    /// it is by RSET.
    fn hello(&mut self, name: &[u8]) {
        self.helo = Some(Bytes::copy_from_slice(name));
        self.reset();
    }

    /// Drops the message being put together.
    fn reset(&mut self) {
        self.from = None;
        self.to.clear();
        self.body = Body::new(0);
        self.early = false;
    }

    /// Handles the end of the mail data: the message is complete.
    fn on_message(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch, now: Nanos) {
        let body = std::mem::replace(&mut self.body, Body::new(0));
        let content = match body.into_content() {
            Ok(content) => content,
            Err(Dropped::TooBig) => return self.turn_down(conn, gateway, reply::TOO_BIG, now),
            Err(Dropped::BareLineEnding) => {
                return self.turn_down(conn, gateway, reply::BARE_LINE_ENDING, now);
            }
            Err(Dropped::LongLine) => {
                return self.turn_down(conn, gateway, reply::DATA_LINE_TOO_LONG, now);
            }
            Err(Dropped::NoRoom) => return self.turn_down(conn, gateway, reply::NO_ROOM, now),
        };
        let request = self.next_request();
        // The mail is stored as any blob is: the gateway's checks see the
        // request with the client's credential, or none, as they see the
        // command that follows.
        let mut ask = Message::store_blob(request);
        ask.credential = self.credential.clone();
        ask.early = self.early;
        match gateway.store_blob(ask, Bytes::from(content)) {
            Ok(()) => {
                self.phase = Phase::Storing;
                self.waiting = request;
            }
            Err(refusal) => self.turn_down(conn, gateway, reply::refused(&refusal).as_bytes(), now),
        }
    }

    /// Submits the command for a message whose content has been stored.
    fn on_stored(
        &mut self,
        blob: BlobRef,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
    ) {
        let from = self.from.clone().unwrap_or_default();
        let helo = self.helo.clone().unwrap_or_default();
        let request = self.next_request();
        let mut message = Message::command(
            request,
            envelope::COMMAND_NAME,
            envelope::routing_key(&self.to),
            envelope::payload(&from, &self.to, &helo, &blob),
        )
        .with_idem_input(
            IdemDomain::Smtp,
            envelope::idem_input(&blob, &from, &self.to),
        );
        message.credential = self.credential.clone();
        message.early = self.early;
        match gateway.submit(message) {
            Ok(()) => {
                self.phase = Phase::Deciding;
                self.waiting = request;
            }
            Err(refusal) => self.turn_down(conn, gateway, reply::refused(&refusal).as_bytes(), now),
        }
    }

    /// Ends a message with its reply, whatever the outcome, and goes back
    /// to waiting for commands. The next message starts with MAIL.
    fn conclude(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        reply: &[u8],
        now: Nanos,
    ) {
        self.reset();
        self.phase = Phase::Command;
        self.say(conn, gateway, reply, now);
    }

    /// Ends a message that is not accepted with its reply, and counts it as
    /// an error of the session: the client sent a whole message for
    /// nothing, whatever the reason. A client that has had too many errors
    /// is told so after the reply, and the connection ends (DX11656).
    fn turn_down(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        reply: &[u8],
        now: Nanos,
    ) {
        self.conclude(conn, gateway, reply, now);
        if self.errors < self.config.max_errors {
            self.errors += 1;
        } else {
            self.part(conn, gateway, "Too many errors", now);
        }
    }

    /// Turns a command down. A client that has had too many errors is told
    /// so instead, and the connection ends.
    fn fail(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        reply: &[u8],
        now: Nanos,
    ) {
        if self.errors < self.config.max_errors {
            self.errors += 1;
            return self.say(conn, gateway, reply, now);
        }
        self.part(conn, gateway, "Too many errors", now);
    }

    /// Tells the client that the session is over because it has passed one
    /// of its bounds, and ends the connection once it has been told.
    fn part(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        why: &str,
        now: Nanos,
    ) {
        let reply = format!(
            "421 4.7.0 {} {why}, closing transmission channel\r\n",
            self.host
        );
        self.say(conn, gateway, reply.as_bytes(), now);
        self.close();
    }

    /// Tells the client that the service is closing, and ends the
    /// connection once it has been told. Whatever the client was in the
    /// middle of is dropped.
    fn leave(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch, now: Nanos) {
        self.request_at = None;
        let reply = format!(
            "421 4.3.2 {} Service not available, closing transmission channel\r\n",
            self.host
        );
        self.say(conn, gateway, reply.as_bytes(), now);
        self.close();
    }

    /// Sends the greeting and starts waiting for commands.
    fn greet(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch, now: Nanos) {
        self.request_at = None;
        self.phase = Phase::Command;
        let greeting = format!("220 {} ESMTP Service ready\r\n", self.host);
        self.say(conn, gateway, greeting.as_bytes(), now);
    }

    /// Sends a reply. The client's time to send its next command starts
    /// here.
    fn say(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        reply: &[u8],
        now: Nanos,
    ) {
        if self.phase == Phase::Done {
            return;
        }
        if let Some(started) = self.request_at.take() {
            self.response_at = Some(started);
        }
        self.listen(now);
        match self.out.send(conn, reply, MAX_PENDING_OUTPUT) {
            Ok(taken) => self.note_output(taken, gateway, now),
            Err(SendError::Full) => self.abandon(conn, b"client is not reading"),
            Err(SendError::Failed) => self.abandon(conn, b"write failed"),
        }
    }

    /// Writes queued output. Returns false if the connection failed, in
    /// which case the carrier is finished.
    fn flush(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch, now: Nanos) -> bool {
        match self.out.flush(conn) {
            Ok(taken) => {
                self.note_output(taken, gateway, now);
                true
            }
            Err(_) => {
                self.abandon(conn, b"write failed");
                false
            }
        }
    }

    /// Starts the client's time to send its next command, or the mail data
    /// it has been asked for.
    fn listen(&mut self, now: Nanos) {
        self.input = Pace::start(now, self.config.command_timeout);
    }

    /// Keeps the deadline for stalled output in step with the queue, of
    /// which the connection has just taken `taken` bytes.
    fn note_output(&mut self, taken: usize, gateway: &mut dyn Dispatch, now: Nanos) {
        let grace = self.config.write_timeout;
        if self.out.pending() == 0 {
            if let Some(started) = self.response_at.take() {
                gateway.request_finished(started);
            }
            if self.stall.take().is_some() {
                // The client has only now been given its reply in full.
                self.listen(now);
            }
        } else if let Some(stall) = &mut self.stall {
            // The more the connection holds, the faster its client has to
            // take it: what it holds must be able to drain within the drain
            // time.
            let rate = Pace::rate_to_drain(
                self.config.min_rate,
                gateway.budget().used(),
                self.config.drain_time,
            );
            stall.moved(now, taken, rate, grace);
        } else {
            self.stall = Some(Pace::start(now, grace));
        }
    }

    /// Acts on the deadlines that have passed.
    fn expire(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch, now: Nanos) {
        if self.phase == Phase::Done || !self.flush(conn, gateway, now) {
            return;
        }
        if self.stall.is_some_and(|stall| stall.expired(now)) {
            return self.abandon(conn, b"client is not reading");
        }
        if !self.deadline().is_some_and(|at| at <= now) {
            return;
        }
        match self.phase {
            // There is no stream yet to say anything on.
            Phase::Greeting => return self.abandon(conn, b"no stream opened in time"),
            // Nothing can be said in the clear any more, nor yet over TLS.
            Phase::Upgrading => return self.abandon(conn, b"TLS did not start in time"),
            _ => {}
        }
        self.request_at = None;
        if !self.input.expired(now) {
            // The client is in time, and the session has lasted as long as
            // it may.
            return self.part(conn, gateway, "Session has lasted too long", now);
        }
        let reply = format!(
            "421 4.4.2 {} Timeout, closing transmission channel\r\n",
            self.host
        );
        self.say(conn, gateway, reply.as_bytes(), now);
        self.close();
    }

    /// A fresh request id.
    fn next_request(&mut self) -> RequestId {
        self.requests = self.requests.wrapping_add(1);
        self.requests
    }

    /// Stops taking commands. The connection ends once what is queued has
    /// been written.
    fn close(&mut self) {
        if self.phase != Phase::Done {
            self.phase = Phase::Closing;
            self.carry = Vec::new();
            self.carry_at = None;
            self.request_at = None;
            self.reset();
        }
    }

    /// The bytes the carrier holds of what the client sent: the content of
    /// the message being read, the command line so far, and input kept
    /// while reading is held back.
    fn held_input(&self) -> usize {
        self.body.held() + self.lines.held() + self.carry.len()
    }

    /// Makes the charges what the carrier holds: the output the
    /// connection has not taken, and as input what the client sent.
    /// Returns whether both fit.
    fn charge_fits(&mut self, gateway: &dyn Dispatch) -> bool {
        let (output, input) = (self.out.pending(), self.held_input());
        // What either has let go of goes back first, for the other to take.
        self.charge.shrink(output);
        self.input_charge.shrink(input);
        let budget = gateway.budget();
        self.charge.hold(budget, output) && self.input_charge.hold_input(budget, input)
    }

    /// Charges what the carrier holds to the server's memory budget, at the
    /// end of each call. If the budget has no room, the content of the
    /// message being read is let go, and the message is turned down at its
    /// end with a 452 reply. If that is not enough, the connection is given
    /// up.
    fn charge_held(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch) {
        if self.phase == Phase::Done || self.charge_fits(gateway) {
            return;
        }
        self.body.starve();
        if !self.charge_fits(gateway) {
            self.abandon(conn, SHORT_OF_MEMORY);
        }
    }

    /// Gives the connection up, without sending what is queued.
    fn abandon(&mut self, conn: &mut dyn Connection, why: &[u8]) {
        if self.phase != Phase::Done {
            conn.close(ABANDONED, why);
            self.finished();
        }
    }

    /// Enters the final state and lets go of everything held.
    fn finished(&mut self) {
        self.phase = Phase::Done;
        self.lines = LineReader::new(0);
        self.exchange = None;
        self.credential = Bytes::new();
        self.carry = Vec::new();
        self.carry_at = None;
        self.request_at = None;
        self.response_at = None;
        self.out = Outbox::default();
        self.helo = None;
        self.from = None;
        self.to = Vec::new();
        self.body = Body::new(0);
        self.stall = None;
        self.charge.shrink(0);
        self.input_charge.shrink(0);
    }
}

/// The reply to an AUTH exchange that failed.
fn auth_failure(error: AuthError) -> &'static [u8] {
    match error {
        AuthError::Cancelled => reply::AUTH_CANCELLED,
        AuthError::NotBase64 => reply::AUTH_NOT_BASE64,
        AuthError::Invalid => reply::AUTH_INVALID,
    }
}

impl Carrier for SmtpCarrier {
    fn drive(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch, now: Nanos) {
        if self.phase == Phase::Done {
            return;
        }
        if !self.started {
            self.started = true;
            self.ends = now.saturating_add(self.config.max_session_time);
            self.listen(now);
            if conn.info().is_secure() {
                self.offers_auth = true;
                self.lines.set_limit(self.longest_any());
            } else {
                self.offers_tls = conn.can_start_tls();
            }
            if conn.is_multi_stream() {
                // The client has to open the stream before anything can be
                // said on it.
                self.readable = false;
            } else {
                self.greet(conn, gateway, now);
            }
        }
        while self.phase != Phase::Done {
            let Some(event) = conn.poll_event() else {
                break;
            };
            match event {
                // Read at once, so that what the client sent before it went
                // away is handled before its going away is.
                ConnEvent::Readable { stream } if stream == StreamId::SINGLE => {
                    self.readable = true;
                    self.pump(conn, gateway, now);
                }
                ConnEvent::Writable { stream } if stream == StreamId::SINGLE => {
                    self.out.blocked = false;
                }
                ConnEvent::Opened { stream, .. } if stream == StreamId::SINGLE => {
                    self.readable = true;
                    if self.phase == Phase::Greeting {
                        self.greet(conn, gateway, now);
                    }
                }
                // SMTP runs on one stream. Others are turned away.
                ConnEvent::Opened { stream, kind } => {
                    conn.stop(stream, ABANDONED);
                    if kind == StreamKind::Bi {
                        conn.reset(stream, ABANDONED);
                    }
                }
                ConnEvent::Reset { stream, .. } | ConnEvent::Stopped { stream, .. }
                    if stream == StreamId::SINGLE =>
                {
                    self.abandon(conn, b"stream abandoned by the client");
                }
                ConnEvent::Connected if self.phase == Phase::Upgrading => {
                    if conn.info().is_secure() {
                        self.secured(now);
                    } else {
                        self.abandon(conn, b"TLS did not start");
                    }
                }
                ConnEvent::Closed { .. } => self.finished(),
                _ => {}
            }
        }
        self.expire(conn, gateway, now);
        self.pump(conn, gateway, now);
        self.charge_held(conn, gateway);
    }

    fn deliver(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        out: Outbound,
        now: Nanos,
    ) {
        let awaited =
            matches!(self.phase, Phase::Storing | Phase::Deciding) && out.request == self.waiting;
        if !awaited || !out.reply.is_final() {
            return;
        }
        match (self.phase, out.reply) {
            (Phase::Storing, Reply::BlobStored { blob }) => {
                self.on_stored(blob, conn, gateway, now);
            }
            (Phase::Deciding, Reply::Accepted { position, .. }) => {
                self.conclude(conn, gateway, reply::accepted(position).as_bytes(), now);
            }
            (Phase::Deciding, Reply::Rejected { body }) => {
                self.turn_down(conn, gateway, reply::rejected(&body).as_bytes(), now);
            }
            (_, Reply::Refused(refusal)) => {
                self.turn_down(conn, gateway, reply::refused(&refusal).as_bytes(), now);
            }
            // Not an answer to what was asked. The client is told to try
            // again; the idempotency key keeps a second try from being
            // applied twice.
            _ => self.turn_down(conn, gateway, reply::LOCAL_ERROR, now),
        }
        // The message a shutdown waited for has its reply.
        if self.leaving && self.phase == Phase::Command {
            self.leave(conn, gateway, now);
        }
        // So has the one a session waited for whose time ran out meanwhile.
        self.expire(conn, gateway, now);
        self.pump(conn, gateway, now);
        self.charge_held(conn, gateway);
    }

    fn next_timeout(&self) -> Option<Nanos> {
        if self.phase == Phase::Done {
            return None;
        }
        if !self.started {
            // Ask to be driven at once, to learn the time.
            return Some(0);
        }
        let stall = self.stall.map(|stall| stall.deadline());
        [self.deadline(), stall].into_iter().flatten().min()
    }

    fn is_done(&self) -> bool {
        self.phase == Phase::Done
    }

    /// Tells the client that the service is closing, with a 421 reply, and
    /// ends the connection once that is written.
    ///
    /// A message the gateway already has is answered first. A command or a
    /// message the client is in the middle of sending is not taken. Returns
    /// false on a transport with many streams whose client has not opened
    /// one yet, and while TLS starts: there is nothing to say it on.
    fn shutdown(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
    ) -> bool {
        match self.phase {
            // The connection is over, or the client has been told why it
            // is about to be.
            Phase::Closing | Phase::Done => true,
            Phase::Greeting if conn.is_multi_stream() => false,
            // Nothing can be said in the clear once STARTTLS has been
            // answered, nor over TLS before its handshake is over.
            Phase::StartingTls | Phase::Upgrading => false,
            Phase::Storing | Phase::Deciding => {
                self.leaving = true;
                true
            }
            Phase::Greeting | Phase::Command | Phase::Data => {
                // Said in place of the greeting, if there has been none.
                self.started = true;
                self.leave(conn, gateway, now);
                self.pump(conn, gateway, now);
                self.charge_held(conn, gateway);
                true
            }
        }
    }
}
