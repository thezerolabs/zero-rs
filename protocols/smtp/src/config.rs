//! Limits and settings of the SMTP carrier.

use zr_core::Nanos;

const SECOND: Nanos = 1_000_000_000;

/// Limits and settings for one SMTP connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmtpConfig {
    /// The name the server gives itself in the greeting and in its replies:
    /// a domain name, or an address literal such as `[192.0.2.1]`. Anything
    /// else is replaced with `localhost`, so that a reply is always well
    /// formed.
    pub hostname: String,
    /// The largest message accepted, in bytes: the content after
    /// dot-stuffing is undone, counting the CRLF of every line. It is
    /// announced with the SIZE extension. A larger message is read to its
    /// end without being kept and answered with 552, unless it passes
    /// [`oversize_margin`](SmtpConfig::oversize_margin) first. Zero is
    /// taken as one.
    pub max_message_size: usize,
    /// How far past [`max_message_size`](SmtpConfig::max_message_size) a
    /// message is still read on, in bytes of content, so that it can be
    /// answered with 552 at its end and the session can go on. A message
    /// that goes further is answered with 552 where it is and the
    /// connection is closed: its end may never come (DX11655).
    pub oversize_margin: usize,
    /// The most recipients one message may have. RCPT commands beyond that
    /// many are answered with 452 and the recipients before them stay.
    /// RFC 5321 asks for at least 100. Zero is taken as one.
    pub max_recipients: usize,
    /// How long the client may take to send a whole command, counted from
    /// the reply to the one before, and how long it may go without sending
    /// any mail data while a message is being read. Mail data buys only the
    /// time it is worth at [`min_rate`](SmtpConfig::min_rate), and never
    /// more than this long from when it came. A client that takes longer is
    /// answered with 421 and the connection is closed. It also bounds the
    /// TLS handshake after STARTTLS, which is given up with nothing said.
    pub command_timeout: Nanos,
    /// The slowest a client may send mail data and take a reply, in bytes a
    /// second, once it has used up the time it starts with:
    /// [`command_timeout`](SmtpConfig::command_timeout) for a message and
    /// [`write_timeout`](SmtpConfig::write_timeout) for a reply. Bytes that
    /// move push the deadline on by the time they are worth at this rate,
    /// so a client that keeps to it is never cut off, and one that moves a
    /// byte now and then is cut off about as soon as one that moves none
    /// (DX11650). Zero asks for no rate: any byte then starts the time
    /// again. For a reply the rate is raised for a connection that holds
    /// more than it drains within [`drain_time`](SmtpConfig::drain_time).
    pub min_rate: u32,
    /// The time in which what the connection holds for its client must be
    /// able to drain at the client's pace, in nanoseconds. Output waits only
    /// for a client that takes it at least at the rate that would drain all
    /// the connection holds in this time, counted as its share of the
    /// server's budget counts it, or at [`min_rate`](SmtpConfig::min_rate) where
    /// that is more ([`Pace::rate_to_drain`](zr_gateway::Pace::rate_to_drain)).
    /// So a client that holds a large backlog at the minimum rate is given
    /// up after about [`write_timeout`](SmtpConfig::write_timeout), not after the
    /// backlog's length at that rate. At the default, a connection that
    /// holds less than 600 KiB asks only the minimum rate. Zero asks for
    /// nothing beyond the minimum rate.
    pub drain_time: Nanos,
    /// The longest command line accepted, in bytes, counting its CRLF. The
    /// carrier adds to it the 43 bytes by which the SIZE and 8BITMIME
    /// extensions let a MAIL command grow. A longer line is answered
    /// with 500.
    pub max_command_line: usize,
    /// The longest line of mail data accepted, in bytes of content after
    /// dot-stuffing is undone, not counting its CRLF: the 998 of RFC 5322
    /// section 2.1.1 by default. A message with a longer line is read to its
    /// end without being kept and answered with 554. `usize::MAX` takes
    /// lines of any length.
    pub max_data_line: usize,
    /// How many errors a session may have: commands turned down for being
    /// unknown, malformed, not offered or out of order, and messages turned
    /// down at the end of their data, whatever the reason. One more and the
    /// connection is closed: a command is answered with 421 instead, and a
    /// message with its own reply and then 421. The count runs for the
    /// whole session: an accepted message does not start it again
    /// (DX11656).
    pub max_errors: usize,
    /// How many messages a session may send, counting each one the client
    /// was told to go ahead with. The MAIL after that many is answered with
    /// 421 and the connection is closed: the client sends the rest on
    /// another connection. Zero is taken as one.
    pub max_messages: usize,
    /// How many command lines a session may send, counting every line that
    /// is not mail data: commands, the lines of an AUTH exchange, and the
    /// ones turned down. The line after that many is answered with 421 and
    /// the connection is closed.
    pub max_commands: usize,
    /// How long a session may last, from the first the carrier knows of the
    /// connection. When the time is up the client is told with 421 and the
    /// connection is closed, whatever it was in the middle of sending. A
    /// message the gateway already has is answered first.
    pub max_session_time: Nanos,
    /// How long a reply may wait without the connection taking any of it
    /// before the connection is closed. What the connection takes buys
    /// only the time it is worth at [`min_rate`](SmtpConfig::min_rate), or
    /// at the higher rate [`drain_time`](SmtpConfig::drain_time) asks of a
    /// connection that holds more, and never more than this long from when
    /// it was taken.
    pub write_timeout: Nanos,
}

impl Default for SmtpConfig {
    /// The name `localhost`, messages of up to 16 MiB read on for 1 MiB
    /// past that, 100 recipients, five minutes for a command, at least 1024
    /// bytes a second, ten minutes for what the connection holds to drain,
    /// command lines of 512 bytes, lines of mail data of 998
    /// bytes, 10 errors, 100 messages, 16384 commands and five hours for a
    /// session, and 30 seconds for a stalled reply.
    fn default() -> SmtpConfig {
        SmtpConfig {
            hostname: String::from("localhost"),
            max_message_size: 16 * 1024 * 1024,
            oversize_margin: 1024 * 1024,
            max_recipients: 100,
            command_timeout: 300 * SECOND,
            min_rate: 1024,
            drain_time: 600 * SECOND,
            max_command_line: 512,
            max_data_line: 998,
            max_errors: 10,
            max_messages: 100,
            max_commands: 16_384,
            max_session_time: 5 * 3600 * SECOND,
            write_timeout: 30 * SECOND,
        }
    }
}
