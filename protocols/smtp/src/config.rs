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
    /// end without being kept and answered with 552. Zero is taken as one.
    pub max_message_size: usize,
    /// The most recipients one message may have. RCPT commands beyond that
    /// many are answered with 452 and the recipients before them stay.
    /// RFC 5321 asks for at least 100. Zero is taken as one.
    pub max_recipients: usize,
    /// How long the client may take to send a whole command, counted from
    /// the reply to the one before, and how long it may go without sending
    /// any mail data while a message is being read. A client that takes
    /// longer is answered with 421 and the connection is closed. It also
    /// bounds the TLS handshake after STARTTLS, which is given up with
    /// nothing said.
    pub command_timeout: Nanos,
    /// The longest command line accepted, in bytes, counting its CRLF. The
    /// carrier adds to it the 43 bytes by which the SIZE and 8BITMIME
    /// extensions let a MAIL command grow. A longer line is answered
    /// with 500.
    pub max_command_line: usize,
    /// How many commands may be turned down for being unknown, malformed,
    /// not offered or out of order. One more and the connection is closed:
    /// that command is answered with 421 instead. The count starts again
    /// when a message is accepted.
    pub max_errors: usize,
    /// How long a reply may wait without the connection taking any of it
    /// before the connection is closed.
    pub write_timeout: Nanos,
}

impl Default for SmtpConfig {
    /// The name `localhost`, messages of up to 16 MiB, 100 recipients, five
    /// minutes for a command, command lines of 512 bytes, 10 errors and 30
    /// seconds for a stalled reply.
    fn default() -> SmtpConfig {
        SmtpConfig {
            hostname: String::from("localhost"),
            max_message_size: 16 * 1024 * 1024,
            max_recipients: 100,
            command_timeout: 300 * SECOND,
            max_command_line: 512,
            max_errors: 10,
            write_timeout: 30 * SECOND,
        }
    }
}
