//! SMTP receiving carrier with a plain binding.
//!
//! [`SmtpCarrier`] speaks SMTP (RFC 5321) as the receiving side on a
//! single-stream connection. It takes messages in and turns each into one
//! gateway command. It does not deliver, relay or queue anything itself:
//! what happens to a message is up to the application behind the gateway.
//!
//! # The plain binding
//!
//! When the line that ends a message arrives, the carrier asks the gateway
//! to store the content as a blob. Once that is done it submits one
//! command:
//!
//! * its name is [`COMMAND_NAME`], `smtp.message`;
//! * its routing key is the first recipient's mailbox in lower case;
//! * its idempotency key is derived by the gateway, with the deployment's
//!   routing seed, from the content and the envelope (see [`idem_input`]),
//!   so that a message sent again after a lost reply is not applied twice.
//!   Two identical messages with one envelope are therefore one record
//!   while the first's key is remembered: a second message with the same
//!   content, sender and recipients, in the same order, is taken as a
//!   repeat of the first and gets its reply;
//! * its payload is a JSON object,
//!   `{"from":"..","to":[".."],"helo":"..","blob":"<64 hex>","len":N}`:
//!   the sender's mailbox (an empty string for the null reverse-path), the
//!   recipients' mailboxes in the order given, the name the client gave
//!   with HELO or EHLO, and the hash and length of the blob. Mailboxes are
//!   as the client wrote them, without the angle brackets and without any
//!   source route.
//!
//! The reply to the command is the reply to the message:
//!
//! * `Accepted` gives `250 2.0.0 OK` followed by the position in the log,
//!   as `<partition>:<lsn>`;
//! * `Rejected` gives `550 5.7.1` followed by the application's text, with
//!   anything that cannot stand in a reply line replaced or cut;
//! * a refusal that may pass gives a 4yz: `452 4.3.1` for an overloaded
//!   server, `451 4.3.2` for one that is stopped, shutting down, limiting
//!   the client's rate, failing, or handed the message too early;
//! * a refusal that will not pass gives a 5yz: `552 5.3.4` for a message
//!   that is too large, `554 5.7.1` for the others.
//!
//! The same goes for a refusal to store the content.
//!
//! # What the checks see before any content
//!
//! The gateway's checks are asked about each recipient where it is named,
//! with the sender, so that a deployment can turn down an unknown recipient,
//! or a client that has not said who it is, before any content is taken.
//! For each RCPT that is in order the carrier has the gateway judge one
//! message, which is not sent on to any application:
//!
//! * it is a query whose name is [`ENVELOPE_NAME`], `smtp.envelope`;
//! * its key is the recipient's mailbox in lower case;
//! * its payload is `{"from":"..","to":[".."],"helo":".."}`, the object of
//!   the command without the blob, with this recipient alone in `to`;
//! * it carries the session's credential, or none.
//!
//! If no check refuses it, the recipient is taken with `250 2.1.5`. If one
//! does, the recipient is not taken, the ones before it stay, and the reply
//! is `550 5.1.1` for `NotFound`, `530 5.7.0` for `Unauthorized` when the
//! session has no credential, `550 5.7.1` for the other refusals that will
//! not pass, and otherwise what a refused message gets (`452 4.3.1`,
//! `451 4.3.2`, `552 5.3.4`), each followed by the refusal's text. A
//! refused recipient counts as an error. The command for the message is
//! judged again at the end, as every message is.
//!
//! # AUTH
//!
//! AUTH (RFC 4954) is offered on a connection that is encrypted, as
//! [`ConnInfo::is_secure`](zr_gateway::ConnInfo::is_secure) tells, from the
//! start or once STARTTLS has done its work, and on no other. Its mechanisms are PLAIN (RFC 4616), OAUTHBEARER (RFC 7628) and
//! XOAUTH2, the older form of OAUTHBEARER that mail clients still use. The
//! password of PLAIN, or the bearer token of the other two, is the
//! credential of the session: it goes with the request to store each
//! message's content and with the message's command, where the gateway's
//! checks judge it as they judge any credential. The names in the response
//! are not used: who the client is, the checks find from the credential.
//!
//! * AUTH is answered with 235 only once the gateway's checks have let the
//!   credential through. The carrier has the gateway judge a query named
//!   [`AUTH_NAME`], `smtp.auth`, that carries the credential and nothing
//!   else, and that is not sent on to any application. If a check refuses
//!   it, the credential is not kept and the client may try again: the reply
//!   is `454 4.7.0` for a refusal that may pass and `535 5.7.8` for any
//!   other, with nothing of what the check said, and a refused bearer token
//!   gets `{"status":"invalid_token"}` in a 334 first, as one of the wrong
//!   form gets its error. Each counts as one mistake. With no check in
//!   the gateway, every credential is let through. The credential is still
//!   judged with each message, and a message the checks turn down is
//!   answered as any refusal is.
//! * AUTH comes after HELO or EHLO, outside a mail transaction, and once a
//!   session: otherwise it is answered with 503. The credential lasts to the
//!   end of the session, through RSET and another EHLO.
//! * The response may come on the AUTH line, `=` standing for an empty one.
//!   If it does not, the server asks for it with `334 ` and the client may
//!   give up with `*`, which is answered with 501. A response that is not
//!   base64 is answered with `501 5.5.2`, and a mechanism not offered with
//!   504. A PLAIN response that is not a message with a user name and a
//!   password is answered with `535 5.7.8`.
//! * An OAUTHBEARER or XOAUTH2 response that holds no bearer token in the
//!   form of its mechanism is answered with an error in a 334: `{"status":
//!   "invalid_request"}` in base64, as RFC 7628 section 3.2.3 has it. The
//!   client's next line, a lone `^A` or anything else, ends the exchange
//!   with `535 5.7.8`, or with 501 if it is `*` or not base64. Each failed
//!   exchange counts as one mistake.
//! * The GS2 header of OAUTHBEARER must say that the channel is not bound,
//!   with `n` or `y`. An identity to act as, `a=`, is checked and not used.
//!   Of the key-value pairs after it only `auth` is read; it must hold
//!   `Bearer` and a token (RFC 6750 section 2.1). XOAUTH2 is `user=`, a
//!   name that is not used, and the same pairs.
//! * An AUTH line, and a response after a 334, may be up to 12288 bytes
//!   long, counting the CRLF: room for a password or a token of 8 KiB. The
//!   line that answers an error has the same limit. A MAIL line may be 500
//!   bytes longer than other commands, for its AUTH parameter, which is
//!   checked as xtext and not kept: nothing is passed on from here.
//! * Where AUTH is not offered, it is answered with 502, MAIL has no AUTH
//!   parameter, and every message goes with no credential.
//!
//! # STARTTLS
//!
//! STARTTLS (RFC 3207) is offered on a plain connection that can turn into
//! TLS, as
//! [`Connection::can_start_tls`](zr_gateway::Connection::can_start_tls)
//! tells: in the server, one on a plain SMTP listener where the server has
//! a certificate.
//!
//! * STARTTLS takes no parameters: with any it is answered with 501. Inside
//!   a mail transaction it is answered with 503. It may come before EHLO.
//! * It is answered with `220 2.0.0 Ready to start TLS`, and once that has
//!   been written the connection turns into TLS. Nothing the client sent
//!   after STARTTLS in the clear is ever taken as a command, even if it came
//!   with STARTTLS in one packet (CVE-2011-0411): what has arrived is thrown
//!   away, and what comes later is for the TLS handshake.
//! * Once the handshake is over the session starts again, as RFC 3207
//!   section 4.2 has it: the name given with HELO or EHLO and any message
//!   being put together are forgotten, and the client says EHLO again. The
//!   server does not greet it again. EHLO then announces AUTH and not
//!   STARTTLS, and STARTTLS is answered with 503. The commands turned down
//!   before still count towards [`SmtpConfig::max_errors`].
//! * A handshake that fails ends the connection, and so does one that has
//!   not finished [`SmtpConfig::command_timeout`] after the 220. Nothing is
//!   said then, nor when the server shuts down during the handshake: there
//!   is no way left to say it.
//!
//! # How it behaves
//!
//! * The server greets with 220 and takes HELO, EHLO, MAIL, RCPT, DATA,
//!   RSET, NOOP, QUIT and VRFY, and STARTTLS and AUTH where they are
//!   offered. EHLO announces SIZE with the limit, 8BITMIME, PIPELINING,
//!   STARTTLS where it is offered, `AUTH PLAIN OAUTHBEARER XOAUTH2` where
//!   AUTH is offered, and ENHANCEDSTATUSCODES. VRFY is answered with 252, a
//!   command that is not offered (EXPN, HELP, STARTTLS where it never was,
//!   AUTH where the connection is not encrypted, and the obsolete SEND,
//!   SOML, SAML and TURN) with 502, an unknown one with 500, malformed
//!   arguments with 501, an unknown MAIL or RCPT parameter with 555, and a
//!   command out of order with 503.
//! * Every reply but the greeting, the replies to HELO and EHLO, the 354
//!   and the 334 carries an enhanced status code, whether the client said
//!   EHLO or HELO.
//! * HELO or EHLO must come before MAIL, MAIL before RCPT, and at least one
//!   accepted RCPT before DATA. EHLO, HELO and RSET drop a message that is
//!   being put together.
//! * Commands sent in one batch are answered in order. While a reply waits
//!   to be written, and while the gateway has a message, nothing more is
//!   read: what the client sends in the meantime stays in the transport.
//! * A recipient beyond [`SmtpConfig::max_recipients`] is answered with 452
//!   and the ones before it stay.
//! * A MAIL that declares a size over [`SmtpConfig::max_message_size`] is
//!   answered with 552. A message that turns out larger is read to its end
//!   without being kept, and then answered with 552. One that goes more
//!   than [`SmtpConfig::oversize_margin`] past the limit is not read to its
//!   end: it is answered with 552 where it is and the connection is closed.
//! * A client that takes longer than [`SmtpConfig::command_timeout`] is
//!   answered with 421 and the connection is closed. So is one that has had
//!   more than [`SmtpConfig::max_errors`] errors.
//! * A session is bounded. The MAIL after [`SmtpConfig::max_messages`]
//!   messages and the line after [`SmtpConfig::max_commands`] command lines
//!   are answered with 421 and the connection is closed, and so is the
//!   session once it has lasted [`SmtpConfig::max_session_time`], whatever
//!   the client is in the middle of sending. A message the gateway already
//!   has is answered first.
//! * QUIT is answered with 221 and the connection is closed. If the client
//!   goes away without it, a message it was in the middle of is dropped.
//! * When the server shuts down, the client is told with `421 4.3.2` and
//!   the connection is closed. A message the gateway already has is
//!   answered first. A command or a message the client is in the middle of
//!   sending is not taken.
//!
//! # Choices worth knowing
//!
//! * Time is never read. Until the first call to `drive`, `next_timeout`
//!   returns `Some(0)`, which asks the owner to call `drive` at once so the
//!   greeting is sent and the first deadline is set from the time it
//!   passes in.
//! * Only CR followed by LF ends a line, in commands and in mail data. A
//!   command line with a CR or an LF on its own in it is turned down like
//!   one with any other byte that is not printable ASCII. In mail data a CR
//!   or an LF on its own ends nothing, so `LF . LF` does not end a message,
//!   and it is not taken as content either: the message is read to its
//!   end, nothing more of it is kept, and it is answered there with
//!   `554 5.6.0`. So is a message with a line longer than
//!   [`SmtpConfig::max_data_line`], 998 bytes by default, counted after a
//!   dot is taken off its start and without its CRLF. The client is told
//!   at the end of the data, where it listens for a reply, and the session
//!   goes on.
//! * The syntax of commands is taken literally. There is no space on either
//!   side of the colon in `MAIL FROM:` and `RCPT TO:`, a path needs its
//!   angle brackets, and DATA, RSET and QUIT take nothing after the verb,
//!   not even a space. Two things are let through that the grammar does not
//!   have: text after the name in HELO and EHLO, which is ignored, and an
//!   address literal in HELO.
//! * A mailbox is a local part and a domain or an address literal, checked
//!   against the grammar and the length limits of RFC 5321. The only
//!   address literals accepted are IPv4 and `IPv6:` ones. A source route is
//!   checked and dropped. `<>` is accepted as a sender and `<Postmaster>`
//!   as a recipient.
//! * The carrier keeps no recipient table of its own. Each `RCPT` is judged
//!   by the gateway's checks as `smtp.envelope` (see
//!   [What the checks see before any content](#what-the-checks-see-before-any-content));
//!   with no check installed, every well-formed recipient is accepted and the
//!   application decides about the message as a whole.
//! * No `Received:` line is added to the content. The content is stored as
//!   it was sent, so that the same message always has the same blob, and
//!   so the same idempotency key when it is sent again; the envelope
//!   travels in the command instead. The carrier never reads the clock, so
//!   it has no date to write in such a line. The application, which has
//!   the envelope and the time, can add one when it delivers the message.
//! * The size limit counts the content after dot-stuffing is undone,
//!   including the CRLF that ends each line. A message over it is answered
//!   as too large, whatever else is wrong with its lines.
//! * The command for a message is marked as early data if any of the
//!   message, from MAIL to the end of its content, was read while the
//!   connection was still in early data.
//! * The command timeout counts from the reply to the previous command.
//!   Part of a command buys no more time. Mail data moves the deadline on
//!   only by the time it is worth at [`SmtpConfig::min_rate`], and never
//!   past one command timeout from when it came, so a whole message is
//!   under a deadline: a client that sends a byte now and then is timed out
//!   about as soon as one that sends nothing. The timeout does not run
//!   while the gateway has a message.
//! * A recipient over the limit and a MAIL that declares too large a size
//!   do not count as errors. A recipient the checks refuse does, and so
//!   does a credential they refuse. A message that is not accepted at the end of
//!   its data does, whatever the reason: too large, a CR or LF on its own
//!   or a line too long, refused by a check or for want of room, or
//!   rejected by the application. The client is told
//!   what became of the message, and if that was one error too many, a 421
//!   follows the reply. The count of errors runs for the whole session: an
//!   accepted message does not start it again.
//! * A clean end (after QUIT, a timeout, too many errors, a shutdown, or
//!   the client finishing its side) writes what is queued and then calls
//!   `finish` on the stream. A client that does not take a reply for
//!   [`SmtpConfig::write_timeout`] is dropped: the connection is closed
//!   with a non-zero code and a short reason, as it is when the transport
//!   fails. What it takes of a reply buys time at the same minimum rate as
//!   mail data does, in every phase.
//! * On a transport with many streams the carrier uses the first stream the
//!   client opens, greets on it once it is open, and turns the others away.
//!   Until that stream is open there is nothing to tell the client of a
//!   shutdown on, and `shutdown` leaves the closing to the owner.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod address;
mod auth;
mod carrier;
mod command;
mod config;
mod data;
mod envelope;
mod line;
mod reply;

pub use carrier::SmtpCarrier;
pub use config::SmtpConfig;
pub use envelope::{AUTH_NAME, COMMAND_NAME, ENVELOPE_NAME, idem_input};
