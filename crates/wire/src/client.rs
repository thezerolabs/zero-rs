//! The client side of the native protocol, with no I/O.
//!
//! [`ClientCodec`] writes the preface and request frames into an output
//! buffer and turns the bytes a server sends into [`ClientEvent`] values.
//! Whoever owns the connection moves the bytes: it sends what
//! [`ClientCodec::output`] holds and feeds what it reads to
//! [`ClientCodec::receive`].

use std::fmt;

use bytes::Bytes;
use zr_core::{BlobRef, PartitionId, Place, RefusalCode};
use zr_gateway::{After, Kind, Message, Outbound, Reply, RequestId};

use crate::PREFACE;
use crate::frame::{
    self, Attached, ClientHello, Direction, Frame, FrameDecoder, FrameError, FrameLimits,
    OutboundBatch, ServerHello,
};

/// How much room the output buffer keeps once it has been emptied.
const KEEP_OUTPUT: usize = 64 * 1024;

/// The largest `MESSAGE` frame a server of zero-rs 0.2 takes with its
/// default settings. A `STORE_BLOB` it takes is no longer than
/// [`frame::LEGACY_MAX_OUTBOUND`], the same as its largest `OUTBOUND`.
const VERSION_1_MAX_FRAME: usize = (1 << 20) + 64;

/// The limits of `config` as far as a server of version 1 takes them. It
/// announces none and ends the connection on a frame over its limits, so
/// requests are held to what zero-rs 0.2 took unless set lower.
fn version_1_limits(config: FrameLimits) -> FrameLimits {
    FrameLimits {
        max_frame: config.max_frame.min(VERSION_1_MAX_FRAME),
        max_blob_frame: config.max_blob_frame.min(frame::LEGACY_MAX_OUTBOUND),
        ..config
    }
}

/// Limits for the client side of a connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientConfig {
    /// The largest frames the server accepts, which this side also takes as
    /// the largest it accepts from the server. They should be the server's
    /// own settings: a request over the server's limit is refused, or, if
    /// it is far over, ends the connection. Once a server's hello has
    /// announced its own limits, requests are held to the lower of the two.
    pub limits: FrameLimits,
    /// How many bytes may wait in the output buffer. Once that many are
    /// waiting, further requests are refused with
    /// [`ClientError::OutputFull`] until some have been sent. A request is
    /// taken whole or not at all, so the buffer can hold this much and one
    /// frame more. Never taken to be less than 1.
    pub max_output: usize,
}

impl Default for ClientConfig {
    /// The default frame limits and 1 MiB of output.
    fn default() -> ClientConfig {
        ClientConfig {
            limits: FrameLimits::default(),
            max_output: 1024 * 1024,
        }
    }
}

/// Something a server sent, as a client sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientEvent {
    /// A reply to a request, or a push for a subscription.
    Outbound(Outbound),
    /// The answer to a ping, with the ping's body.
    Pong(Bytes),
    /// The server is closing the connection. Nothing follows this.
    GoAway {
        /// Why, in the terms of a refusal.
        code: RefusalCode,
        /// Text for a person.
        detail: String,
    },
}

impl ClientEvent {
    /// Decodes a frame that travelled from a server to a client.
    ///
    /// An `OUTBOUND_BATCH` holds many events, and is an error here:
    /// [`OutboundBatch`] reads one, and [`ClientCodec::receive`] returns its
    /// events one at a time. So is a [`HELLO`](frame::HELLO), which
    /// [`ServerHello`] reads, an [`ATTACHED`](frame::ATTACHED), which
    /// [`Attached`] reads, and a frame of a type that may be skipped.
    ///
    /// A reply of a tag this version does not know is read as a refusal with
    /// the code `Unknown` for its request: what became of the request is
    /// not known.
    pub fn parse(frame: Frame) -> Result<ClientEvent, FrameError> {
        match frame.kind {
            frame::OUTBOUND_BATCH => Err(FrameError::bad_body(
                "OUTBOUND_BATCH",
                "a batch carries many events: read it with OutboundBatch",
            )),
            frame::HELLO => Err(FrameError::bad_body(
                "HELLO",
                "a hello is no event: read it with ServerHello",
            )),
            frame::ATTACHED => Err(FrameError::bad_body(
                "ATTACHED",
                "an attached answer is no event: read it with Attached::parse",
            )),
            frame::OUTBOUND => {
                frame::read_outbound(&frame.body, "OUTBOUND").map(ClientEvent::Outbound)
            }
            frame::PONG => {
                if frame.body.len() > frame::MAX_PING {
                    return Err(FrameError::bad_body(
                        "PONG",
                        format!(
                            "body is {} bytes, over {}",
                            frame.body.len(),
                            frame::MAX_PING
                        ),
                    ));
                }
                Ok(ClientEvent::Pong(frame.body))
            }
            frame::GOAWAY => {
                let Some((&code, detail)) = frame.body.split_first() else {
                    return Err(FrameError::bad_body("GOAWAY", "no refusal code"));
                };
                // A code this version does not know is taken as `Unknown`
                // (D303); only 0 is not a code.
                let Some(code) = RefusalCode::from_wire(code) else {
                    return Err(FrameError::bad_body(
                        "GOAWAY",
                        format!("unknown refusal code {code}"),
                    ));
                };
                if detail.len() > frame::MAX_GOAWAY_DETAIL {
                    return Err(FrameError::bad_body(
                        "GOAWAY",
                        format!(
                            "detail is {} bytes, over {}",
                            detail.len(),
                            frame::MAX_GOAWAY_DETAIL
                        ),
                    ));
                }
                let Ok(detail) = std::str::from_utf8(detail) else {
                    return Err(FrameError::bad_body("GOAWAY", "detail is not UTF-8"));
                };
                Ok(ClientEvent::GoAway {
                    code,
                    detail: detail.to_owned(),
                })
            }
            kind => Err(FrameError::UnknownType(kind)),
        }
    }
}

/// Why the client side could not do what was asked, or why the connection
/// is over.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClientError {
    /// The request does not fit a frame the server accepts. Nothing was
    /// queued and the connection is as it was.
    Request(FrameError),
    /// The output buffer holds as much as it may. Nothing was queued. Send
    /// what is waiting, then try again.
    OutputFull {
        /// How many bytes are waiting to be sent.
        queued: usize,
        /// The most that may wait.
        max: usize,
    },
    /// What the server sent is not the protocol. The connection cannot be
    /// used any further.
    Protocol(FrameError),
    /// The server said it is closing the connection, and why.
    GoneAway {
        /// Why, in the terms of a refusal.
        code: RefusalCode,
        /// Text for a person.
        detail: String,
    },
    /// The server's stream ended inside a frame.
    Truncated,
    /// The server ended the connection without saying why.
    Closed,
    /// A request was sent and no answer to it can come: the connection
    /// was lost, or the server went silent, while the request was in
    /// flight. The server may or may not have carried it out. The codec
    /// never returns this; a client that keeps the connection does.
    OutcomeUnknown {
        /// The request, when the error is about that one alone and the
        /// client goes on, on a connection made again. `None` when the
        /// connection is over with every request in flight on it.
        request: Option<RequestId>,
        /// What happened, for a person.
        why: String,
    },
}

impl ClientError {
    /// Whether the connection is over. If not, the error is about one
    /// request and the client can go on.
    pub fn is_fatal(&self) -> bool {
        !matches!(
            self,
            ClientError::Request(_)
                | ClientError::OutputFull { .. }
                | ClientError::OutcomeUnknown {
                    request: Some(_),
                    ..
                }
        )
    }
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientError::Request(error) => write!(f, "the request cannot be sent: {error}"),
            ClientError::OutputFull { queued, max } => write!(
                f,
                "{queued} bytes are waiting to be sent and the most allowed is {max}"
            ),
            ClientError::Protocol(error) => write!(f, "the server broke the protocol: {error}"),
            ClientError::GoneAway { code, detail } if detail.is_empty() => {
                write!(f, "the server closed the connection: {code:?}")
            }
            ClientError::GoneAway { code, detail } => {
                write!(f, "the server closed the connection: {code:?}: {detail}")
            }
            ClientError::Truncated => f.write_str("the connection ended inside a frame"),
            ClientError::Closed => f.write_str("the server closed the connection"),
            ClientError::OutcomeUnknown {
                request: Some(request),
                why,
            } => write!(
                f,
                "whether the server carried out request {request} is unknown: {why}"
            ),
            ClientError::OutcomeUnknown { request: None, why } => write!(
                f,
                "whether the server carried out the requests in flight is unknown: {why}"
            ),
        }
    }
}

impl std::error::Error for ClientError {}

/// The client side of the native protocol on one connection.
///
/// Requests go in as messages and come out as bytes to send; the server's
/// bytes go in and come out as events. The codec does no I/O and holds a
/// bounded amount: at most [`ClientConfig::max_output`] bytes of output and
/// one frame more, and at most one unfinished frame of input.
///
/// Once the connection is over, because the server said so, broke the
/// protocol or ended the stream, no more requests are taken: every attempt
/// returns the error that ended it.
///
/// # The hello
///
/// [`hello`](Self::hello) sends the client's hello, before anything else.
/// The server's answer is taken by [`receive`](Self::receive) and returns no
/// event: a server's hello gives the version the connection speaks, the
/// capabilities in use and the server's limits, which requests are held to
/// from then on; a server of version 1 echoes the hello as a pong, and the
/// connection speaks version 1. A codec that sends no hello speaks version 1
/// and behaves as it did before there was one.
#[derive(Debug)]
pub struct ClientCodec {
    /// The limits of the configuration: what this side takes.
    config_limits: FrameLimits,
    /// What this side takes from the server: the limits of the
    /// configuration, and room for the wrapper of a reply where this side
    /// asks for [`CAP_PROMISE`](frame::CAP_PROMISE).
    takes: FrameLimits,
    /// The capabilities the caller asked for, of those this side names
    /// only when asked: [`CAP_PROMISE`](frame::CAP_PROMISE).
    asked: u32,
    /// The limits requests are held to: those of the configuration, and
    /// the server's once it has announced them.
    limits: FrameLimits,
    max_output: usize,
    decoder: FrameDecoder,
    /// Output that has not been sent yet, from `sent` on.
    out: Vec<u8>,
    sent: usize,
    /// Nothing but the preface has been queued, so a hello may still be.
    fresh: bool,
    /// At least one request (message, batch, or blob) has been queued.
    sent_request: bool,
    hello: Hello,
    /// State of the connection's optional partition attach handshake.
    attach: AttachState,
    /// The version the connection speaks.
    version: u8,
    /// The capabilities both sides named.
    capabilities: u32,
    next_request: RequestId,
    credential: Bytes,
    /// What is left of the last `OUTBOUND_BATCH` the server sent.
    pending: Option<OutboundBatch>,
    /// Why the connection is over, once it is.
    over: Option<ClientError>,
}

/// Where the codec's hello stands.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Hello {
    /// None was sent.
    Unsent,
    /// One was sent, with this body, and has not been answered.
    Sent([u8; frame::CLIENT_HELLO_LEN]),
    /// The server answered: with its hello, or with an echo.
    Answered(Option<ServerHello>),
}

/// Where the codec's optional `ATTACH` / `ATTACHED` exchange stands.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum AttachState {
    /// No `ATTACH` was sent.
    None,
    /// `ATTACH` was queued for this partition and awaits `ATTACHED`.
    Sent(PartitionId),
    /// The server answered with this `ATTACHED` body (accepted or refused).
    Answered(Attached),
}

impl ClientCodec {
    /// The client side of a new connection. The preface is already in the
    /// output buffer, ahead of anything else.
    pub fn new(config: ClientConfig) -> ClientCodec {
        ClientCodec::asking(config, 0)
    }

    /// The client side of a new connection, as [`new`](Self::new) makes
    /// it, that also names in its hello those of `capabilities` that a
    /// client names only when asked: [`CAP_PROMISE`](frame::CAP_PROMISE) and
    /// [`CAP_AFFINE`](frame::CAP_AFFINE). Other bits are ignored.
    ///
    /// Where both sides name [`CAP_AFFINE`](frame::CAP_AFFINE), the client may
    /// call [`attach`](Self::attach) once before its first request to hand the
    /// connection to one partition's thread.
    ///
    /// Where both sides name [`CAP_PROMISE`](frame::CAP_PROMISE), a message is
    /// sent with its promise and the incarnation of its "after", and a reply
    /// that names a position arrives with the incarnation of its partition's
    /// log and its durable point ([`Outbound::promise`] says which promise it
    /// reached). A message queued before the server has answered the hello
    /// goes without them, as one to a server that may not read them. Where
    /// the server names the capability, such a command takes its
    /// partition's own promise, which its reply names, and such a read
    /// reads at the durable point in the current incarnation.
    pub fn asking(config: ClientConfig, capabilities: u32) -> ClientCodec {
        let asked = capabilities & (frame::CAP_PROMISE | frame::CAP_AFFINE);
        let takes = match asked & frame::CAP_PROMISE {
            0 => config.limits,
            _ => FrameLimits {
                max_frame: config
                    .limits
                    .max_frame
                    .saturating_add(frame::PROMISED_EXTRA),
                max_blob_frame: config
                    .limits
                    .max_blob_frame
                    .saturating_add(frame::PROMISED_EXTRA),
                ..config.limits
            },
        };
        ClientCodec {
            config_limits: config.limits,
            takes,
            asked,
            limits: config.limits,
            max_output: config.max_output.max(1),
            decoder: FrameDecoder::new(Direction::ToClient, takes).with_attach(false),
            out: PREFACE.to_vec(),
            sent: 0,
            fresh: true,
            sent_request: false,
            hello: Hello::Unsent,
            attach: AttachState::None,
            version: 1,
            capabilities: 0,
            next_request: 1,
            credential: Bytes::new(),
            pending: None,
            over: None,
        }
    }

    /// The version of the protocol the connection speaks: the lower of
    /// [`VERSION`](crate::VERSION) and the server's once the server has answered the
    /// hello, and 1 before that or with no hello.
    pub fn version(&self) -> u8 {
        self.version
    }

    /// The capabilities in use on the connection: those both sides named.
    pub fn capabilities(&self) -> u32 {
        self.capabilities
    }

    /// Whether a hello was sent and the server has not answered it yet.
    pub fn awaiting_hello(&self) -> bool {
        matches!(self.hello, Hello::Sent(_))
    }

    /// The server's hello, once it has answered the client's with one.
    pub fn server_hello(&self) -> Option<&ServerHello> {
        match &self.hello {
            Hello::Answered(hello) => hello.as_ref(),
            _ => None,
        }
    }

    /// The limits requests are held to: those of the configuration, and,
    /// once the server has announced its own, the lower of the two. A
    /// server of version 1, which announces none, is sent no `MESSAGE`
    /// longer than 1 MiB and 64 bytes and no `STORE_BLOB` longer than
    /// [`frame::LEGACY_MAX_OUTBOUND`], what zero-rs 0.2 took by default, and
    /// so are the requests queued after the hello and before its answer,
    /// while the server's version is not known.
    pub fn limits(&self) -> &FrameLimits {
        &self.limits
    }

    /// Whether a `MESSAGE_BATCH` may be sent: the server named batches, or
    /// no hello was sent, in which case the caller knows the server.
    fn sends_batches(&self) -> bool {
        match self.hello {
            Hello::Unsent => true,
            Hello::Sent(_) => false,
            Hello::Answered(_) => self.capabilities & frame::CAP_BATCHES != 0,
        }
    }

    /// The capabilities this side names: it reads `NotLeader` (TLV field
    /// block), `Moved`, marks, and the replies `Withheld` and `ReplyErased`,
    /// takes the batches a server gathers if its limits allow them, and names
    /// what its caller asked for.
    fn own_capabilities(&self) -> u32 {
        let limits = &self.config_limits;
        let batches = limits.max_batch_frame >= frame::CAP_BATCHES_BYTES
            && limits.max_batch.min(frame::MAX_BATCH) >= frame::CAP_BATCHES_ENTRIES;
        frame::CAP_NOT_LEADER
            | frame::CAP_MARKS
            | frame::CAP_WITHHELD
            | frame::CAP_MOVED
            | frame::CAP_REPLY_ERASED
            | self.asked
            | if batches { frame::CAP_BATCHES } else { 0 }
    }

    /// Whether [`CAP_MARKS`](frame::CAP_MARKS) is in use on this connection:
    /// true only after a hello was answered naming it.
    pub fn reads_marks(&self) -> bool {
        self.capabilities & frame::CAP_MARKS != 0
    }

    /// Whether [`CAP_MOVED`](frame::CAP_MOVED) is in use on this connection:
    /// true only after a hello was answered naming it.
    pub fn reads_moved(&self) -> bool {
        self.capabilities & frame::CAP_MOVED != 0
    }

    /// Whether [`CAP_REPLY_ERASED`](frame::CAP_REPLY_ERASED) is in use on this
    /// connection: true only after a hello was answered naming it.
    pub fn reads_reply_erased(&self) -> bool {
        self.capabilities & frame::CAP_REPLY_ERASED != 0
    }

    /// Whether [`CAP_AFFINE`](frame::CAP_AFFINE) is in use on this connection:
    /// true only after a hello requested it and the server named it too.
    pub fn reads_affine(&self) -> bool {
        self.capabilities & frame::CAP_AFFINE != 0
    }

    /// Whether an `ATTACH` frame was sent and `ATTACHED` has not arrived yet.
    pub fn awaiting_attach(&self) -> bool {
        matches!(self.attach, AttachState::Sent(_))
    }

    /// The server's `ATTACHED` answer, once received (accepted or refused).
    pub fn attached(&self) -> Option<&Attached> {
        match &self.attach {
            AttachState::Answered(attached) => Some(attached),
            _ => None,
        }
    }

    /// The partition this connection is attached to, if `ATTACH` succeeded.
    pub fn attached_partition(&self) -> Option<PartitionId> {
        self.attached().filter(|a| a.is_ok()).map(|a| a.partition)
    }

    /// Rewrites an explicit subscribe [`Mark`](zr_core::Mark) to its
    /// compatible whole-record position (`P - 1` for an index, `P` for whole,
    /// no run) when [`CAP_MARKS`](frame::CAP_MARKS) is not in use.
    fn fit_marks(&self, message: &mut Message) {
        if !self.reads_marks()
            && let Some(After::Mark(mark)) = &message.after
        {
            message.after = Some(After::Position(mark.compatible_position()));
        }
    }

    /// Whether [`CAP_PROMISE`](frame::CAP_PROMISE) is in use, so that a
    /// message is sent with its promise and the incarnation of its "after".
    fn promises(&self) -> bool {
        self.capabilities & frame::CAP_PROMISE != 0
    }

    /// Takes the server's answer to the hello: its own, or `None` for the
    /// echo of a server of version 1.
    fn answered(&mut self, hello: Option<ServerHello>) {
        let lower = |ours: usize, theirs: Option<u64>| {
            theirs.map_or(ours, |n| ours.min(usize::try_from(n).unwrap_or(usize::MAX)))
        };
        let config = self.config_limits;
        match &hello {
            Some(server) => {
                self.version = server.version.min(crate::VERSION);
                self.capabilities = server.capabilities & self.own_capabilities();
                self.decoder
                    .set_allow_attach(self.capabilities & frame::CAP_AFFINE != 0);
                self.limits = FrameLimits {
                    max_frame: lower(config.max_frame, server.max_frame),
                    max_blob_frame: lower(config.max_blob_frame, server.max_blob_frame),
                    max_batch_frame: lower(config.max_batch_frame, server.max_batch_frame),
                    max_batch: lower(config.max_batch, server.max_batch),
                };
            }
            None => self.limits = version_1_limits(config),
        }
        self.hello = Hello::Answered(hello);
    }

    /// Applies the server's `ATTACHED` response, tightening outbound request
    /// limits when accepted (leaving inbound `takes` limits unchanged so large
    /// replies still arrive).
    fn on_attached(&mut self, attached: Attached) {
        if attached.is_ok() {
            let lower = |ours: usize, theirs: Option<u64>| {
                theirs.map_or(ours, |n| ours.min(usize::try_from(n).unwrap_or(usize::MAX)))
            };
            self.limits = FrameLimits {
                max_frame: lower(self.limits.max_frame, attached.max_frame),
                max_blob_frame: lower(self.limits.max_blob_frame, attached.max_blob_frame),
                max_batch_frame: lower(self.limits.max_batch_frame, attached.max_batch_frame),
                max_batch: lower(self.limits.max_batch, attached.max_batch),
            };
        }
        self.attach = AttachState::Answered(attached);
    }

    /// Sets the credential that every message from now on carries, unless
    /// the message brings its own, and that every blob request carries. An
    /// empty credential stamps nothing.
    pub fn set_credential(&mut self, credential: impl Into<Bytes>) {
        self.credential = credential.into();
    }

    /// Queues a message and returns its request id.
    ///
    /// The codec chooses the id, whatever the message came with. The one
    /// exception is an unsubscribe: it names the subscription it ends by
    /// that subscription's request id, so its id is kept.
    pub fn request(&mut self, mut message: Message) -> Result<RequestId, ClientError> {
        self.ready()?;
        let named = message.kind == Kind::Unsubscribe;
        if !named {
            message.request = self.next_request;
        }
        if message.credential.is_empty() {
            message.credential = self.credential.clone();
        }
        self.fit_marks(&mut message);
        let promises = self.promises();
        frame::put_message_as(&mut self.out, &message, self.limits.max_frame, promises)
            .map_err(ClientError::Request)?;
        self.fresh = false;
        self.sent_request = true;
        if !named {
            self.next_request = self.next_request.wrapping_add(1);
        }
        Ok(message.request)
    }

    /// Queues a message under the request id it carries, which
    /// [`request`](Self::request) would have replaced, and returns that id.
    /// The credential is stamped as `request` stamps it.
    ///
    /// It is for a request sent again on a new connection under the id it
    /// had on the one before. Keeping the ids of requests in flight apart
    /// is the caller's affair: [`set_next_request`](Self::set_next_request)
    /// keeps the codec's own ids clear of them.
    pub fn request_with_id(&mut self, mut message: Message) -> Result<RequestId, ClientError> {
        self.ready()?;
        if message.credential.is_empty() {
            message.credential = self.credential.clone();
        }
        self.fit_marks(&mut message);
        let promises = self.promises();
        frame::put_message_as(&mut self.out, &message, self.limits.max_frame, promises)
            .map_err(ClientError::Request)?;
        self.fresh = false;
        self.sent_request = true;
        Ok(message.request)
    }

    /// The request id the next request will be given.
    pub fn next_request(&self) -> RequestId {
        self.next_request
    }

    /// Sets the request id the next request will be given. The ids after
    /// it follow on from it. A client that carries its requests over to a
    /// new connection has the new codec go on from where the old one was.
    pub fn set_next_request(&mut self, request: RequestId) {
        self.next_request = request;
    }

    /// Queues messages to go together in one `MESSAGE_BATCH` frame, and
    /// gives each, in place, the request id it is sent with.
    ///
    /// The ids are chosen as [`request`](Self::request) chooses them, in
    /// order, and an unsubscribe keeps its own. The credential set with
    /// [`set_credential`](Self::set_credential) goes once with the batch,
    /// for every message that brings none of its own.
    ///
    /// The server answers each message on its own, as it would have
    /// answered it alone. Once it has had a batch it may gather its answers
    /// into `OUTBOUND_BATCH` frames, which [`receive`](Self::receive) takes
    /// apart.
    ///
    /// The batch is taken whole or not at all. If it holds no messages, more
    /// than the limits allow, a message too large for a `MESSAGE` frame, or
    /// more than a batch frame holds, nothing is queued and no request id is
    /// used up, though the messages may have been given ids.
    ///
    /// A server that does not take batches is sent the messages one frame
    /// each, in order: one that answered the hello without naming
    /// [`CAP_BATCHES`](frame::CAP_BATCHES), or any while the hello waits for
    /// its answer. A codec that sent no hello sends a batch.
    pub fn request_batch(&mut self, messages: &mut [Message]) -> Result<(), ClientError> {
        self.ready()?;
        let mut next = self.next_request;
        for message in messages.iter_mut() {
            if message.kind != Kind::Unsubscribe {
                message.request = next;
                next = next.wrapping_add(1);
            }
        }
        let promises = self.promises();
        let downgrade = !self.reads_marks()
            && messages
                .iter()
                .any(|m| m.after.as_ref().is_some_and(After::is_mark));
        let fitted: Vec<Message>;
        let to_send: &[Message] = if downgrade {
            fitted = messages
                .iter()
                .map(|m| {
                    let mut copy = m.clone();
                    self.fit_marks(&mut copy);
                    copy
                })
                .collect();
            &fitted
        } else {
            messages
        };
        if self.sends_batches() {
            frame::put_message_batch_as(
                &mut self.out,
                &self.credential,
                to_send,
                &self.limits,
                promises,
            )
            .map_err(ClientError::Request)?;
        } else {
            frame::batch_count("MESSAGE_BATCH", to_send.len(), &self.limits)
                .map_err(ClientError::Request)?;
            let start = self.out.len();
            for message in to_send.iter() {
                let stamped;
                let message = if message.credential.is_empty() && !self.credential.is_empty() {
                    stamped = message.clone().with_credential(self.credential.clone());
                    &stamped
                } else {
                    message
                };
                if let Err(error) =
                    frame::put_message_as(&mut self.out, message, self.limits.max_frame, promises)
                {
                    self.out.truncate(start);
                    return Err(ClientError::Request(error));
                }
            }
        }
        self.fresh = false;
        self.sent_request = true;
        self.next_request = next;
        Ok(())
    }

    /// Queues a blob to be stored and returns the request id. The outcome
    /// arrives as `Reply::BlobStored` or a refusal.
    pub fn store_blob(&mut self, data: &[u8]) -> Result<RequestId, ClientError> {
        self.ready()?;
        let request = self.next_request;
        frame::put_store_blob(
            &mut self.out,
            request,
            &self.credential,
            data,
            self.limits.max_blob_frame,
        )
        .map_err(ClientError::Request)?;
        self.fresh = false;
        self.sent_request = true;
        self.next_request = self.next_request.wrapping_add(1);
        Ok(request)
    }

    /// Queues a request for a stored blob and returns the request id. The
    /// outcome arrives as `Reply::Blob` or a refusal.
    pub fn load_blob(&mut self, blob: &BlobRef) -> Result<RequestId, ClientError> {
        self.ready()?;
        if self.attached_partition().is_some() && self.limits.max_blob_frame == 0 {
            return Err(ClientError::Request(FrameError::bad_body(
                "LOAD_BLOB",
                "blob frames are not allowed on an attached connection",
            )));
        }
        let request = self.next_request;
        frame::put_load_blob(&mut self.out, request, &self.credential, blob)
            .map_err(ClientError::Request)?;
        self.fresh = false;
        self.sent_request = true;
        self.next_request = self.next_request.wrapping_add(1);
        Ok(request)
    }

    /// Queues an [`ATTACH`](frame::ATTACH) frame requesting that the server
    /// hand this connection to `partition`'s serving thread.
    ///
    /// Valid only once per connection, after the hello negotiated
    /// [`CAP_AFFINE`](frame::CAP_AFFINE) and before the first request. While
    /// awaiting the server's [`ATTACHED`](frame::ATTACHED) answer
    /// ([`awaiting_attach`](Self::awaiting_attach)), no other frame may be
    /// queued. The answer is consumed by [`receive`](Self::receive) and made
    /// available through [`attached`](Self::attached) without emitting a
    /// [`ClientEvent`].
    pub fn attach(&mut self, partition: PartitionId) -> Result<(), ClientError> {
        self.ready()?;
        if !self.reads_affine() {
            return Err(ClientError::Request(FrameError::bad_body(
                "ATTACH",
                "the partition-affine capability was not negotiated",
            )));
        }
        if self.sent_request {
            return Err(ClientError::Request(FrameError::bad_body(
                "ATTACH",
                "attach must precede the first request",
            )));
        }
        if !matches!(self.attach, AttachState::None) {
            return Err(ClientError::Request(FrameError::bad_body(
                "ATTACH",
                "attach may be sent only once per connection",
            )));
        }
        frame::put_attach(&mut self.out, partition).map_err(ClientError::Request)?;
        self.fresh = false;
        self.attach = AttachState::Sent(partition);
        Ok(())
    }

    /// Queues a ping. The server answers with a pong that carries the same
    /// body, which may be at most [`MAX_PING`](frame::MAX_PING) bytes.
    pub fn ping(&mut self, body: &[u8]) -> Result<(), ClientError> {
        self.ready()?;
        frame::put_ping(&mut self.out, body).map_err(ClientError::Request)?;
        self.fresh = false;
        Ok(())
    }

    /// Queues the client's hello ([`ClientHello`]): this crate's version,
    /// its capabilities and the largest frame this side takes. It goes
    /// first, right after the preface, so it is refused once anything else
    /// has been queued.
    ///
    /// The server's answer is taken by [`receive`](Self::receive), which
    /// returns no event for it. Until it comes,
    /// [`awaiting_hello`](Self::awaiting_hello) is true, a batch is sent as
    /// separate messages and requests are held to the limits a server of
    /// version 1 takes (see [`limits`](Self::limits)): the server may be
    /// one.
    pub fn hello(&mut self) -> Result<(), ClientError> {
        self.ready()?;
        if !self.fresh {
            return Err(ClientError::Request(FrameError::bad_body(
                "PING",
                "a hello goes first, right after the preface",
            )));
        }
        let max_frame = self.takes.max_outbound().min(u32::MAX as usize) as u32;
        let body = ClientHello {
            version: crate::VERSION,
            capabilities: self.own_capabilities(),
            max_frame,
        }
        .encode();
        frame::put_ping(&mut self.out, &body).map_err(ClientError::Request)?;
        self.fresh = false;
        self.hello = Hello::Sent(body);
        self.limits = version_1_limits(self.config_limits);
        Ok(())
    }

    /// The bytes waiting to be sent, oldest first.
    pub fn output(&self) -> &[u8] {
        &self.out[self.sent..]
    }

    /// Records that the first `n` bytes of [`output`](Self::output) have
    /// been sent.
    pub fn advance(&mut self, n: usize) {
        self.sent = (self.sent + n).min(self.out.len());
        if self.sent == self.out.len() {
            self.out.clear();
            self.out.shrink_to(KEEP_OUTPUT);
            self.sent = 0;
        } else if self.sent >= self.out.len() - self.sent {
            // What was sent is at least as much as what is left, so moving
            // the rest to the front costs no more than sending did.
            self.out.drain(..self.sent);
            self.sent = 0;
        }
    }

    /// Whether the output buffer holds as much as it may, so that the next
    /// request would be refused.
    pub fn output_is_full(&self) -> bool {
        self.out.len() - self.sent >= self.max_output
    }

    /// Takes server bytes from the front of `input` and returns the next
    /// event, if they complete one.
    ///
    /// When an event is returned, `input` is left just past its frame, so
    /// call again to get the events behind it. When `None` is returned, all
    /// of `input` has been taken and more bytes are needed.
    ///
    /// An `OUTBOUND_BATCH` is returned one reply or push at a time, in
    /// order. While some of one are left ([`pending`](Self::pending)), a
    /// call returns the next of them and takes nothing from `input`, even
    /// after the stream has ended.
    ///
    /// A `GoAway` event ends the connection. It is returned once; after it
    /// nothing more is decoded, and later calls take their input, drop it
    /// and return `None`. After any other end, every call returns the error
    /// that ended the connection.
    ///
    /// The server's answer to the hello is taken and returns no event, and
    /// so is a frame of a type that may be skipped: the call goes on to the
    /// frames behind it.
    pub fn receive(&mut self, input: &mut &[u8]) -> Result<Option<ClientEvent>, ClientError> {
        let event = loop {
            if let Some(event) = self.next_pending() {
                break event;
            }
            match &self.over {
                Some(ClientError::GoneAway { .. }) => {
                    *input = &[];
                    return Ok(None);
                }
                Some(error) => return Err(error.clone()),
                None => {}
            }
            match self.decoder.decode(input) {
                Ok(Some(frame)) if frame.kind == frame::OUTBOUND_BATCH => {
                    match OutboundBatch::parse(frame, &self.takes) {
                        Ok(batch) => {
                            self.pending = Some(batch);
                            break self.next_pending().unwrap_or_else(|| {
                                Err(FrameError::bad_body("OUTBOUND_BATCH", "it carries nothing"))
                            });
                        }
                        Err(error) => break Err(error),
                    }
                }
                // Of a type this version does not know, and may skip.
                Ok(Some(frame)) if frame::is_skippable(frame.kind) => {}
                Ok(Some(frame)) if frame.kind == frame::HELLO => {
                    if !self.awaiting_hello() {
                        break Err(FrameError::bad_body(
                            "HELLO",
                            "the server sent a hello that answers none",
                        ));
                    }
                    match ServerHello::parse(&frame.body) {
                        Ok(hello) => self.answered(Some(hello)),
                        Err(error) => break Err(error),
                    }
                }
                Ok(Some(frame)) if frame.kind == frame::ATTACHED => {
                    let AttachState::Sent(expected) = self.attach else {
                        break Err(FrameError::bad_body(
                            "ATTACHED",
                            "the server sent an attached answer that answers no attach",
                        ));
                    };
                    match Attached::parse(&frame.body) {
                        Ok(attached) if attached.partition != expected => {
                            break Err(FrameError::bad_body(
                                "ATTACHED",
                                format!(
                                    "attached answer names partition {}, expected {expected}",
                                    attached.partition
                                ),
                            ));
                        }
                        Ok(attached) => self.on_attached(attached),
                        Err(error) => break Err(error),
                    }
                }
                // A server of version 1 echoes the hello as it echoes any
                // ping.
                Ok(Some(frame))
                    if frame.kind == frame::PONG
                        && matches!(self.hello, Hello::Sent(body) if frame.body[..] == body[..]) =>
                {
                    self.answered(None);
                }
                Ok(Some(frame)) => break ClientEvent::parse(frame),
                Ok(None) => return Ok(None),
                Err(error) => break Err(error),
            }
        };
        match event {
            Ok(mut event) => {
                if self.reads_marks()
                    && let ClientEvent::Outbound(Outbound {
                        reply: Reply::Push { place, .. },
                        ..
                    }) = &mut event
                    && place.fact().is_untold()
                {
                    *place = Place::whole(place.position());
                }
                if let ClientEvent::GoAway { code, detail } = &event {
                    self.over = Some(ClientError::GoneAway {
                        code: *code,
                        detail: detail.clone(),
                    });
                }
                Ok(Some(event))
            }
            Err(error) => {
                let error = ClientError::Protocol(error);
                self.pending = None;
                self.over = Some(error.clone());
                Err(error)
            }
        }
    }

    /// How many replies and pushes of an `OUTBOUND_BATCH` have been read and
    /// are still to be returned by [`receive`](Self::receive).
    pub fn pending(&self) -> usize {
        self.pending.as_ref().map_or(0, OutboundBatch::len)
    }

    /// The next event of the batch being taken apart, if there is one.
    fn next_pending(&mut self) -> Option<Result<ClientEvent, FrameError>> {
        let batch = self.pending.as_mut()?;
        let next = batch.next();
        if batch.is_empty() {
            self.pending = None;
        }
        next.map(|outbound| outbound.map(ClientEvent::Outbound))
    }

    /// Tells the codec that the server's stream has ended, and returns what
    /// that means: the error that already ended the connection if there was
    /// one, [`ClientError::Truncated`] if the stream ended inside a frame,
    /// and [`ClientError::Closed`] otherwise.
    pub fn end_of_stream(&mut self) -> ClientError {
        let error = match &self.over {
            Some(error) => return error.clone(),
            None if self.decoder.is_mid_frame() => ClientError::Truncated,
            None => ClientError::Closed,
        };
        self.over = Some(error.clone());
        error
    }

    /// Why the connection is over, if it is.
    pub fn error(&self) -> Option<&ClientError> {
        self.over.as_ref()
    }

    /// Checks that a request may be queued now.
    fn ready(&self) -> Result<(), ClientError> {
        if let Some(error) = &self.over {
            return Err(error.clone());
        }
        if self.awaiting_attach() {
            return Err(ClientError::Request(FrameError::bad_body(
                "ATTACH",
                "wait for ATTACHED before sending another frame",
            )));
        }
        if self.output_is_full() {
            return Err(ClientError::OutputFull {
                queued: self.out.len() - self.sent,
                max: self.max_output,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zr_core::{IdemKey, Lsn, Position, Refusal};
    use zr_gateway::{Reply, codec};

    use crate::frame::{ClientFrame, HEADER_LEN};

    fn small() -> ClientConfig {
        ClientConfig {
            limits: FrameLimits {
                max_frame: 256,
                max_blob_frame: 4096,
                max_batch_frame: 2048,
                max_batch: 8,
            },
            max_output: 512,
        }
    }

    /// Takes everything the codec wants sent.
    fn drain(codec: &mut ClientCodec) -> Vec<u8> {
        let bytes = codec.output().to_vec();
        codec.advance(bytes.len());
        bytes
    }

    /// Decodes what a client sent, the preface first.
    fn server_view(bytes: &[u8]) -> Vec<ClientFrame> {
        assert_eq!(&bytes[..4], b"ZRW1");
        let mut decoder = FrameDecoder::new(Direction::ToServer, small().limits);
        let mut input = &bytes[4..];
        let mut frames = Vec::new();
        while let Some(frame) = decoder.decode(&mut input).unwrap() {
            frames.push(ClientFrame::parse(frame).unwrap());
        }
        assert!(!decoder.is_mid_frame());
        frames
    }

    fn outbound(request: RequestId, reply: Reply) -> Outbound {
        Outbound::new(request, reply)
    }

    fn accepted(body: &'static [u8]) -> Reply {
        Reply::Accepted {
            position: Position {
                partition: 1,
                lsn: Lsn(9),
            },
            body: Bytes::from_static(body),
        }
    }

    /// One of each server frame, as bytes and as the events they decode to.
    fn server_stream() -> (Vec<u8>, Vec<ClientEvent>) {
        let first = outbound(1, accepted(b"done"));
        let second = outbound(
            2,
            Reply::Refused(Refusal::new(RefusalCode::Overloaded, "busy")),
        );
        let mut bytes = Vec::new();
        frame::put_outbound(&mut bytes, &first, 4096).unwrap();
        frame::put_pong(&mut bytes, b"abc").unwrap();
        frame::put_outbound(&mut bytes, &second, 4096).unwrap();
        frame::put_pong(&mut bytes, b"").unwrap();
        frame::put_goaway(&mut bytes, RefusalCode::ShuttingDown, "restart");
        let events = vec![
            ClientEvent::Outbound(first),
            ClientEvent::Pong(Bytes::from_static(b"abc")),
            ClientEvent::Outbound(second),
            ClientEvent::Pong(Bytes::new()),
            ClientEvent::GoAway {
                code: RefusalCode::ShuttingDown,
                detail: "restart".into(),
            },
        ];
        (bytes, events)
    }

    /// Feeds `pieces` to a fresh codec and returns the events and the error
    /// that stopped it, if any.
    fn receive_pieces(pieces: &[&[u8]]) -> (Vec<ClientEvent>, Option<ClientError>, ClientCodec) {
        let mut codec = ClientCodec::new(small());
        let mut events = Vec::new();
        for piece in pieces {
            let mut input = *piece;
            loop {
                match codec.receive(&mut input) {
                    Ok(Some(event)) => events.push(event),
                    Ok(None) => break,
                    Err(error) => return (events, Some(error), codec),
                }
            }
            assert!(input.is_empty(), "`None` must mean all input was taken");
        }
        (events, None, codec)
    }

    #[test]
    fn the_preface_comes_first_and_requests_follow_in_order() {
        let mut codec = ClientCodec::new(small());
        assert_eq!(codec.output(), b"ZRW1");
        let first = codec
            .request(Message::command(77, "open", "acct", "x"))
            .unwrap();
        let second = codec
            .request(Message::query(77, "read", "acct", ""))
            .unwrap();
        let third = codec.store_blob(b"blob").unwrap();
        let blob = BlobRef {
            hash: [3; 32],
            len: 4,
        };
        let fourth = codec.load_blob(&blob).unwrap();
        codec.ping(b"hi").unwrap();
        assert_eq!((first, second, third, fourth), (1, 2, 3, 4));
        let frames = server_view(&drain(&mut codec));
        assert_eq!(
            frames,
            vec![
                ClientFrame::Message(Message::command(1, "open", "acct", "x")),
                ClientFrame::Message(Message::query(2, "read", "acct", "")),
                ClientFrame::StoreBlob {
                    request: 3,
                    credential: Bytes::new(),
                    data: Bytes::from_static(b"blob"),
                },
                ClientFrame::LoadBlob {
                    request: 4,
                    credential: Bytes::new(),
                    blob
                },
                ClientFrame::Ping(Bytes::from_static(b"hi")),
            ]
        );
        assert!(codec.output().is_empty());
    }

    #[test]
    fn blob_requests_carry_the_connection_credential() {
        let mut codec = ClientCodec::new(small());
        codec.output();
        codec.set_credential("token");
        let blob = BlobRef {
            hash: [3; 32],
            len: 4,
        };
        codec.store_blob(b"blob").unwrap();
        codec.load_blob(&blob).unwrap();
        let frames = server_view(&drain(&mut codec));
        assert_eq!(
            frames,
            vec![
                ClientFrame::StoreBlob {
                    request: 1,
                    credential: Bytes::from_static(b"token"),
                    data: Bytes::from_static(b"blob"),
                },
                ClientFrame::LoadBlob {
                    request: 2,
                    credential: Bytes::from_static(b"token"),
                    blob
                },
            ]
        );
    }

    #[test]
    fn an_unsubscribe_keeps_the_id_of_its_subscription() {
        let mut codec = ClientCodec::new(small());
        let sub = codec.request(Message::subscribe(0, "topic")).unwrap();
        let other = codec
            .request(Message::signal(0, "poke", "topic", ""))
            .unwrap();
        let unsub = codec.request(Message::unsubscribe(sub, "topic")).unwrap();
        let next = codec.request(Message::query(0, "q", "k", "")).unwrap();
        assert_eq!((sub, other, unsub, next), (1, 2, 1, 3));
        let frames = server_view(&drain(&mut codec));
        assert_eq!(
            frames[2],
            ClientFrame::Message(Message::unsubscribe(1, "topic"))
        );
    }

    #[test]
    fn the_credential_is_stamped_unless_the_message_has_its_own() {
        let mut codec = ClientCodec::new(small());
        codec.request(Message::query(0, "q", "k", "")).unwrap();
        codec.set_credential("token");
        codec.request(Message::query(0, "q", "k", "")).unwrap();
        codec
            .request(Message::query(0, "q", "k", "").with_credential("own"))
            .unwrap();
        codec
            .request(Message::command(0, "c", "k", "").with_idem(IdemKey(5)))
            .unwrap();
        let credentials: Vec<Bytes> = server_view(&drain(&mut codec))
            .into_iter()
            .map(|frame| match frame {
                ClientFrame::Message(message) => message.credential,
                other => panic!("unexpected frame {other:?}"),
            })
            .collect();
        assert_eq!(credentials, ["", "token", "own", "token"]);
    }

    #[test]
    fn a_request_that_is_too_large_is_refused_and_uses_no_id() {
        let mut codec = ClientCodec::new(small());
        drain(&mut codec);
        let big = Message::command(0, "c", "k", vec![0u8; 300]);
        let error = codec.request(big).unwrap_err();
        assert!(matches!(
            error,
            ClientError::Request(FrameError::TooLarge { max: 256, .. })
        ));
        assert!(!error.is_fatal());
        assert!(codec.output().is_empty());
        assert!(matches!(
            codec.store_blob(&[0u8; 4096]),
            Err(ClientError::Request(_))
        ));
        assert!(matches!(
            codec.ping(&[0u8; 17]),
            Err(ClientError::Request(_))
        ));
        assert!(codec.output().is_empty());
        assert!(codec.error().is_none());
        // The ids that were not used are still the next ones.
        assert_eq!(codec.request(Message::query(0, "q", "k", "")).unwrap(), 1);
        assert_eq!(codec.store_blob(&[0u8; 4096 - 11]).unwrap(), 2);
    }

    #[test]
    fn the_output_buffer_is_bounded() {
        let mut codec = ClientCodec::new(small());
        let message = Message::command(0, "c", "k", vec![7u8; 100]);
        let mut queued = 0;
        let error = loop {
            match codec.request(message.clone()) {
                Ok(_) => queued += 1,
                Err(error) => break error,
            }
            assert!(queued < 100, "the buffer never filled");
        };
        assert!(matches!(error, ClientError::OutputFull { max: 512, .. }));
        assert!(!error.is_fatal());
        assert!(codec.output_is_full());
        // It holds at most the limit and one frame more.
        assert!(codec.output().len() < 512 + 256 + HEADER_LEN);
        assert!(matches!(
            codec.ping(b""),
            Err(ClientError::OutputFull { .. })
        ));
        // Sending part of it makes room again.
        let before = codec.output().to_vec();
        codec.advance(before.len() - 100);
        assert_eq!(codec.output(), &before[before.len() - 100..]);
        assert!(!codec.output_is_full());
        let next = codec.request(message).unwrap();
        assert_eq!(next, queued + 1);
        let mut all = before[..before.len() - 100].to_vec();
        all.extend_from_slice(&drain(&mut codec));
        assert_eq!(server_view(&all).len() as u64, queued + 1);
    }

    #[test]
    fn output_can_be_sent_in_pieces_of_any_size() {
        for step in [1, 2, 3, 7, 64, 1000] {
            let mut codec = ClientCodec::new(small());
            let mut sent = Vec::new();
            for round in 0..20u8 {
                let payload = vec![round; 50];
                codec
                    .request(Message::command(0, "c", "k", payload))
                    .unwrap();
                let n = step.min(codec.output().len());
                sent.extend_from_slice(&codec.output()[..n]);
                codec.advance(n);
                while codec.output_is_full() {
                    let n = step.min(codec.output().len());
                    sent.extend_from_slice(&codec.output()[..n]);
                    codec.advance(n);
                }
            }
            sent.extend_from_slice(&drain(&mut codec));
            let frames = server_view(&sent);
            assert_eq!(frames.len(), 20, "step {step}");
            for (i, frame) in frames.into_iter().enumerate() {
                let expected = Message::command(i as u64 + 1, "c", "k", vec![i as u8; 50]);
                assert_eq!(frame, ClientFrame::Message(expected));
            }
        }
    }

    #[test]
    fn advancing_past_the_end_is_harmless() {
        let mut codec = ClientCodec::new(small());
        codec.advance(1000);
        assert!(codec.output().is_empty());
        codec.advance(1);
        codec.ping(b"x").unwrap();
        assert_eq!(codec.output().len(), HEADER_LEN + 1);
    }

    #[test]
    fn every_server_frame_becomes_an_event() {
        let (bytes, expected) = server_stream();
        let (events, error, _) = receive_pieces(&[&bytes]);
        assert_eq!(events, expected);
        assert_eq!(error, None);
    }

    #[test]
    fn any_split_of_the_input_gives_the_same_events() {
        let (bytes, expected) = server_stream();
        for cut in 0..=bytes.len() {
            let (events, error, _) = receive_pieces(&[&bytes[..cut], &bytes[cut..]]);
            assert_eq!(events, expected, "split at {cut}");
            assert_eq!(error, None);
        }
        let pieces: Vec<&[u8]> = bytes.chunks(1).collect();
        let (events, error, _) = receive_pieces(&pieces);
        assert_eq!(events, expected);
        assert_eq!(error, None);
    }

    #[test]
    fn a_goaway_ends_the_connection() {
        let (bytes, expected) = server_stream();
        let mut trailing = bytes.clone();
        frame::put_pong(&mut trailing, b"late").unwrap();
        // The frame after the GOAWAY is never looked at.
        let (events, error, mut codec) = receive_pieces(&[&trailing]);
        assert_eq!(events, expected);
        assert_eq!(error, None);
        let mut more = &b"\x00\x00\x00\x00 not even a frame"[..];
        assert_eq!(codec.receive(&mut more), Ok(None));
        assert!(more.is_empty());
        let gone = ClientError::GoneAway {
            code: RefusalCode::ShuttingDown,
            detail: "restart".into(),
        };
        assert!(gone.is_fatal());
        assert_eq!(codec.error(), Some(&gone));
        assert_eq!(
            codec.request(Message::query(0, "q", "k", "")),
            Err(gone.clone())
        );
        assert_eq!(codec.store_blob(b"x"), Err(gone.clone()));
        assert_eq!(codec.ping(b""), Err(gone.clone()));
        assert_eq!(codec.end_of_stream(), gone);
        assert_eq!(
            gone.to_string(),
            "the server closed the connection: ShuttingDown: restart"
        );
    }

    #[test]
    fn the_end_of_the_stream_is_clean_only_between_frames() {
        // Two frames and no GOAWAY, so that the stream just ends.
        let mut frames = Vec::new();
        frame::put_outbound(&mut frames, &outbound(1, accepted(b"done")), 4096).unwrap();
        frame::put_pong(&mut frames, b"abc").unwrap();
        let boundary = frames.len() - (HEADER_LEN + 3);
        for cut in 0..=frames.len() {
            let (_, error, mut codec) = receive_pieces(&[&frames[..cut]]);
            assert_eq!(error, None);
            let expected = if cut == 0 || cut == boundary || cut == frames.len() {
                ClientError::Closed
            } else {
                ClientError::Truncated
            };
            assert_eq!(codec.end_of_stream(), expected, "cut at {cut}");
            // The answer does not change, and nothing more is taken.
            assert_eq!(codec.end_of_stream(), expected);
            assert_eq!(codec.receive(&mut &frames[cut..]), Err(expected.clone()));
            assert_eq!(codec.ping(b""), Err(expected));
        }
    }

    #[test]
    fn what_is_not_the_protocol_is_an_error_that_stays() {
        let cases: Vec<(Vec<u8>, FrameError)> = vec![
            (vec![0, 0, 0, 0], FrameError::ZeroLength),
            (vec![1, 0, 0, 0, 9], FrameError::UnknownType(9)),
            // A client's frame types do not travel towards the client.
            (vec![1, 0, 0, 0, 2], FrameError::UnknownType(2)),
            (
                vec![1, 16, 0, 0, 1],
                FrameError::TooLarge {
                    kind: 1,
                    len: 4097,
                    max: 4096,
                },
            ),
            (
                vec![18, 0, 0, 0, 4],
                FrameError::TooLarge {
                    kind: 4,
                    len: 18,
                    max: 17,
                },
            ),
        ];
        for (bytes, expected) in cases {
            let (events, error, mut codec) = receive_pieces(&[&bytes]);
            assert!(events.is_empty());
            let expected = ClientError::Protocol(expected);
            assert_eq!(error, Some(expected.clone()));
            assert!(expected.is_fatal());
            let (good, _) = server_stream();
            assert_eq!(codec.receive(&mut &good[..]), Err(expected.clone()));
            assert_eq!(codec.ping(b""), Err(expected.clone()));
            assert_eq!(codec.end_of_stream(), expected);
        }
    }

    #[test]
    fn bodies_that_do_not_decode_are_protocol_errors() {
        let raw = |kind: u8, body: &[u8]| {
            let mut bytes = ((body.len() + 1) as u32).to_le_bytes().to_vec();
            bytes.push(kind);
            bytes.extend_from_slice(body);
            bytes
        };
        let bad = |bytes: Vec<u8>| match receive_pieces(&[&bytes]).1 {
            Some(ClientError::Protocol(FrameError::BadBody { frame, detail })) => (frame, detail),
            other => panic!("expected a bad body, got {other:?}"),
        };
        assert_eq!(bad(raw(frame::OUTBOUND, b"")).0, "OUTBOUND");
        // A reply of a kind this version does not know is read as a
        // refusal, but only once the request it answers can be read.
        assert_eq!(bad(raw(frame::OUTBOUND, b"\x63")).0, "OUTBOUND");
        assert_eq!(
            bad(raw(frame::GOAWAY, b"")),
            ("GOAWAY", "no refusal code".to_string())
        );
        assert_eq!(
            bad(raw(frame::GOAWAY, b"\x00")),
            ("GOAWAY", "unknown refusal code 0".to_string())
        );
        // A code this version does not know is a refusal all the same: a
        // newer server may send one (D303).
        let (events, error, _) = receive_pieces(&[&raw(frame::GOAWAY, b"\x63why")]);
        assert_eq!(
            events,
            vec![ClientEvent::GoAway {
                code: RefusalCode::Unknown,
                detail: "why".to_string(),
            }]
        );
        assert_eq!(error, None);
        assert_eq!(
            bad(raw(frame::GOAWAY, b"\x06\xff\xfe")),
            ("GOAWAY", "detail is not UTF-8".to_string())
        );
        // A GOAWAY with no detail is fine.
        let (events, error, _) = receive_pieces(&[&raw(frame::GOAWAY, b"\x0b")]);
        assert_eq!(
            events,
            vec![ClientEvent::GoAway {
                code: RefusalCode::ShuttingDown,
                detail: String::new(),
            }]
        );
        assert_eq!(error, None);
        assert_eq!(
            ClientError::GoneAway {
                code: RefusalCode::ShuttingDown,
                detail: String::new(),
            }
            .to_string(),
            "the server closed the connection: ShuttingDown"
        );
    }

    #[test]
    fn every_truncation_of_an_outbound_body_is_a_protocol_error() {
        let whole = outbound(
            9,
            Reply::Push {
                topic: Bytes::from_static(b"topic"),
                place: Place::index(
                    Position {
                        partition: 3,
                        lsn: Lsn(4),
                    },
                    1,
                ),
                body: Bytes::from_static(b"item"),
            },
        );
        let mut body = Vec::new();
        codec::encode_outbound(&whole, &mut body);
        for cut in 0..body.len() {
            let frame = Frame {
                kind: frame::OUTBOUND,
                body: Bytes::copy_from_slice(&body[..cut]),
            };
            assert!(ClientEvent::parse(frame).is_err(), "cut at {cut}");
        }
        let frame = Frame {
            kind: frame::OUTBOUND,
            body: Bytes::from(body),
        };
        assert_eq!(ClientEvent::parse(frame), Ok(ClientEvent::Outbound(whole)));
    }

    #[test]
    fn garbage_never_panics_and_always_ends_in_one_error() {
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for round in 0..3000 {
            let len = (next() % 400) as usize;
            let mut bytes: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            if round % 2 == 0 && len >= 5 {
                // Make the header plausible so that bodies are exercised.
                bytes[..4].copy_from_slice(&((next() % 64) as u32).to_le_bytes());
                bytes[4] = [1, 4, 5][(next() % 3) as usize];
            }
            let mut codec = ClientCodec::new(small());
            let mut input = &bytes[..];
            let mut failure = None;
            while !input.is_empty() {
                let step = 1 + (next() as usize % 30).min(input.len() - 1);
                let (mut piece, rest) = input.split_at(step);
                input = rest;
                loop {
                    match codec.receive(&mut piece) {
                        Ok(Some(_)) => {}
                        Ok(None) => break,
                        Err(error) => {
                            failure = Some(error);
                            break;
                        }
                    }
                }
                if failure.is_some() {
                    break;
                }
            }
            if let Some(error) = failure {
                assert!(error.is_fatal());
                assert_eq!(codec.receive(&mut &b"more"[..]), Err(error.clone()));
                assert_eq!(codec.end_of_stream(), error);
            }
        }
    }

    #[test]
    fn errors_read_as_plain_sentences() {
        assert_eq!(
            ClientError::Request(FrameError::UnknownType(3)).to_string(),
            "the request cannot be sent: unknown frame type 3"
        );
        assert_eq!(
            ClientError::OutputFull {
                queued: 600,
                max: 512
            }
            .to_string(),
            "600 bytes are waiting to be sent and the most allowed is 512"
        );
        assert_eq!(
            ClientError::Protocol(FrameError::ZeroLength).to_string(),
            "the server broke the protocol: frame length is zero"
        );
        assert_eq!(
            ClientError::Truncated.to_string(),
            "the connection ended inside a frame"
        );
        assert_eq!(
            ClientError::Closed.to_string(),
            "the server closed the connection"
        );
    }

    #[test]
    fn a_batch_takes_ids_in_order_and_carries_the_credential_once() {
        let mut codec = ClientCodec::new(small());
        let sub = codec.request(Message::subscribe(0, "topic")).unwrap();
        codec.set_credential("token");
        let mut batch = vec![
            Message::query(0, "q", "k", ""),
            Message::unsubscribe(sub, "topic"),
            Message::command(0, "c", "k", "x").with_credential("own"),
        ];
        codec.request_batch(&mut batch).unwrap();
        let ids: Vec<RequestId> = batch.iter().map(|m| m.request).collect();
        assert_eq!(ids, vec![2, 1, 3]);
        assert_eq!(codec.request(Message::query(0, "q", "k", "")).unwrap(), 4);
        let frames = server_view(&drain(&mut codec));
        assert_eq!(frames.len(), 3);
        // The messages go as they are: the shared credential goes once, for
        // those that bring none.
        assert_eq!(
            frames[1],
            ClientFrame::MessageBatch {
                credential: Bytes::from_static(b"token"),
                messages: batch,
            }
        );
    }

    #[test]
    fn a_batch_that_cannot_be_sent_queues_nothing_and_uses_no_id() {
        let mut codec = ClientCodec::new(small());
        drain(&mut codec);
        let query = Message::query(0, "q", "k", "");
        let refused = |codec: &mut ClientCodec, mut batch: Vec<Message>| {
            let error = codec.request_batch(&mut batch).unwrap_err();
            assert!(!error.is_fatal());
            error
        };
        assert!(matches!(
            refused(&mut codec, vec![]),
            ClientError::Request(FrameError::BadBody { .. })
        ));
        assert!(matches!(
            refused(&mut codec, vec![query.clone(); 9]),
            ClientError::Request(FrameError::BadBody { .. })
        ));
        let big = Message::command(0, "c", "k", vec![0u8; 300]);
        assert!(matches!(
            refused(&mut codec, vec![query.clone(), big]),
            ClientError::Request(FrameError::TooLarge {
                kind: frame::MESSAGE,
                max: 256,
                ..
            })
        ));
        let full = Message::command(0, "c", "k", vec![0u8; 245]);
        assert!(matches!(
            refused(&mut codec, vec![full; 8]),
            ClientError::Request(FrameError::TooLarge {
                kind: frame::MESSAGE_BATCH,
                max: 2048,
                ..
            })
        ));
        assert!(codec.output().is_empty());
        assert!(codec.error().is_none());
        let mut batch = vec![query.clone(), query];
        codec.request_batch(&mut batch).unwrap();
        assert_eq!((batch[0].request, batch[1].request), (1, 2));
        // A full output buffer refuses a batch as it refuses one request.
        while codec
            .request(Message::command(0, "c", "k", vec![1u8; 100]))
            .is_ok()
        {}
        assert!(matches!(
            codec.request_batch(&mut batch),
            Err(ClientError::OutputFull { .. })
        ));
    }

    /// Replies in one batch frame, then a pong.
    fn batch_stream() -> (Vec<u8>, Vec<ClientEvent>) {
        let replies = vec![
            outbound(1, accepted(b"a")),
            outbound(
                2,
                Reply::Refused(Refusal::new(RefusalCode::Unauthorized, "no")),
            ),
            outbound(3, accepted(b"c")),
        ];
        let mut bytes = Vec::new();
        frame::put_outbound_batch(&mut bytes, &replies, &small().limits).unwrap();
        frame::put_pong(&mut bytes, b"p").unwrap();
        let mut events: Vec<ClientEvent> = replies.into_iter().map(ClientEvent::Outbound).collect();
        events.push(ClientEvent::Pong(Bytes::from_static(b"p")));
        (bytes, events)
    }

    #[test]
    fn a_batch_of_replies_is_received_one_at_a_time() {
        let (bytes, expected) = batch_stream();
        for cut in 0..=bytes.len() {
            let (events, error, codec) = receive_pieces(&[&bytes[..cut], &bytes[cut..]]);
            assert_eq!(events, expected, "split at {cut}");
            assert_eq!((error, codec.pending()), (None, 0));
        }
        let pieces: Vec<&[u8]> = bytes.chunks(1).collect();
        assert_eq!(receive_pieces(&pieces).0, expected);
        // What is left of a batch is returned without more input, even after
        // the stream has ended.
        let mut codec = ClientCodec::new(small());
        let mut input = &bytes[..bytes.len() - HEADER_LEN - 1];
        assert_eq!(codec.receive(&mut input), Ok(Some(expected[0].clone())));
        assert!(input.is_empty());
        assert_eq!(codec.pending(), 2);
        assert_eq!(codec.end_of_stream(), ClientError::Closed);
        assert_eq!(codec.receive(&mut &[][..]), Ok(Some(expected[1].clone())));
        assert_eq!(codec.receive(&mut &[][..]), Ok(Some(expected[2].clone())));
        assert_eq!(codec.pending(), 0);
        assert_eq!(codec.receive(&mut &[][..]), Err(ClientError::Closed));
    }

    #[test]
    fn a_batch_of_replies_that_does_not_decode_ends_the_connection() {
        // Two entries: a good reply, then one that does not decode, a tag
        // with nothing after it.
        let mut good = Vec::new();
        codec::encode_outbound(&outbound(1, accepted(b"a")), &mut good);
        let mut body = vec![2, 0, good.len() as u8];
        body.extend_from_slice(&good);
        body.extend_from_slice(&[1, good[0]]);
        let mut bytes = ((body.len() + 1) as u32).to_le_bytes().to_vec();
        bytes.push(frame::OUTBOUND_BATCH);
        bytes.extend_from_slice(&body);
        let (events, error, mut codec) = receive_pieces(&[&bytes]);
        assert_eq!(
            events,
            vec![ClientEvent::Outbound(outbound(1, accepted(b"a")))]
        );
        let error = error.expect("an error");
        assert!(matches!(
            &error,
            ClientError::Protocol(FrameError::BadBody {
                frame: "OUTBOUND_BATCH",
                ..
            })
        ));
        assert_eq!(codec.pending(), 0);
        assert_eq!(codec.receive(&mut &[][..]), Err(error.clone()));
        assert_eq!(codec.end_of_stream(), error);
        // A batch with nothing in it.
        let (events, error, _) = receive_pieces(&[&[3, 0, 0, 0, frame::OUTBOUND_BATCH, 0, 0]]);
        assert!(events.is_empty());
        assert!(matches!(
            error,
            Some(ClientError::Protocol(FrameError::BadBody {
                frame: "OUTBOUND_BATCH",
                ..
            }))
        ));
        // A batch is not one event.
        let frame = Frame {
            kind: frame::OUTBOUND_BATCH,
            body: Bytes::from(body),
        };
        assert_eq!(
            ClientEvent::parse(frame),
            Err(FrameError::bad_body(
                "OUTBOUND_BATCH",
                "a batch carries many events: read it with OutboundBatch"
            ))
        );
    }

    #[test]
    fn garbage_in_a_batch_of_replies_never_panics_and_ends_in_one_error() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let (good, _) = batch_stream();
        for round in 0..3000 {
            let mut bytes = if round % 2 == 0 {
                good.clone()
            } else {
                let len = (next() % 200) as usize;
                let mut body: Vec<u8> = (0..len).map(|_| next() as u8).collect();
                if len >= 2 {
                    body[0] = (next() % 6) as u8;
                    body[1] = 0;
                }
                let mut bytes = ((len + 1) as u32).to_le_bytes().to_vec();
                bytes.push(frame::OUTBOUND_BATCH);
                bytes.extend_from_slice(&body);
                bytes
            };
            let body = bytes.len() - HEADER_LEN;
            for _ in 0..(1 + next() % 3).min(body as u64) {
                let i = HEADER_LEN + (next() as usize % body);
                bytes[i] = next() as u8;
            }
            let mut codec = ClientCodec::new(small());
            let mut input = &bytes[..];
            let failure = loop {
                match codec.receive(&mut input) {
                    Ok(Some(_)) => {}
                    Ok(None) => break None,
                    Err(error) => break Some(error),
                }
            };
            if let Some(error) = failure {
                assert!(error.is_fatal());
                assert_eq!(codec.pending(), 0);
                assert_eq!(codec.receive(&mut &b"more"[..]), Err(error.clone()));
                assert_eq!(codec.end_of_stream(), error);
            }
        }
    }

    #[test]
    fn a_hello_less_codec_resumes_a_record_cut_in_two_from_its_start() {
        let mut codec = ClientCodec::new(ClientConfig::default());
        assert!(!codec.reads_marks());
        let pos5 = Position {
            partition: 0,
            lsn: Lsn(5),
        };
        let mut incoming = Vec::new();
        frame::put_outbound(
            &mut incoming,
            &outbound(
                1,
                Reply::Push {
                    topic: Bytes::from_static(b"k"),
                    place: Place::whole(pos5),
                    body: Bytes::from_static(b"first"),
                },
            ),
            4096,
        )
        .unwrap();
        let mut input = &incoming[..];
        let ClientEvent::Outbound(ev) = codec.receive(&mut input).unwrap().unwrap() else {
            panic!("expected outbound");
        };
        let Reply::Push { place, .. } = ev.reply else {
            panic!("expected push");
        };
        assert_eq!(place.fact(), zr_core::Fact::UNTOLD);

        let mut follow = zr_core::Follow::new();
        follow.subscribed(zr_core::Mark::whole(Position {
            partition: 0,
            lsn: Lsn(0),
        }));
        follow.push(place);
        assert_eq!(
            follow.mark(),
            Some(zr_core::Mark::whole(Position {
                partition: 0,
                lsn: Lsn(4),
            }))
        );

        // Sending an explicit Mark without CAP_MARKS writes HAS_AFTER at P - 1
        // and no HAS_MARK flag.
        codec.advance(codec.output().len());
        let mark = zr_core::Mark::index(pos5, 1).with_run(zr_core::Run {
            kind: zr_core::RunKind::Strict,
            id: 9,
            floor: Lsn(2),
            hash: 11,
        });
        codec
            .request(Message::subscribe(0, "k").with_after(mark))
            .unwrap();
        let mut dec = FrameDecoder::new(Direction::ToServer, FrameLimits::default());
        let mut raw = codec.output();
        let frame = dec.decode(&mut raw).unwrap().unwrap();
        assert_eq!(frame.kind, frame::MESSAGE);
        assert_eq!(frame.body[1] & 0x04, 0, "HAS_MARK must not be set");
        let decoded = codec::decode_message(&frame.body).unwrap();
        assert_eq!(
            decoded.after,
            Some(After::Position(Position {
                partition: 0,
                lsn: Lsn(4),
            }))
        );

        // With CAP_MARKS negotiated, tag 7 becomes Fact::WHOLE (a signal).
        let mut marks = ClientCodec::new(ClientConfig::default());
        marks.hello().unwrap();
        let mut sh = Vec::new();
        frame::put_server_hello(&mut sh, &ServerHello::default()).unwrap();
        let mut s_in = &sh[..];
        assert!(marks.receive(&mut s_in).unwrap().is_none());
        assert!(marks.reads_marks());
        let mut sig_in = &incoming[..];
        let ClientEvent::Outbound(sig_ev) = marks.receive(&mut sig_in).unwrap().unwrap() else {
            panic!("expected outbound");
        };
        let Reply::Push { place, .. } = sig_ev.reply else {
            panic!("expected push");
        };
        assert_eq!(place.fact(), zr_core::Fact::WHOLE);
    }
}
