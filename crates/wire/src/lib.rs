//! The native binary protocol: the gateway's own encoding of messages and
//! replies, in length-prefixed frames.
//!
//! This crate is the protocol and nothing more. Everything in it is a state
//! machine with no I/O: no sockets, no threads, no clock. Bytes and the time
//! are handed in, and bytes and gateway calls come out.
//!
//! * [`frame`] holds the frame format: an incremental decoder and the
//!   encoders, for both directions.
//! * [`WireCarrier`] is the server side: a [`zr_gateway::Carrier`] for one
//!   connection, with its limits in [`WireConfig`].
//! * [`ClientCodec`] is the client side: requests in, bytes out, and the
//!   server's bytes in, [`ClientEvent`] values out.
//!
//! # The protocol, version 1
//!
//! The protocol runs on one reliable, ordered stream of bytes in each
//! direction: a TCP or TLS connection, or stream 0 of a QUIC connection,
//! which is the first two-way stream the client opens. Where the transport
//! negotiates an application protocol, the identifier is `zr1` ([`ALPN`]).
//! All integers are little-endian.
//!
//! ```text
//! client to server:  "ZRW1"  frame*
//! server to client:          frame*
//!
//! frame:
//!   u32  length   the number of bytes that follow this field
//!   u8   type
//!   ...  body     length - 1 bytes
//! ```
//!
//! The client starts with the four bytes `ZRW1` ([`PREFACE`]). If anything
//! else arrives first, or the preface is not complete within the server's
//! preface timeout (5 seconds unless set otherwise), the server closes the
//! connection without sending anything.
//!
//! A frame's length counts its type byte, so it is at least 1. It is at most
//! the limit for the frame's type. The three limits that can be set are the
//! frame limit, 1 MiB plus 64 bytes unless set otherwise, the blob frame
//! limit, 16 MiB plus 65,599 bytes unless set otherwise: room for 16 MiB of
//! content with the longest credential a blob frame can carry, and the batch
//! frame limit, 4 MiB plus 64 bytes unless set otherwise.
//!
//! Frames a client sends:
//!
//! ```text
//! type  name            body                                    largest length
//! 1     MESSAGE         a gateway message, as                   the frame limit
//!                       zr_gateway::codec::encode_message
//!                       writes it
//! 2     STORE_BLOB      u64 request id, u16 length of the       the blob frame limit
//!                       credential, the credential, then the
//!                       blob's bytes
//! 3     LOAD_BLOB       u64 request id, 32 bytes of hash,       51 and the length of
//!                       u64 length of the blob, u16 length of   the credential, so
//!                       the credential, the credential          at most 65586
//! 4     PING            0 to 16 bytes of the client's choosing  17
//! 6     MESSAGE_BATCH   u16 count of messages, u16 length of    the batch frame limit
//!                       the shared credential, the shared
//!                       credential, then for each message its
//!                       length as a var and the message as
//!                       MESSAGE carries it
//! ```
//!
//! Frames a server sends:
//!
//! ```text
//! type  name            body                                    largest length
//! 1     OUTBOUND        a reply or a push, as                   the larger of the
//!                       zr_gateway::codec::encode_outbound      frame limit and the
//!                       writes it                               blob frame limit
//! 4     PONG            the body of the ping it answers         17
//! 5     GOAWAY          u8 refusal code, then 0 to 1024 bytes   1026
//!                       of UTF-8 text for a person
//! 7     OUTBOUND_BATCH  u16 count of replies and pushes, then   the batch frame limit
//!                       for each its length as a var and the
//!                       reply or push as OUTBOUND carries it
//! ```
//!
//! A `var` is an unsigned LEB128 integer: seven bits to a byte, the lowest
//! first, with the top bit set on every byte but the last.
//!
//! ## Requests and replies
//!
//! Every `MESSAGE`, `STORE_BLOB` and `LOAD_BLOB` is a request and carries a
//! request id that the client chooses. An id must be unique among the
//! client's open requests and subscriptions. An unsubscribe is the one
//! message that reuses an id: it carries the id of the subscription it
//! ends. Any other request under the id of a subscription that has not
//! ended is refused with `BadMessage`, from the subscribe on, answered or
//! not. Two requests that share an id and are not subscriptions are not
//! told apart by the server, nor are their answers.
//!
//! The id of a subscribe must be greater than the id of every request the
//! client has sent on the connection before it: requests of every kind,
//! blobs among them, answered or not, taken or refused. A subscribe under
//! any other id is refused with `BadMessage`, and one that was refused for
//! whatever reason is sent again under a new id. So an id names at most one
//! subscription for as long as the connection lasts, and nothing sent
//! before a subscribe can be answered under its id. A client that numbers
//! its requests upward, as [`ClientCodec`] does, keeps the rule without
//! knowing it. A request that is not a subscribe may use any id that is not
//! that of a subscription.
//!
//! The answer to a request is an `OUTBOUND` frame with the same id. A client
//! may send any number of requests without waiting, and the answers come
//! back as they are ready, in any order. A message the gateway will not take
//! is answered with the reply `Refused`. A blob to store is answered with
//! `BlobStored`, a blob to load with `Blob`.
//!
//! A subscribe is answered with `Subscribed`, after which pushes with the
//! same id follow until a final reply for that id: `Unsubscribed`, `Lagged`
//! or `Refused`. `Unsubscribed` answers the client's unsubscribe. `Lagged`
//! and `Refused` come when the server ends the subscription itself, and
//! answer nothing: the client was too slow for it, or the partition stopped,
//! stepped down or is shutting down. A `Refused` that answers an
//! unsubscribe ends the subscription too: the server refuses an unsubscribe
//! it has taken only when it holds the subscription no longer. If the
//! server ends a subscription while the client's unsubscribe for it is on
//! its way, the client is sent one final reply for the id, the answer to
//! the unsubscribe. A client that has sent an unsubscribe and is sent
//! `Lagged` for the subscription is still sent the answer to the
//! unsubscribe after it.
//!
//! The fields of a message that say who sent it and whether it arrived as
//! early data are never read from the wire. The server sets the early-data
//! mark itself.
//!
//! A blob request carries a credential as a message does, and the server's
//! checks see it as a command named `zr.blob.store` or a query named
//! `zr.blob.load`.
//!
//! ## Batches
//!
//! A client may send many messages in one `MESSAGE_BATCH`. The server takes
//! them in order, each as if it had come in a `MESSAGE` frame of its own, and
//! answers each on its own: a message the gateway will not take, for
//! whatever reason, is answered with its own `Refused`, and the rest of the
//! batch goes on (D263). A message that carries no credential is sent
//! with the batch's shared credential, which the server may check once for
//! all of them (D262).
//!
//! A batch carries 1 to 4096 messages unless set otherwise, and none may be
//! longer than the body of a `MESSAGE` frame. A batch that breaks these
//! rules, or whose layout or messages cannot be decoded, is a protocol error,
//! and none of its messages is taken (D257).
//!
//! Once a client has sent a `MESSAGE_BATCH`, the server may gather what it
//! has for the client into `OUTBOUND_BATCH` frames, up to 64 KiB or 4096
//! replies and pushes in one, in the order it would have sent them one by
//! one. Before that it sends none: a client that never sends a batch sees
//! the protocol as it was before batches were added. A server from before
//! then answers a `MESSAGE_BATCH` with a `GOAWAY` that says its type is
//! unknown (D256).
//!
//! ## A refusal a client from before cannot read
//!
//! A server whose partitions are replicas of replication groups refuses a
//! request that reaches a replica that is not its group's primary with the
//! refusal code 13, `NotLeader`, which names the primary when it is known.
//! A zero-rs 0.2 client cannot read that code: its decoder fails on a code
//! it does not know. So a client of this version sends a `PING` whose body
//! is `zr1 reads 13` ([`frame::HELLO`]) right after the preface, and a
//! server sends code 13 only on a connection on which that ping arrived. On
//! any other it sends code 2, `Stopped`, whose detail names the primary:
//! like `NotLeader`, it leaves the outcome of a command that was waiting
//! unknown (D360). A server from before answers the ping with a `PONG`,
//! as it answers any.
//!
//! ## Limits and what happens at them
//!
//! * When as many requests as the server allows are unanswered (1024 unless
//!   set otherwise), the server stops reading the connection until it has
//!   answered one. A client that keeps sending is held back by the
//!   transport's flow control. The server looks between frames, so a batch
//!   can take the count past this; the gateway still refuses each message
//!   past its own limit (D260).
//! * A subscribe beyond the number of subscriptions the server allows on
//!   one connection (1024 unless set otherwise) is answered with `Refused`
//!   and the code `RateLimited`.
//! * A reply too large for an `OUTBOUND` frame is replaced by `Refused` with
//!   the code `TooLarge`.
//! * While more output than the server allows is waiting for the client to
//!   take it (4 MiB unless set otherwise), the server reads no further
//!   requests. Replies to requests are never dropped. If a push leaves more
//!   than that waiting, the client is too slow for its subscriptions and
//!   the server closes the connection without sending anything more.
//! * If no complete frame arrives from the client for the idle timeout (60
//!   seconds unless set otherwise), the server closes the connection
//!   without sending anything more. Time during which the client is waiting
//!   for the server, with a request unanswered or output still on its way,
//!   does not count. A client with nothing to say sends a `PING`; the
//!   server answers each with a `PONG`.
//! * A frame that has begun to arrive is held to the server's minimum rate
//!   (1024 bytes a second unless set otherwise) in place of the idle
//!   timeout. It may stand still for as long as the idle timeout, and the
//!   bytes that arrive buy time only at the minimum rate. A frame of any
//!   size that arrives at that rate or faster is taken, however long it
//!   takes; one that arrives more slowly, or a byte now and then, makes the
//!   server close the connection without sending anything more.
//! * If the client takes none of the waiting output for the write timeout
//!   (30 seconds unless set otherwise), the server closes the connection.
//!   What the client takes buys it time only at the server's minimum rate
//!   (1024 bytes a second unless set otherwise): a client that takes its
//!   output at that rate or faster is never closed for being slow, and one
//!   that takes a byte now and then is closed all the same.
//!
//! ## Errors and closing
//!
//! A frame with a zero length, an unknown type or a length over its limit,
//! a body that cannot be decoded, and a stream that ends inside a frame are
//! protocol errors. The server answers a protocol error with a `GOAWAY` that
//! carries the refusal code `BadMessage` and reads nothing more. A server
//! may also send a `GOAWAY` on its own account, for example with the code
//! `ShuttingDown`.
//!
//! A `GOAWAY` is the last frame a server sends. The frames that were queued
//! before it are sent first, then the `GOAWAY`, then the server ends its
//! side of the stream. Requests that were not answered by then get no
//! answer.
//!
//! A client that has finished ends its side of the stream between frames.
//! The server then answers the requests it still holds and ends its own
//! side.

#![forbid(unsafe_code)]

mod carrier;
mod client;
mod config;
pub mod frame;

pub use carrier::{ABANDONED, REFUSED_STREAM, WireCarrier};
pub use client::{ClientCodec, ClientConfig, ClientError, ClientEvent};
pub use config::WireConfig;
pub use frame::{
    ClientFrame, Direction, Frame, FrameDecoder, FrameError, FrameLimits, OutboundBatch,
};

/// The identifier of the protocol in a TLS or QUIC handshake (ALPN).
pub const ALPN: &[u8] = b"zr1";

/// The bytes a client sends before its first frame.
pub const PREFACE: [u8; 4] = *b"ZRW1";

/// The version of the protocol this crate speaks.
///
/// No frame carries it. The batch frames were added to version 1 without
/// changing it, since a client that sends none sees no change (D256).
pub const VERSION: u8 = 1;
