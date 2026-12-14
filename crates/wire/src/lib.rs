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
//! # The protocol, version 2
//!
//! `docs/WIRE.md` in the repository is the full specification, written to
//! build a client from. What follows is its outline.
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
//! frame limit, 1 MiB plus 16 KiB unless set otherwise, the blob frame
//! limit, 64 MiB plus 65,599 bytes unless set otherwise: room for 64 MiB of
//! content with the longest credential a blob frame can carry, and the batch
//! frame limit, 4 MiB plus 64 bytes unless set otherwise. A server refuses
//! to start if its gateway allows a message or a blob longer than these
//! hold.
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
//! 4     PING            0 to 16 bytes of the client's choosing, 17
//!                       or, first after the preface, the
//!                       client's hello
//! 6     MESSAGE_BATCH   u16 count of messages, u16 length of    the batch frame limit
//!                       the shared credential, the shared
//!                       credential, then for each message its
//!                       length as a var and the message as
//!                       MESSAGE carries it
//! 9     ATTACH          var partition id (only when             11
//!                       CAP_AFFINE is negotiated; once, before
//!                       the first request)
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
//! 8     HELLO           the server's hello: u8 version, u32     1025
//!                       capabilities, then fields, each a var
//!                       id, a var length and that many bytes
//! 9     ATTACHED        u8 code (0 = attached, else refusal     1025
//!                       code), var partition id, then fields
//!                       as in HELLO (ids 1 to 4)
//! ```
//!
//! A `var` is an unsigned LEB128 integer: seven bits to a byte, the lowest
//! first, with the top bit set on every byte but the last.
//!
//! ## The hello
//!
//! A client of version 2 sends its hello as its first frame: a `PING` whose
//! body is `ZRHI`, its version, its capabilities and the largest frame it
//! takes ([`frame::ClientHello`]). A server of version 2 answers with a
//! `HELLO` ([`frame::ServerHello`]): its version, its capabilities, its
//! limits, the number of partitions and its idle timeout, and, on a
//! listener its operator lets tell it, how keys are placed on the
//! partitions ([`zr_core::RoutingHash`]). Each side then speaks the lower
//! of the two versions, and a capability is in use when both named it:
//! [`frame::CAP_BATCHES`], [`frame::CAP_NOT_LEADER`], [`frame::CAP_AFFINE`],
//! [`frame::CAP_PROMISE`], [`frame::CAP_MARKS`], [`frame::CAP_WITHHELD`],
//! [`frame::CAP_MOVED`] and [`frame::CAP_REPLY_ERASED`]. A server of version 1 answers the hello with a
//! `PONG`, as it answers any ping; the connection then speaks version 1. A
//! client that sends no hello speaks version 1, and a server sends it
//! nothing that version 1 does not have.
//!
//! ## What a receiver does not know
//!
//! A frame type from 0x80 to 0xFF that a receiver does not know is skipped,
//! up to the frame limit; one from 0x01 to 0x7F ends the connection. A peer
//! sends a frame of the first class only on a connection of version 2 or
//! more. A message of a kind, or with a flag bit from 0 to 3, that the
//! server does not know is refused with `BadMessage`, alone or in a batch;
//! flag bits 4 to 7 may be skipped with what they bring, which follows the
//! payload. A reply of a tag the client does not know is taken as a refusal
//! with the code `Unknown`: the outcome of its request is not known.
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
//! and none of its messages is taken (D257). A message of a kind or with a
//! flag the server does not know is the one exception: it is refused alone.
//!
//! The server gathers what it has for a client that named batches in its
//! hello into `OUTBOUND_BATCH` frames, up to 64 KiB or 4096 replies and
//! pushes in one, in the order it would have sent them one by one. To a
//! client that sent no hello it does so once the client has sent a
//! `MESSAGE_BATCH`, and sends none before: a client that never sends a
//! batch sees the protocol as it was before batches were added (D256). A
//! server of zero-rs 0.2 answers a `MESSAGE_BATCH` with a `GOAWAY` that says
//! its type is unknown, so a client sends one only to a server that named
//! batches in its hello.
//!
//! ## A refusal a client from before cannot read
//!
//! A server whose partitions are replicas of replication groups refuses a
//! request that reaches a replica that is not its group's primary with the
//! refusal code 13, `NotLeader`, which names the primary when it is known.
//! A zero-rs 0.2 client cannot read that code: its decoder fails on a code
//! it does not know. So a server sends code 13 only to a client that named
//! [`frame::CAP_NOT_LEADER`] in its hello, or that sent a `PING` whose body
//! is `zr1 reads 13` ([`frame::NOT_LEADER_PING`]), as clients did before
//! the hello. To any other it sends code 2, `Stopped`, whose detail names
//! the primary: like `NotLeader`, it leaves the outcome of a command that
//! was waiting unknown (D360). The same holds for code 16, `Damaged`, which
//! ends a subscription that resumed from a position where the log cannot
//! read back the history: any other client is sent code 12, `Internal`,
//! whose detail names the position.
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
//! * A `MESSAGE` longer than its limit, by up to four times it, is read and
//!   thrown away, and its request is answered with `Refused` and the code
//!   `TooLarge`; so is the first `STORE_BLOB` on a connection longer than
//!   its limit, by up to twice it. A longer one, or a second such blob, is
//!   a protocol error.
//! * A reply too large for an `OUTBOUND` frame is replaced by `Refused` with
//!   the code `TooLarge`, unless it is the reply to a command carried out:
//!   that is replaced by `Withheld`, with the command's position and the
//!   reply's length, for a client that named [`frame::CAP_WITHHELD`], and by
//!   `Refused` with the code `Internal` for any other, so that no client
//!   takes it to be safe to send again. The largest `OUTBOUND` frame is the
//!   server's limit or the client's, whichever is lower: what the client
//!   said in its hello, or, with no hello, 16 MiB plus 65,599 bytes, what a
//!   zero-rs 0.2 client takes.
//! * While more output than the server allows is waiting for the client to
//!   take it (4 MiB unless set otherwise), the server reads no further
//!   requests. Replies to requests are never dropped. If a push leaves more
//!   than that waiting, the client is too slow for its subscriptions and
//!   the server closes the connection without sending anything more.
//! * If no complete frame arrives from the client for the idle timeout (60
//!   seconds unless set otherwise, and given in the server's hello), the
//!   server closes the connection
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
//!   (1024 bytes a second unless set otherwise), or at the rate that would
//!   drain all the connection holds within ten minutes where that is more:
//!   a client that takes its output at that rate or faster is never closed
//!   for being slow, and one that takes a byte now and then is closed all
//!   the same.
//!
//! ## Errors and closing
//!
//! A frame with a zero length, an unknown type that may not be skipped or a
//! length over its limit (beyond what is refused alone), a body that cannot
//! be decoded, and a stream that ends inside a frame are protocol errors. The server answers a protocol error with a `GOAWAY` that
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
pub mod crypto;
pub mod envelope;
pub mod frame;
pub mod sealed_frame;

pub use carrier::{ABANDONED, REFUSED_STREAM, WireCarrier};
pub use client::{ClientCodec, ClientConfig, ClientError, ClientEvent};
pub use config::WireConfig;
pub use crypto::{
    CryptoError, Ed25519KeyPair, Es256KeyPair, MlDsa65KeyPair, Rs256KeyPair, RsaKeySize,
    SignatureAlg, sign_ed25519, sign_es256, sign_rs256, verify_ed25519, verify_es256,
    verify_es256_asn1, verify_ml_dsa_65, verify_rs256, verify_signature,
};
pub use envelope::{
    CAUSAL_ENVELOPE_FRAME, CausalEnvelope, ENVELOPE_HEADER_LEN, ENVELOPE_MAGIC, ENVELOPE_MAX_LEN,
    ENVELOPE_MIN_LEN, ENVELOPE_SCHEMA_VER, EnvelopeDecodeError, MAX_ENVELOPE_SCHEMA_VER,
    WireVersionCheckError, WireVersionPolicy, check_peer_wire_version,
    decode_causal_envelope_frame, put_causal_envelope_frame,
};
pub use frame::{
    Attached, ClientFrame, Direction, Frame, FrameDecoder, FrameError, FrameLimits, OutboundBatch,
};
pub use sealed_frame::{
    ALG_AES_256_GCM, ALG_CHACHA20_POLY1305, ALG_RESERVED_START, SEALED_FRAME_MAGIC,
    SEALED_FRAME_PREFIX_LEN, SEALED_FRAME_VERSION, SealedFrameError, SealedFrameHeader,
};

/// The identifier of the protocol in a TLS or QUIC handshake (ALPN).
pub const ALPN: &[u8] = b"zr1";

/// The bytes a client sends before its first frame.
pub const PREFACE: [u8; 4] = *b"ZRW1";

/// The version of the protocol this crate speaks.
///
/// The hellos carry it ([`frame::ClientHello`], [`frame::ServerHello`]), and
/// each side of a connection speaks the lower of its own and the other's.
/// Version 1 is the protocol without a hello, which a peer that sends none
/// speaks: zero-rs 0.2, and the batch frames, which were added to it
/// without changing it since a client that sends none sees no change
/// (D256).
pub const VERSION: u8 = 2;
