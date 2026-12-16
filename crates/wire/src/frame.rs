//! Frames: what both directions carry after the preface.
//!
//! A frame is a four-byte little-endian length, a type byte and a body. The
//! length counts the type byte and the body, so it is never zero. The crate
//! documentation lists the frame types and their bodies.
//!
//! This module holds the incremental [`FrameDecoder`], the `put_*` encoders
//! for both directions, and [`ClientFrame`], the decoded form of what a
//! client sends. The decoded form of what a server sends is
//! [`ClientEvent`](crate::ClientEvent), and [`OutboundBatch`] for a frame
//! that carries many.
//!
//! A batch frame carries entries: each is its length, as an unsigned LEB128
//! integer, then that many bytes. Its count and the length of every entry
//! are checked before anything is set aside for them.

use std::fmt;

use bytes::Bytes;
use zr_core::record::{VarRefusal, get_var, put_var, read_var};
use zr_core::{BlobRef, PartitionId, PartitionRule, Refusal, RefusalCode, RoutingHash};
use zr_gateway::{Message, Outbound, Reply, RequestId, codec};

/// The size of a frame header: the length field and the type byte.
pub const HEADER_LEN: usize = 5;

/// Client to server: a gateway message. The body is
/// [`zr_gateway::codec::encode_message`].
pub const MESSAGE: u8 = 1;

/// Client to server: a blob to store. The body is the request id as eight
/// little-endian bytes, the length of the credential as two little-endian
/// bytes, the credential, then the blob.
pub const STORE_BLOB: u8 = 2;

/// Client to server: a request for a stored blob. The body is the request id
/// as eight little-endian bytes, the 32-byte hash, the length as eight
/// little-endian bytes, the length of the credential as two little-endian
/// bytes, and the credential.
pub const LOAD_BLOB: u8 = 3;

/// The longest credential a `STORE_BLOB` or `LOAD_BLOB` frame can carry.
pub const MAX_BLOB_CREDENTIAL: usize = u16::MAX as usize;

/// Client to server: a ping. The body is opaque and at most [`MAX_PING`]
/// bytes.
pub const PING: u8 = 4;

/// Client to server: many gateway messages in one frame. The body is the
/// number of messages as two little-endian bytes, the length of the shared
/// credential as two little-endian bytes, the shared credential, then one
/// entry for each message: its length as an unsigned LEB128 integer, then
/// the message as [`zr_gateway::codec::encode_message`] writes it. A message
/// that carries no credential of its own is sent with the shared one. A
/// server of zero-rs 0.2 does not know this frame, so a client that has sent
/// a hello sends it only to a server that named [`CAP_BATCHES`] in its own.
pub const MESSAGE_BATCH: u8 = 6;

/// Server to client: a reply or a push. The body is
/// [`zr_gateway::codec::encode_outbound`].
pub const OUTBOUND: u8 = 1;

/// Server to client: the answer to a ping, with the ping's body.
pub const PONG: u8 = 4;

/// Server to client: the server is closing the connection. The body is one
/// refusal code byte, then UTF-8 text of at most [`MAX_GOAWAY_DETAIL`] bytes.
pub const GOAWAY: u8 = 5;

/// Server to client: many replies and pushes in one frame. The body is the
/// number of them as two little-endian bytes, then one entry for each: its
/// length as an unsigned LEB128 integer, then the reply or push as
/// [`zr_gateway::codec::encode_outbound`] writes it. A server sends it only
/// to a client that named [`CAP_BATCHES`] in its hello, or, to a client that
/// sent no hello, once it has sent a [`MESSAGE_BATCH`].
pub const OUTBOUND_BATCH: u8 = 7;

/// The most entries a batch frame can carry, since its count is two bytes.
pub const MAX_BATCH: usize = u16::MAX as usize;

/// The longest shared credential a `MESSAGE_BATCH` can carry.
pub const MAX_BATCH_CREDENTIAL: usize = u16::MAX as usize;

/// The default limit on how many entries a batch frame carries.
pub const DEFAULT_MAX_BATCH: usize = 4096;

/// The default limit on the length of a batch frame: 4 MiB of entries and
/// 64 bytes for what surrounds them.
pub const DEFAULT_MAX_BATCH_FRAME: usize = (4 << 20) + 64;

/// Server to client: the server's hello, the answer to a client's hello and
/// to nothing else. The body is the version the server speaks as one byte,
/// the capabilities it has as four little-endian bytes, then fields to the
/// end of the body: each is an id and a length, both unsigned LEB128
/// integers, then that many bytes. A field whose id the reader does not
/// know is skipped. The body is at most [`MAX_HELLO`] bytes. See
/// [`ServerHello`].
pub const HELLO: u8 = 8;

/// Client to server: request to attach this connection to one partition's
/// serving thread. The body is the target partition id as an unsigned LEB128
/// integer fitting in 32 bits (`0..=u32::MAX`). Sent only once, before the
/// connection's first request, when both sides named [`CAP_AFFINE`].
pub const ATTACH: u8 = 9;

/// Server to client: answer to [`ATTACH`]. The body is a status byte (`0` for
/// attached, otherwise a [`RefusalCode`] byte), the requested partition id as
/// an unsigned LEB128 integer, and zero or more `(var id, var length, value)`
/// fields using the same field ids as [`HELLO`]. Unknown field ids are skipped.
/// See [`Attached`].
pub const ATTACHED: u8 = 9;

/// The first four bytes of the body of a client's hello.
pub const HELLO_MAGIC: [u8; 4] = *b"ZRHI";

/// The length of the body of a client's hello: [`HELLO_MAGIC`], the version,
/// the capabilities and the largest frame the client takes. See
/// [`ClientHello`].
pub const CLIENT_HELLO_LEN: usize = 13;

/// The largest body of a server's [`HELLO`].
pub const MAX_HELLO: usize = 1024;

/// The largest body of a client's [`ATTACH`] frame (one 64-bit unsigned LEB128
/// integer; valid partition ids fit in 32 bits).
pub const MAX_ATTACH: usize = 10;

/// The largest body of a server's [`ATTACHED`] frame.
pub const MAX_ATTACHED: usize = MAX_HELLO;

/// Default maximum `MESSAGE` frame length (64 KiB) on an attached connection.
pub const ATTACHED_MAX_FRAME: usize = zr_gateway::carrier::ATTACHED_MAX_FRAME;

/// Default maximum `MESSAGE_BATCH` frame length (64 KiB) on an attached
/// connection.
pub const ATTACHED_MAX_BATCH_FRAME: usize = zr_gateway::carrier::ATTACHED_MAX_BATCH_FRAME;

/// Default maximum messages per `MESSAGE_BATCH` on an attached connection.
pub const ATTACHED_MAX_BATCH: usize = zr_gateway::carrier::ATTACHED_MAX_BATCH;

/// A capability: a client that names it takes `OUTBOUND_BATCH` frames of up
/// to 64 KiB with up to 4096 entries; a server that names it takes
/// `MESSAGE_BATCH` frames and gathers its replies into `OUTBOUND_BATCH`
/// frames for a client that named it too.
pub const CAP_BATCHES: u32 = 1;

/// A capability: a client that names it reads the refusal code 13,
/// `NotLeader`, with its leader hint and `var`-length-prefixed TLV field
/// block, the code 16, `Damaged`, with its position, and the code 17,
/// `Unavailable`. A server sends code 13 with its TLV block only to a client
/// that named this bit in its hello; a client that instead sent
/// [`NOT_LEADER_PING`] receives code 13 in hint-only form; any other client
/// receives `Stopped`, `Internal`, and `Overloaded` in their place, since a
/// zero-rs 0.2 client cannot read them (D360).
pub const CAP_NOT_LEADER: u32 = 2;

/// A capability: where both sides name it, the client may send one [`ATTACH`]
/// frame (type 9) before its first request to hand the connection over to a
/// partition's thread, and the server answers with [`ATTACHED`] (type 9). Not
/// among [`CAPABILITIES`]: a server names it only when partition-affine
/// connections are enabled, and a client names it only when asked via
/// [`ClientCodec::asking`](crate::ClientCodec::asking).
pub const CAP_AFFINE: u32 = 4;

/// A capability: a client that names it reads which promise an answer
/// reached. Where both sides name it, the client may send message flag bits
/// 4 and 5 and the kinds 6 and 7, and it is sent every reply that names a
/// position wrapped with the incarnation of the partition's log and its
/// durable point, the replies `Durable` and `Boundaries`, and the refusal
/// codes `PositionLost` and `NotCaughtUp`. A client names it only where its
/// caller asks ([`ClientCodec::asking`](crate::ClientCodec::asking)).
pub const CAP_PROMISE: u32 = 8;

/// A capability: a client that names it reads pushes with their fact index
/// (tag 12) and subscriptions with their mark (tag 13), and may send a
/// subscribe with a mark tail (message flag bit 2). To any other client the
/// server sends tags 7 and 5, and refuses a subscribe mark as `Unsupported`.
pub const CAP_MARKS: u32 = 16;

/// A capability: a client that names it reads the reply `Withheld` (tag 17),
/// which a server sends in place of the reply to a command it carried out
/// when that reply does not fit a frame the client takes. To any other
/// client it sends the refusal `Internal`, whose outcome is not known.
pub const CAP_WITHHELD: u32 = 32;

/// A capability: a client that names it reads the refusal code 18, `Moved`,
/// with its optional partition hint (`var`: `0` for none, `p + 1` for
/// partition `p`). To any other client the server sends code 2, `Stopped`,
/// naming the partition in the detail text and leaving the outcome unknown.
pub const CAP_MOVED: u32 = 64;

/// A capability: a client that names it reads the reply `ReplyErased`
/// (tag 18), which a server sends when a repeated idempotent command's
/// stored reply was cryptographically erased. To any other client the
/// server sends the refusal `Internal` (code 12), whose outcome is not
/// known.
pub const CAP_REPLY_ERASED: u32 = 128;

/// The capabilities this crate has.
pub const CAPABILITIES: u32 = CAP_BATCHES
    | CAP_NOT_LEADER
    | CAP_PROMISE
    | CAP_MARKS
    | CAP_WITHHELD
    | CAP_MOVED
    | CAP_REPLY_ERASED;

/// Every capability this crate knows: [`CAPABILITIES`] and [`CAP_AFFINE`].
pub(crate) const KNOWN_CAPABILITIES: u32 = CAPABILITIES | CAP_AFFINE;

/// The most the wrapper of a reply that names a position adds to it where
/// [`CAP_PROMISE`] is in use: an incarnation of at most 5 bytes, a durable
/// point of at most 10 and the inner tag. Each side takes `OUTBOUND` frames
/// this much longer there.
pub(crate) const PROMISED_EXTRA: usize = 16;

/// The longest `OUTBOUND_BATCH` a client that names [`CAP_BATCHES`] is sent,
/// as the value of its length field.
pub const CAP_BATCHES_BYTES: usize = 64 * 1024;

/// The most entries of an `OUTBOUND_BATCH` a client that names
/// [`CAP_BATCHES`] is sent.
pub const CAP_BATCHES_ENTRIES: usize = 4096;

/// The body of a `PING` that tells the server the client reads the refusal
/// code 13, `NotLeader`, in its legacy hint-only form (no TLV field block).
/// A server honours it at any point of a connection unless [`CAP_NOT_LEADER`]
/// was already negotiated in the hello. It came before the hello, and this
/// crate's client no longer sends it; a server takes it until 1.0.
pub const NOT_LEADER_PING: &[u8] = b"zr1 reads 13";

/// The largest body of a `PING` and of a `PONG`.
pub const MAX_PING: usize = 16;

/// The first frame type of the class a receiver may skip: a frame of type
/// 0x80 to 0xFF that the receiver does not know is discarded and the
/// connection goes on. A frame of type 0x01 to 0x7F that it does not know
/// ends the connection. A peer sends a frame of the first class only on a
/// connection whose version is 2 or more.
pub const FIRST_SKIPPABLE: u8 = 0x80;

/// Whether a frame of type `kind` may be skipped by a receiver that does not
/// know it.
pub fn is_skippable(kind: u8) -> bool {
    kind >= FIRST_SKIPPABLE
}

/// The largest detail text of a `GOAWAY`, in bytes.
pub const MAX_GOAWAY_DETAIL: usize = 1024;

/// The default limit on the length of an ordinary frame: 1 MiB of payload
/// and 16 KiB for what surrounds it, which holds the largest message the
/// gateway's default limits take.
pub const DEFAULT_MAX_FRAME: usize = (1 << 20) + (16 << 10);

/// The default limit on the length of a frame that may carry a blob: 64 MiB
/// of content, the gateway's default for a blob, the longest credential a
/// frame can carry and 64 bytes for what surrounds them.
pub const DEFAULT_MAX_BLOB_FRAME: usize = (64 << 20) + MAX_BLOB_CREDENTIAL + 64;

/// The largest `OUTBOUND` frame a client of zero-rs 0.2 takes with its
/// default settings. A server sends a client that sent no hello no longer
/// one.
pub const LEGACY_MAX_OUTBOUND: usize = (16 << 20) + MAX_BLOB_CREDENTIAL + 64;

/// How many times its limit a `MESSAGE` may be and still be refused alone,
/// by a decoder that takes such frames: see [`FrameDecoder`].
pub const OVERSIZE_FACTOR: usize = 4;

/// How many times its limit the first `STORE_BLOB` over it on a
/// connection may be and still be refused alone, by a decoder that takes
/// such frames. A longer one, or a second over its limit, is an error: a
/// blob's limit is large, and passing over many times it is a cost the
/// server bears once per connection at most. See [`FrameDecoder`].
pub const BLOB_OVERSIZE_FACTOR: usize = 2;

/// How many bytes of the head of a frame that is too large a decoder keeps:
/// enough for the request id of a message or of a blob to store.
const OVERSIZE_HEAD: usize = 12;

/// The length of a `LOAD_BLOB` frame without its credential: the type byte, a
/// request id, a hash, a length and the length of the credential.
const LOAD_BLOB_MIN: usize = LOAD_BLOB_LEN + 2;

/// The length of a `LOAD_BLOB` frame: the type byte, a request id, a hash and
/// a length.
const LOAD_BLOB_LEN: usize = 1 + 8 + 32 + 8;

/// The least room set aside for a body that arrives in pieces.
const MIN_BODY_RESERVE: usize = 1024;

/// The largest frames one side accepts.
///
/// The limits on frames are on a frame's length field, which counts the type
/// byte and the body.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FrameLimits {
    /// The limit for an ordinary frame: a `MESSAGE`. A message in a
    /// `MESSAGE_BATCH` may be no longer than the body of such a frame.
    pub max_frame: usize,
    /// The limit for a frame that may carry a blob: a `STORE_BLOB`, and an
    /// `OUTBOUND`, which carries a loaded blob like any other reply. An entry
    /// of an `OUTBOUND_BATCH` may be no longer than the body of an
    /// `OUTBOUND`.
    pub max_blob_frame: usize,
    /// The limit for a batch frame: a `MESSAGE_BATCH` or an
    /// `OUTBOUND_BATCH`.
    pub max_batch_frame: usize,
    /// The most entries a batch frame may carry. A batch with none, or with
    /// more, is a protocol error. Never taken to be more than
    /// [`MAX_BATCH`].
    pub max_batch: usize,
}

impl Default for FrameLimits {
    fn default() -> FrameLimits {
        FrameLimits {
            max_frame: DEFAULT_MAX_FRAME,
            max_blob_frame: DEFAULT_MAX_BLOB_FRAME,
            max_batch_frame: DEFAULT_MAX_BATCH_FRAME,
            max_batch: DEFAULT_MAX_BATCH,
        }
    }
}

impl FrameLimits {
    /// The limit for an `OUTBOUND` frame: the larger of the two limits.
    pub fn max_outbound(&self) -> usize {
        self.max_blob_frame.max(self.max_frame)
    }

    /// The most entries a batch frame may carry, within what its count can
    /// say.
    fn batch_entries(&self) -> usize {
        self.max_batch.min(MAX_BATCH)
    }

    /// Lowers these limits to the attached-connection limits: `max_frame` and
    /// `max_batch_frame` at most [`ATTACHED_MAX_FRAME`] (64 KiB), `max_batch`
    /// at most `intake_burst.max(1)` and [`ATTACHED_MAX_BATCH`] (1,024), and
    /// `max_blob_frame` set to `0` (blob frames disallowed).
    pub fn attached(self, intake_burst: usize) -> FrameLimits {
        FrameLimits {
            max_frame: self.max_frame.min(ATTACHED_MAX_FRAME),
            max_blob_frame: 0,
            max_batch_frame: self.max_batch_frame.min(ATTACHED_MAX_BATCH_FRAME),
            max_batch: self
                .max_batch
                .min(intake_burst.max(1))
                .min(ATTACHED_MAX_BATCH),
        }
    }

    /// Intersects these ordinary limits with `attached` when a partition thread
    /// adopts the connection. Never raises any limit above `self`.
    pub(crate) fn intersect_attached(
        self,
        attached: zr_gateway::carrier::AttachedLimits,
    ) -> FrameLimits {
        FrameLimits {
            max_frame: self
                .max_frame
                .min(attached.max_frame.max(crate::config::MIN_FRAME_LIMIT)),
            max_blob_frame: self.max_blob_frame.min(attached.max_blob_frame),
            max_batch_frame: self
                .max_batch_frame
                .min(attached.max_batch_frame.max(crate::config::MIN_FRAME_LIMIT)),
            max_batch: self.max_batch.min(attached.max_batch.max(1)).min(MAX_BATCH),
        }
    }
}

/// Which way a stream of frames travels. The two directions have different
/// frame types.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Direction {
    /// From the client to the server.
    ToServer,
    /// From the server to the client.
    ToClient,
}

/// The largest length a frame of `kind` may have, or `None` if the direction
/// has no such type (or if type 9 is disabled because [`CAP_AFFINE`] was not
/// negotiated).
fn limit_for(
    direction: Direction,
    limits: &FrameLimits,
    kind: u8,
    allow_attach: bool,
) -> Option<usize> {
    Some(match (direction, kind) {
        (Direction::ToServer, MESSAGE) => limits.max_frame,
        (Direction::ToServer, STORE_BLOB) => limits.max_blob_frame,
        (Direction::ToServer, LOAD_BLOB) => LOAD_BLOB_MIN + MAX_BLOB_CREDENTIAL,
        (Direction::ToServer, PING) => 1 + MAX_PING,
        (Direction::ToServer, MESSAGE_BATCH) => limits.max_batch_frame,
        (Direction::ToServer, ATTACH) if allow_attach => 1 + MAX_ATTACH,
        (Direction::ToClient, OUTBOUND) => limits.max_outbound(),
        (Direction::ToClient, PONG) => 1 + MAX_PING,
        (Direction::ToClient, GOAWAY) => 2 + MAX_GOAWAY_DETAIL,
        (Direction::ToClient, OUTBOUND_BATCH) => limits.max_batch_frame,
        (Direction::ToClient, HELLO) => 1 + MAX_HELLO,
        (Direction::ToClient, ATTACHED) if allow_attach => 1 + MAX_ATTACHED,
        // A frame of a type this side does not know, which it may skip, is
        // held to the limit of an ordinary frame.
        (_, kind) if is_skippable(kind) => limits.max_frame,
        _ => return None,
    })
}

/// Why bytes could not be read as frames, or a frame could not be written.
///
/// Every one of these is a protocol error. A server answers it with a
/// `GOAWAY` and closes; a client gives up on the connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// The length field was zero. A frame has at least its type byte.
    ZeroLength,
    /// The type byte is not one this direction carries.
    UnknownType(u8),
    /// The frame is longer than its type may be.
    TooLarge {
        /// The frame's type byte.
        kind: u8,
        /// The frame's length: its type byte and its body.
        len: usize,
        /// The largest length allowed.
        max: usize,
    },
    /// The frame arrived whole, but its body could not be decoded.
    BadBody {
        /// The name of the frame type.
        frame: &'static str,
        /// What was wrong.
        detail: String,
    },
}

impl FrameError {
    pub(crate) fn bad_body(frame: &'static str, detail: impl Into<String>) -> FrameError {
        FrameError::BadBody {
            frame,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FrameError::ZeroLength => f.write_str("frame length is zero"),
            FrameError::UnknownType(kind) => write!(f, "unknown frame type {kind}"),
            FrameError::TooLarge { kind, len, max } => write!(
                f,
                "frame of type {kind} has length {len}, over the limit of {max}"
            ),
            FrameError::BadBody { frame, detail } => write!(f, "bad {frame} frame: {detail}"),
        }
    }
}

impl std::error::Error for FrameError {}

/// One frame: its type byte and its body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    /// The type byte.
    pub kind: u8,
    /// The body. It owns its memory: nothing else is kept alive by it.
    pub body: Bytes,
}

/// A client's hello: the body of the first `PING` after the preface, when
/// it is one.
///
/// A server of version 2 or more answers it with its own hello, a
/// [`HELLO`] frame. A server of version 1 answers it with a `PONG`, as it
/// answers any ping, and the client takes that to mean version 1 and no
/// capabilities.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ClientHello {
    /// The version the client speaks, 1 or more.
    pub version: u8,
    /// The capabilities it has: [`CAP_BATCHES`], [`CAP_NOT_LEADER`],
    /// [`CAP_PROMISE`], [`CAP_MARKS`], [`CAP_WITHHELD`], [`CAP_MOVED`],
    /// [`CAP_REPLY_ERASED`], and bits a later version defines, which a server
    /// ignores.
    pub capabilities: u32,
    /// The largest frame it takes, as a frame's length field.
    pub max_frame: u32,
}

impl ClientHello {
    /// The body of the `PING` that carries the hello.
    pub fn encode(&self) -> [u8; CLIENT_HELLO_LEN] {
        let mut body = [0u8; CLIENT_HELLO_LEN];
        body[..4].copy_from_slice(&HELLO_MAGIC);
        body[4] = self.version;
        body[5..9].copy_from_slice(&self.capabilities.to_le_bytes());
        body[9..13].copy_from_slice(&self.max_frame.to_le_bytes());
        body
    }

    /// Reads a client's hello from the body of a `PING`, or returns `None`
    /// if the body is not one: shorter than [`CLIENT_HELLO_LEN`], without
    /// [`HELLO_MAGIC`], or naming version 0. Bytes after the hello are
    /// ignored, for a later version to use.
    pub fn parse(body: &[u8]) -> Option<ClientHello> {
        if body.len() < CLIENT_HELLO_LEN || body[..4] != HELLO_MAGIC || body[4] == 0 {
            return None;
        }
        let u32_at =
            |at: usize| u32::from_le_bytes([body[at], body[at + 1], body[at + 2], body[at + 3]]);
        Some(ClientHello {
            version: body[4],
            capabilities: u32_at(5),
            max_frame: u32_at(9),
        })
    }
}

/// The ids of the fields of a server's hello.
const FIELD_MAX_FRAME: u64 = 1;
const FIELD_MAX_BLOB_FRAME: u64 = 2;
const FIELD_MAX_BATCH_FRAME: u64 = 3;
const FIELD_MAX_BATCH: u64 = 4;
const FIELD_MAX_IN_FLIGHT: u64 = 5;
const FIELD_MAX_SUBSCRIPTIONS: u64 = 6;
const FIELD_PARTITIONS: u64 = 9;
const FIELD_ROUTING: u64 = 10;
const FIELD_IDLE_TIMEOUT: u64 = 11;
const FIELD_PARTITION_RULE: u64 = 12;
const FIELD_CLUSTER_ID: u64 = 13;

/// A server's hello: the body of a [`HELLO`] frame.
///
/// Each limit is the server's setting of the same name, or `None` if the
/// hello does not carry it. Field ids 1 to 6 carry them, in the order of
/// the fields here, each as an unsigned LEB128 integer; id 7 is kept for the
/// largest payload of a message, and id 8 is unused (field 9 already carries
/// the partition count for partition-affine clients). Id 9 carries the
/// number of partitions and id 11 the idle timeout, each as one integer.
/// Id 10 carries how keys are placed: the scheme's byte and then its key
/// tag `0` with no trailing bytes for [`PartitionRule::WholeKey`], or tag
/// `1`, `separator`, `fields` (`1..=4`) for [`PartitionRule::Prefix`]. Id 13
/// carries the non-zero `cluster_id` of a formatted replication group node as
/// one unsigned LEB128 integer.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ServerHello {
    /// The version the server speaks, 2 or more.
    pub version: u8,
    /// The capabilities it has: [`CAP_BATCHES`], [`CAP_NOT_LEADER`],
    /// [`CAP_PROMISE`], [`CAP_MARKS`], [`CAP_WITHHELD`], [`CAP_MOVED`],
    /// [`CAP_REPLY_ERASED`], and bits a later version defines, which a client
    /// ignores.
    pub capabilities: u32,
    /// The largest `MESSAGE` frame it takes.
    pub max_frame: Option<u64>,
    /// The largest `STORE_BLOB` frame it takes.
    pub max_blob_frame: Option<u64>,
    /// The largest `MESSAGE_BATCH` frame it takes.
    pub max_batch_frame: Option<u64>,
    /// The most messages a `MESSAGE_BATCH` may carry.
    pub max_batch: Option<u64>,
    /// The most requests that may wait for their answers at once.
    pub max_in_flight: Option<u64>,
    /// The most subscriptions the connection may have.
    pub max_subscriptions: Option<u64>,
    /// The number of partitions keys are placed on.
    pub partitions: Option<u64>,
    /// How keys are placed on the partitions, where the server's listener
    /// tells it: with it and [`partitions`](Self::partitions) a client can
    /// tell which partition a key is in. A scheme this version does not
    /// know, or a key of another length than its scheme's, is taken as not
    /// told.
    pub routing: Option<RoutingHash>,
    /// How long the server lets the connection go without a complete frame
    /// from the client before it closes it, in milliseconds. A client that
    /// is not told takes it to be 60 seconds.
    pub idle_timeout_ms: Option<u64>,
    /// How a routing key is turned into its placement key, where the server's
    /// listener tells routing. Absent from servers before partition rules
    /// existed, which use [`PartitionRule::WholeKey`].
    pub partition_rule: Option<PartitionRule>,
    /// The non-zero fleet identity of a formatted replication group node, or
    /// `None` on standalone or unformatted servers.
    pub cluster_id: Option<u64>,
}

impl ServerHello {
    /// The hello of a server that speaks this crate's version and has its
    /// capabilities, announcing no limits.
    pub fn new() -> ServerHello {
        ServerHello {
            version: crate::VERSION,
            capabilities: CAPABILITIES,
            max_frame: None,
            max_blob_frame: None,
            max_batch_frame: None,
            max_batch: None,
            max_in_flight: None,
            max_subscriptions: None,
            partitions: None,
            routing: None,
            idle_timeout_ms: None,
            partition_rule: None,
            cluster_id: None,
        }
    }

    /// The partition rule announced by the server, defaulting to
    /// [`PartitionRule::WholeKey`] when field 12 was omitted.
    pub fn effective_partition_rule(&self) -> PartitionRule {
        self.partition_rule.unwrap_or_default()
    }

    /// The fields that are one integer each, but the idle timeout: those
    /// before the placement.
    fn fields(&self) -> [(u64, Option<u64>); 7] {
        [
            (FIELD_MAX_FRAME, self.max_frame),
            (FIELD_MAX_BLOB_FRAME, self.max_blob_frame),
            (FIELD_MAX_BATCH_FRAME, self.max_batch_frame),
            (FIELD_MAX_BATCH, self.max_batch),
            (FIELD_MAX_IN_FLIGHT, self.max_in_flight),
            (FIELD_MAX_SUBSCRIPTIONS, self.max_subscriptions),
            (FIELD_PARTITIONS, self.partitions),
        ]
    }

    /// Reads a server's hello from the body of a [`HELLO`] frame. A field
    /// whose id this version does not know is skipped; one that is cut
    /// short, or a known field other than 10 (`routing`) and 12
    /// (`partition_rule`) whose bytes are not one integer, is an error. A
    /// placement (field 10) of a scheme this version does not know, or whose
    /// key is not as long as its scheme's, is taken as not told. A partition
    /// rule (field 12) that is empty, names an unknown rule tag, has the
    /// wrong length for its tag, or carries a prefix field count outside
    /// `1..=4` is an error.
    pub fn parse(body: &[u8]) -> Result<ServerHello, FrameError> {
        const NAME: &str = "HELLO";
        if body.len() < 5 {
            return Err(FrameError::bad_body(
                NAME,
                "shorter than a version and capabilities",
            ));
        }
        if body[0] < 2 {
            return Err(FrameError::bad_body(
                NAME,
                format!("version {} has no hello", body[0]),
            ));
        }
        let mut hello = ServerHello {
            version: body[0],
            capabilities: u32::from_le_bytes([body[1], body[2], body[3], body[4]]),
            ..ServerHello::new()
        };
        let mut at = 5;
        while at < body.len() {
            let cut = || FrameError::bad_body(NAME, "a field is cut short");
            let refused = |why: VarRefusal| match why {
                VarRefusal::EndsFirst => cut(),
                VarRefusal::NotShortest => {
                    FrameError::bad_body(NAME, "a field's id or length is not in its shortest form")
                }
                VarRefusal::Past64 => {
                    FrameError::bad_body(NAME, "a field's id or length is past 64 bits")
                }
            };
            let (id, used) = read_var(&body[at..]).map_err(refused)?;
            at += used;
            let (len, used) = read_var(&body[at..]).map_err(refused)?;
            at += used;
            if len > (body.len() - at) as u64 {
                return Err(cut());
            }
            let value = &body[at..at + len as usize];
            at += len as usize;
            let slot = match id {
                FIELD_MAX_FRAME => &mut hello.max_frame,
                FIELD_MAX_BLOB_FRAME => &mut hello.max_blob_frame,
                FIELD_MAX_BATCH_FRAME => &mut hello.max_batch_frame,
                FIELD_MAX_BATCH => &mut hello.max_batch,
                FIELD_MAX_IN_FLIGHT => &mut hello.max_in_flight,
                FIELD_MAX_SUBSCRIPTIONS => &mut hello.max_subscriptions,
                FIELD_PARTITIONS => &mut hello.partitions,
                FIELD_IDLE_TIMEOUT => &mut hello.idle_timeout_ms,
                FIELD_ROUTING => {
                    // The scheme's byte, then its key.
                    hello.routing = value
                        .split_first()
                        .and_then(|(&scheme, key)| RoutingHash::from_parts(scheme, key));
                    continue;
                }
                FIELD_PARTITION_RULE => {
                    let rule = value
                        .split_first()
                        .and_then(|(&tag, rest)| PartitionRule::from_wire_parts(tag, rest))
                        .ok_or_else(|| {
                            FrameError::bad_body(
                                NAME,
                                format!("field {id} is not a valid partition rule"),
                            )
                        })?;
                    hello.partition_rule = Some(rule);
                    continue;
                }
                FIELD_CLUSTER_ID => match get_var(value) {
                    Some((v, used)) if used == value.len() && v != 0 => {
                        hello.cluster_id = Some(v);
                        continue;
                    }
                    Some((0, used)) if used == value.len() => {
                        return Err(FrameError::bad_body(
                            NAME,
                            "field 13 cluster_id must be non-zero",
                        ));
                    }
                    _ => {
                        return Err(FrameError::bad_body(
                            NAME,
                            format!("field {id} is not one integer"),
                        ));
                    }
                },
                // A field of a later version.
                _ => continue,
            };
            match get_var(value) {
                Some((v, used)) if used == value.len() => *slot = Some(v),
                _ => {
                    return Err(FrameError::bad_body(
                        NAME,
                        format!("field {id} is not one integer"),
                    ));
                }
            }
        }
        Ok(hello)
    }
}

impl Default for ServerHello {
    fn default() -> ServerHello {
        ServerHello::new()
    }
}

/// Appends a [`HELLO`] frame that carries `hello` to `out`.
///
/// Validates [`ServerHello::partition_rule`] and [`ServerHello::cluster_id`]
/// before writing so `out` is left untouched on error.
pub fn put_server_hello(out: &mut Vec<u8>, hello: &ServerHello) -> Result<(), FrameError> {
    if hello.cluster_id == Some(0) {
        return Err(FrameError::bad_body(
            "HELLO",
            "field 13: cluster_id must be non-zero",
        ));
    }
    let encoded_rule = hello
        .partition_rule
        .map(|rule| {
            rule.to_wire_bytes()
                .map_err(|err| FrameError::bad_body("HELLO", format!("field 12: {err}")))
        })
        .transpose()?;
    let start = begin(out, HELLO);
    out.push(hello.version);
    out.extend_from_slice(&hello.capabilities.to_le_bytes());
    for (id, value) in hello.fields() {
        put_field(out, id, value);
    }
    if let Some(placement) = &hello.routing {
        // A key of at most 16 bytes after the scheme's byte: its length
        // fits in one byte.
        let key = placement.key();
        out.push(FIELD_ROUTING as u8);
        out.push(1 + key.len() as u8);
        out.push(placement.scheme());
        out.extend_from_slice(key);
    }
    put_field(out, FIELD_IDLE_TIMEOUT, hello.idle_timeout_ms);
    if let Some((bytes, len)) = encoded_rule {
        out.push(FIELD_PARTITION_RULE as u8);
        out.push(len as u8);
        out.extend_from_slice(&bytes[..len]);
    }
    put_field(out, FIELD_CLUSTER_ID, hello.cluster_id);
    end(out, start, 1 + MAX_HELLO)
}

/// Appends a field of a server's hello that is one integer, if it has a
/// value.
fn put_field(out: &mut Vec<u8>, id: u64, value: Option<u64>) {
    if let Some(value) = value {
        // Every id is below 128 and every value takes at most 10 bytes, so
        // each fits in one byte.
        let len = (u64::BITS - value.leading_zeros()).div_ceil(7).max(1);
        out.push(id as u8);
        out.push(len as u8);
        put_var(out, value);
    }
}

/// Formats an unsigned LEB128 decoding failure as a [`FrameError::BadBody`].
fn var_error(frame: &'static str, field: &'static str, why: VarRefusal) -> FrameError {
    let what = match why {
        VarRefusal::EndsFirst => "is cut short",
        VarRefusal::NotShortest => "is not in its shortest form",
        VarRefusal::Past64 => "is past 64 bits",
    };
    FrameError::bad_body(frame, format!("{field} {what}"))
}

/// A server's answer to [`ATTACH`]: the body of an [`ATTACHED`] frame.
///
/// When `refusal` is `None` (wire status byte `0`), the connection is attached
/// to `partition` and any announced fields (`1..=4`, matching [`HELLO`]'s ids)
/// tighten the inbound limits from this frame on. When `refusal` is `Some`,
/// the connection remains an ordinary connection with its hello limits.
/// Unknown field ids are skipped by length.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Attached {
    /// `None` for wire code `0` (attached), or `Some(code)` for a refusal code.
    pub refusal: Option<RefusalCode>,
    /// The partition id requested by the client's [`ATTACH`] frame.
    pub partition: PartitionId,
    /// Attached `max_frame` limit (field 1), if announced.
    pub max_frame: Option<u64>,
    /// Attached `max_blob_frame` limit (field 2; `0` disallows blobs), if
    /// announced.
    pub max_blob_frame: Option<u64>,
    /// Attached `max_batch_frame` limit (field 3), if announced.
    pub max_batch_frame: Option<u64>,
    /// Attached `max_batch` limit (field 4), if announced.
    pub max_batch: Option<u64>,
}

impl Attached {
    /// A successful [`ATTACHED`] answer carrying `limits` in fields 1 to 4.
    pub fn ok(partition: PartitionId, limits: FrameLimits) -> Attached {
        Attached {
            refusal: None,
            partition,
            max_frame: Some(limits.max_frame as u64),
            max_blob_frame: Some(limits.max_blob_frame as u64),
            max_batch_frame: Some(limits.max_batch_frame as u64),
            max_batch: Some(limits.max_batch as u64),
        }
    }

    /// A refused [`ATTACHED`] answer with no limit overrides.
    pub fn refused(partition: PartitionId, code: RefusalCode) -> Attached {
        Attached {
            refusal: Some(code),
            partition,
            max_frame: None,
            max_blob_frame: None,
            max_batch_frame: None,
            max_batch: None,
        }
    }

    /// Whether the server accepted the attach request (status byte `0`).
    pub fn is_ok(&self) -> bool {
        self.refusal.is_none()
    }

    /// Parses the body of an [`ATTACHED`] frame.
    ///
    /// Wire byte `0` decodes to `refusal: None`; any unknown non-zero byte
    /// decodes to `Some(RefusalCode::Unknown)`. Unknown TLV field ids are
    /// skipped by length. Truncated fields, non-shortest varints, values past
    /// 64 bits, partition ids past 32 bits, or malformed known fields fail
    /// with [`FrameError::BadBody`].
    pub fn parse(body: &[u8]) -> Result<Attached, FrameError> {
        const NAME: &str = "ATTACHED";
        let Some((&code, rest)) = body.split_first() else {
            return Err(FrameError::bad_body(NAME, "missing status code"));
        };
        let refusal = RefusalCode::from_wire(code);
        let (raw_part, used) = read_var(rest).map_err(|why| var_error(NAME, "partition", why))?;
        let partition = PartitionId::try_from(raw_part)
            .map_err(|_| FrameError::bad_body(NAME, "partition number is past 32 bits"))?;
        let mut attached = Attached {
            refusal,
            partition,
            max_frame: None,
            max_blob_frame: None,
            max_batch_frame: None,
            max_batch: None,
        };
        let mut at = 1 + used;
        while at < body.len() {
            let (id, used) =
                read_var(&body[at..]).map_err(|why| var_error(NAME, "a field's id", why))?;
            at += used;
            let (len, used) =
                read_var(&body[at..]).map_err(|why| var_error(NAME, "a field's length", why))?;
            at += used;
            if len > (body.len() - at) as u64 {
                return Err(FrameError::bad_body(NAME, "a field is cut short"));
            }
            let value = &body[at..at + len as usize];
            at += len as usize;
            let slot = match id {
                FIELD_MAX_FRAME => &mut attached.max_frame,
                FIELD_MAX_BLOB_FRAME => &mut attached.max_blob_frame,
                FIELD_MAX_BATCH_FRAME => &mut attached.max_batch_frame,
                FIELD_MAX_BATCH => &mut attached.max_batch,
                // A field of a later version.
                _ => continue,
            };
            match read_var(value) {
                Ok((v, used)) if used == value.len() => *slot = Some(v),
                _ => {
                    return Err(FrameError::bad_body(
                        NAME,
                        format!("field {id} is not one integer"),
                    ));
                }
            }
        }
        Ok(attached)
    }
}

/// Appends a client-to-server [`ATTACH`] frame naming `partition` to `out`.
pub fn put_attach(out: &mut Vec<u8>, partition: PartitionId) -> Result<(), FrameError> {
    let start = begin(out, ATTACH);
    put_var(out, u64::from(partition));
    end(out, start, 1 + MAX_ATTACH)
}

/// Appends a server-to-client [`ATTACHED`] frame carrying `attached` to `out`.
pub fn put_attached(out: &mut Vec<u8>, attached: &Attached) -> Result<(), FrameError> {
    let start = begin(out, ATTACHED);
    let code = attached.refusal.map_or(0u8, |c| c as u8);
    out.push(code);
    put_var(out, u64::from(attached.partition));
    for (id, value) in [
        (FIELD_MAX_FRAME, attached.max_frame),
        (FIELD_MAX_BLOB_FRAME, attached.max_blob_frame),
        (FIELD_MAX_BATCH_FRAME, attached.max_batch_frame),
        (FIELD_MAX_BATCH, attached.max_batch),
    ] {
        put_field(out, id, value);
    }
    end(out, start, 1 + MAX_ATTACHED)
}

/// Parses the body of a client-to-server [`ATTACH`] frame.
fn parse_attach(body: &[u8]) -> Result<PartitionId, FrameError> {
    const NAME: &str = "ATTACH";
    let (raw, used) = read_var(body).map_err(|why| var_error(NAME, "partition", why))?;
    if used != body.len() {
        return Err(FrameError::bad_body(
            NAME,
            format!("trailing bytes after partition: {}", body.len() - used),
        ));
    }
    PartitionId::try_from(raw)
        .map_err(|_| FrameError::bad_body(NAME, "partition number is past 32 bits"))
}

/// What a decoder that takes frames that are too large returns: see
/// [`FrameDecoder::taking_oversize`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Item {
    /// A frame, as [`FrameDecoder::decode`] returns it.
    Frame(Frame),
    /// A `MESSAGE` or a `STORE_BLOB` longer than its limit, which was
    /// discarded as it arrived.
    Oversize {
        /// Its type.
        kind: u8,
        /// Its length.
        len: usize,
        /// The limit it is over.
        max: usize,
        /// The first bytes of its body, up to 12.
        head: Bytes,
    },
    /// A frame the receiver chose to pass over while it arrived (see
    /// [`FrameDecoder::pass_over`]), which has now all come.
    PassedOver {
        /// Its length.
        len: usize,
    },
}

/// A frame the decoder discards as it arrives.
#[derive(Copy, Clone, Debug)]
struct Skip {
    /// How many bytes of its body are still to come.
    left: usize,
    /// Its length.
    len: usize,
    /// The limit it is over, if it is too large; `None` for a frame of a
    /// type that may be skipped, or one passed over.
    over: Option<usize>,
    /// Passed over by the receiver as it arrived.
    passed: bool,
    /// The first bytes of its body, of a frame that is too large.
    head: [u8; OVERSIZE_HEAD],
    head_len: usize,
}

/// Turns a stream of bytes into frames.
///
/// The bytes may arrive in pieces of any size. The decoder holds at most one
/// unfinished frame, checks a frame's length against the limit for its type
/// before it keeps any of the body, and sets memory aside only as the body
/// arrives, so a peer cannot make it hold more than it has actually sent.
///
/// A frame of a type the decoder does not know, of the class a receiver may
/// skip ([`is_skippable`]), and no longer than `max_frame`, is discarded as
/// it arrives and returned with an empty body. A frame of a type it does not
/// know of the other class is an error.
///
/// After an error the decoder is finished: every later call returns the same
/// error.
#[derive(Debug)]
pub struct FrameDecoder {
    direction: Direction,
    limits: FrameLimits,
    /// Whether frame type 9 (`ATTACH` / `ATTACHED`) is recognized; connections
    /// disable it until [`CAP_AFFINE`] is negotiated.
    allow_attach: bool,
    /// Whether a `MESSAGE` or `STORE_BLOB` that is too large is discarded
    /// rather than an error.
    oversize: bool,
    /// Whether a `STORE_BLOB` that is too large has been discarded: a
    /// second is an error.
    blob_passed_over: bool,
    header: [u8; HEADER_LEN],
    /// How many header bytes have been gathered.
    have: usize,
    /// The body length of the frame being gathered, once its header is whole.
    need: usize,
    body: Vec<u8>,
    /// The frame being discarded, once its header is whole.
    skip: Option<Skip>,
    failed: Option<FrameError>,
}

impl FrameDecoder {
    /// A decoder for frames travelling in `direction`, held to `limits`.
    pub fn new(direction: Direction, limits: FrameLimits) -> FrameDecoder {
        FrameDecoder {
            direction,
            limits,
            allow_attach: true,
            oversize: false,
            blob_passed_over: false,
            header: [0; HEADER_LEN],
            have: 0,
            need: 0,
            body: Vec::new(),
            skip: None,
            failed: None,
        }
    }

    /// Controls whether frame type 9 (`ATTACH` / `ATTACHED`) is recognized.
    /// When `false`, type 9 fails at the header with [`FrameError::UnknownType`].
    pub fn with_attach(mut self, allow: bool) -> FrameDecoder {
        self.allow_attach = allow;
        self
    }

    /// Updates whether frame type 9 (`ATTACH` / `ATTACHED`) is recognized.
    pub fn set_allow_attach(&mut self, allow: bool) {
        self.allow_attach = allow;
    }

    /// Replaces the decoder's frame limits between frames (for example, once a
    /// connection attaches to a partition).
    pub fn set_limits(&mut self, limits: FrameLimits) {
        debug_assert!(!self.is_mid_frame(), "limits changed mid-frame");
        self.limits = limits;
    }

    /// The same decoder, except that a `MESSAGE` longer than its limit, but
    /// no longer than [`OVERSIZE_FACTOR`] times it, and the first
    /// `STORE_BLOB` longer than its limit, but no longer than
    /// [`BLOB_OVERSIZE_FACTOR`] times it, are discarded as they arrive and
    /// returned as [`Item::Oversize`] by [`decode_item`](Self::decode_item),
    /// so that the request can be refused alone.
    pub(crate) fn taking_oversize(mut self) -> FrameDecoder {
        self.oversize = true;
        self
    }

    /// Takes bytes from the front of `input` and returns the next frame, if
    /// they complete one.
    ///
    /// When a frame is returned, `input` is left just past it, so call again
    /// to get the frames behind it. When `None` is returned, all of `input`
    /// has been taken and more bytes are needed.
    pub fn decode(&mut self, input: &mut &[u8]) -> Result<Option<Frame>, FrameError> {
        match self.decode_item(input)? {
            None => Ok(None),
            Some(Item::Frame(frame)) => Ok(Some(frame)),
            // Only a decoder that takes frames that are too large returns
            // one, and it is read with `decode_item`.
            Some(Item::Oversize { kind, len, max, .. }) => {
                let error = FrameError::TooLarge { kind, len, max };
                self.failed = Some(error.clone());
                Err(error)
            }
            // Only a frame the receiver passed over, with
            // `pass_over`, which reads with `decode_item`.
            Some(Item::PassedOver { .. }) => self.decode(input),
        }
    }

    /// As [`decode`](Self::decode), and returns a frame that is too large
    /// as an [`Item::Oversize`] if the decoder takes such frames.
    pub(crate) fn decode_item(&mut self, input: &mut &[u8]) -> Result<Option<Item>, FrameError> {
        if let Some(error) = &self.failed {
            return Err(error.clone());
        }
        let result = self.step(input);
        if let Err(error) = &result {
            self.failed = Some(error.clone());
            self.have = 0;
            self.body = Vec::new();
            self.skip = None;
        }
        result
    }

    /// Whether a frame of `kind` with length `len`, over its limit `max`, is
    /// discarded rather than an error.
    fn takes_oversize(&self, kind: u8, len: usize, max: usize) -> bool {
        if !self.oversize || self.direction != Direction::ToServer {
            return false;
        }
        match kind {
            MESSAGE => len <= max.saturating_mul(OVERSIZE_FACTOR),
            // On an attached connection (`max_blob_frame == 0`), discard small
            // `STORE_BLOB` frames up to `4 * max_frame` without allocating the
            // body so the carrier can read the request id and refuse `Unsupported`.
            STORE_BLOB if max == 0 => len <= self.limits.max_frame.saturating_mul(OVERSIZE_FACTOR),
            STORE_BLOB if !self.blob_passed_over => len <= max.saturating_mul(BLOB_OVERSIZE_FACTOR),
            _ => false,
        }
    }

    /// Discards what has arrived of the frame being skipped, and returns it
    /// once it has all arrived.
    fn discard(&mut self, input: &mut &[u8]) -> Option<Item> {
        let skip = self.skip.as_mut()?;
        let take = skip.left.min(input.len());
        if skip.over.is_some() {
            let keep = (OVERSIZE_HEAD - skip.head_len).min(take);
            skip.head[skip.head_len..skip.head_len + keep].copy_from_slice(&input[..keep]);
            skip.head_len += keep;
        }
        skip.left -= take;
        *input = &input[take..];
        if skip.left > 0 {
            return None;
        }
        let skip = self.skip.take()?;
        self.have = 0;
        let kind = self.header[4];
        if skip.passed {
            return Some(Item::PassedOver { len: skip.len });
        }
        Some(match skip.over {
            None => Item::Frame(Frame {
                kind,
                body: Bytes::new(),
            }),
            Some(max) => Item::Oversize {
                kind,
                len: skip.len,
                max,
                head: Bytes::copy_from_slice(&skip.head[..skip.head_len]),
            },
        })
    }

    fn step(&mut self, input: &mut &[u8]) -> Result<Option<Item>, FrameError> {
        if self.have < HEADER_LEN {
            let take = (HEADER_LEN - self.have).min(input.len());
            self.header[self.have..self.have + take].copy_from_slice(&input[..take]);
            self.have += take;
            *input = &input[take..];
            if self.have < 4 {
                return Ok(None);
            }
            let [a, b, c, d, kind] = self.header;
            let len = u32::from_le_bytes([a, b, c, d]) as usize;
            if len == 0 {
                return Err(FrameError::ZeroLength);
            }
            if self.have < HEADER_LEN {
                return Ok(None);
            }
            let max = limit_for(self.direction, &self.limits, kind, self.allow_attach)
                .ok_or(FrameError::UnknownType(kind))?;
            if len > max && !self.takes_oversize(kind, len, max) {
                return Err(FrameError::TooLarge { kind, len, max });
            }
            if len > max && kind == STORE_BLOB && max > 0 {
                self.blob_passed_over = true;
            }
            if len > max || is_skippable(kind) {
                // Discarded as it arrives: a frame that is too large, or of
                // a type this side does not know.
                self.skip = Some(Skip {
                    left: len - 1,
                    len,
                    over: (len > max).then_some(max),
                    passed: false,
                    head: [0; OVERSIZE_HEAD],
                    head_len: 0,
                });
            } else {
                self.need = len - 1;
                if input.len() >= self.need {
                    // The whole body is here: copy it once, straight into
                    // the frame.
                    let body = Bytes::copy_from_slice(&input[..self.need]);
                    *input = &input[self.need..];
                    self.have = 0;
                    return Ok(Some(Item::Frame(Frame { kind, body })));
                }
                let reserve = self.need.min(input.len().max(MIN_BODY_RESERVE));
                self.body = Vec::with_capacity(reserve);
            }
        }
        if self.skip.is_some() {
            return Ok(self.discard(input));
        }
        let take = (self.need - self.body.len()).min(input.len());
        if self.body.capacity() - self.body.len() < take {
            // Grow by doubling, but never past the size of the frame.
            let target = self
                .body
                .capacity()
                .saturating_mul(2)
                .max(self.body.len() + take)
                .min(self.need);
            self.body.reserve_exact(target - self.body.len());
        }
        self.body.extend_from_slice(&input[..take]);
        *input = &input[take..];
        if self.body.len() < self.need {
            return Ok(None);
        }
        self.have = 0;
        Ok(Some(Item::Frame(Frame {
            kind: self.header[4],
            body: Bytes::from(std::mem::take(&mut self.body)),
        })))
    }

    /// Whether part of a frame has arrived and the rest has not. If the
    /// stream ends now, the frame was cut short.
    pub fn is_mid_frame(&self) -> bool {
        self.have != 0
    }

    /// The type of the frame whose body is being kept as it arrives, and
    /// what has arrived of the body: `None` between frames, while a header
    /// is arriving, and for a frame that is being discarded.
    pub(crate) fn arriving(&self) -> Option<(u8, &[u8])> {
        (self.have == HEADER_LEN && self.skip.is_none() && self.failed.is_none())
            .then(|| (self.header[4], &self.body[..]))
    }

    /// Lets go of what has arrived of the frame whose body is being kept,
    /// and discards the rest of it as it arrives, as a frame too large is
    /// discarded. Once it has all come, [`decode_item`](Self::decode_item)
    /// returns [`Item::PassedOver`]. Does nothing where no body is being
    /// kept.
    pub(crate) fn pass_over(&mut self) {
        if self.arriving().is_none() {
            return;
        }
        let left = self.need - self.body.len();
        self.body = Vec::new();
        self.skip = Some(Skip {
            left,
            len: self.need + 1,
            over: None,
            passed: true,
            head: [0; OVERSIZE_HEAD],
            head_len: 0,
        });
    }

    /// How many bytes of an unfinished frame the decoder holds.
    pub fn buffered(&self) -> usize {
        self.have + self.body.len() + self.skip.map_or(0, |skip| skip.head_len)
    }
}

/// A frame a client sends, decoded.
// A message is by far the most common frame, so it is kept inline: putting
// it behind a pointer would cost an allocation for every request.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientFrame {
    /// A gateway message. Its `early`, `principal` and `tenant` fields are
    /// never read from the wire.
    Message(Message),
    /// A blob to store.
    StoreBlob {
        /// The request id the outcome will carry.
        request: RequestId,
        /// The credential presented with it, for the gateway's checks.
        credential: Bytes,
        /// The blob's content.
        data: Bytes,
    },
    /// A request for a stored blob.
    LoadBlob {
        /// The request id the outcome will carry.
        request: RequestId,
        /// The credential presented with it, for the gateway's checks.
        credential: Bytes,
        /// The blob asked for.
        blob: BlobRef,
    },
    /// A ping. The server echoes the body in a `PONG`.
    Ping(Bytes),
    /// Many gateway messages, in the order they were sent. Their `early`,
    /// `principal` and `tenant` fields are never read from the wire, and a
    /// message without a credential of its own is to be sent with
    /// `credential`.
    MessageBatch {
        /// The credential the batch's messages share.
        credential: Bytes,
        /// The messages, at least one.
        messages: Vec<Message>,
    },
    /// A request to attach this connection to one partition's serving thread
    /// (frame type 9, sent only when [`CAP_AFFINE`] is in use).
    Attach {
        /// The target partition id.
        partition: PartitionId,
    },
}

impl ClientFrame {
    /// Decodes a frame that travelled from a client to a server, with the
    /// default limits for a batch: see [`ClientFrame::parse_with`].
    pub fn parse(frame: Frame) -> Result<ClientFrame, FrameError> {
        ClientFrame::parse_with(frame, &FrameLimits::default())
    }

    /// Decodes a frame that travelled from a client to a server. A batch is
    /// held to `limits`: it carries between 1 and `max_batch` messages, and
    /// each is no longer than the body of a `MESSAGE` frame.
    ///
    /// A batch is decoded whole or not at all. Its layout is checked first,
    /// its count and the length of every entry, before anything is set
    /// aside for its messages.
    pub fn parse_with(frame: Frame, limits: &FrameLimits) -> Result<ClientFrame, FrameError> {
        let body = frame.body;
        match frame.kind {
            MESSAGE => codec::decode_message(&body)
                .map(ClientFrame::Message)
                .map_err(|e| FrameError::bad_body("MESSAGE", e.0)),
            STORE_BLOB => {
                if body.len() < 10 {
                    return Err(FrameError::bad_body(
                        "STORE_BLOB",
                        "shorter than a request id and a credential length",
                    ));
                }
                let end = 10 + u16_at(&body, 8);
                if body.len() < end {
                    return Err(FrameError::bad_body(
                        "STORE_BLOB",
                        "shorter than its credential",
                    ));
                }
                Ok(ClientFrame::StoreBlob {
                    request: u64_at(&body, 0),
                    credential: body.slice(10..end),
                    data: body.slice(end..),
                })
            }
            LOAD_BLOB => {
                let fixed = LOAD_BLOB_MIN - 1;
                let want = if body.len() < fixed {
                    fixed
                } else {
                    fixed + u16_at(&body, fixed - 2)
                };
                if body.len() != want {
                    return Err(FrameError::bad_body(
                        "LOAD_BLOB",
                        format!("body is {} bytes, not {want}", body.len()),
                    ));
                }
                let mut hash = [0u8; 32];
                hash.copy_from_slice(&body[8..40]);
                Ok(ClientFrame::LoadBlob {
                    request: u64_at(&body, 0),
                    credential: body.slice(fixed..),
                    blob: BlobRef {
                        hash,
                        len: u64_at(&body, 40),
                    },
                })
            }
            PING => {
                if body.len() > MAX_PING {
                    return Err(FrameError::bad_body(
                        "PING",
                        format!("body is {} bytes, over {MAX_PING}", body.len()),
                    ));
                }
                Ok(ClientFrame::Ping(body))
            }
            MESSAGE_BATCH => {
                let (credential, entries) = message_batch(body, limits)?;
                let mut messages = Vec::with_capacity(entries.left);
                for (i, entry) in entries.enumerate() {
                    let message = codec::decode_message(&entry).map_err(|e| {
                        FrameError::bad_body("MESSAGE_BATCH", format!("message {i}: {}", e.0))
                    })?;
                    messages.push(message);
                }
                Ok(ClientFrame::MessageBatch {
                    credential,
                    messages,
                })
            }
            ATTACH => parse_attach(&body).map(|partition| ClientFrame::Attach { partition }),
            kind => Err(FrameError::UnknownType(kind)),
        }
    }
}

/// The request id and the credential at the front of the body of a
/// `STORE_BLOB`, once `body`, what has arrived of it, holds them.
pub(crate) fn store_blob_head(body: &[u8]) -> Option<(RequestId, &[u8])> {
    if body.len() < 10 {
        return None;
    }
    let end = 10 + u16_at(body, 8);
    (body.len() >= end).then(|| (u64_at(body, 0), &body[10..end]))
}

/// Checks the layout of the body of a `MESSAGE_BATCH` against `limits`, and
/// returns its shared credential and its entries.
fn message_batch(body: Bytes, limits: &FrameLimits) -> Result<(Bytes, Entries), FrameError> {
    const NAME: &str = "MESSAGE_BATCH";
    if body.len() < 4 {
        return Err(FrameError::bad_body(
            NAME,
            "shorter than a count and a credential length",
        ));
    }
    let count = batch_count(NAME, u16_at(&body, 0), limits)?;
    let from = 4 + u16_at(&body, 2);
    if body.len() < from {
        return Err(FrameError::bad_body(NAME, "shorter than its credential"));
    }
    let max = limits.max_frame.saturating_sub(1);
    let credential = body.slice(4..from);
    let entries = Entries::check(NAME, body, from, count, max)?;
    Ok((credential, entries))
}

/// A message as the server takes it: decoded, or, if it is of a kind or
/// carries a flag this version does not know, the request id to refuse.
pub(crate) type Taken = Result<Message, RequestId>;

/// A frame from a client as the server takes it.
///
/// It is read as [`ClientFrame::parse_with`] reads it, but a message of a
/// kind or with a flag that must be understood, that this version does not
/// know, is refused alone rather than ending the connection, alone or in a
/// batch (D257 holds for everything else). A body that cannot be read at
/// all still ends it.
pub(crate) enum Received {
    /// A frame other than a message or a batch.
    Frame(ClientFrame),
    /// A `MESSAGE`.
    Message(Taken),
    /// A `MESSAGE_BATCH`: its shared credential and its messages, in order.
    Batch {
        credential: Bytes,
        messages: Vec<Taken>,
    },
}

/// Reads a frame from a client as the server takes it: see [`Received`].
/// `promised` says whether [`CAP_PROMISE`] is in use, so that a message's
/// promise, the incarnation of its "after" and the kinds 6 and 7 are read.
pub(crate) fn receive(
    frame: Frame,
    limits: &FrameLimits,
    promised: bool,
) -> Result<Received, FrameError> {
    let decode = |body: &Bytes| match promised {
        true => codec::decode_message_promised(body),
        false => codec::decode_message(body),
    };
    let refusable = |body: &Bytes| match promised {
        true => codec::refusable_request_promised(body),
        false => codec::refusable_request(body),
    };
    // `entry` names the entry of a batch, as the error of `parse_with` does.
    let take = |name: &'static str, entry: Option<usize>, body: &Bytes| match decode(body) {
        Ok(message) => Ok(Ok(message)),
        Err(error) => match refusable(body) {
            Some(request) => Ok(Err(request)),
            None => Err(FrameError::bad_body(
                name,
                match entry {
                    Some(i) => format!("message {i}: {}", error.0),
                    None => error.0,
                },
            )),
        },
    };
    match frame.kind {
        MESSAGE => take("MESSAGE", None, &frame.body).map(Received::Message),
        MESSAGE_BATCH => {
            let (credential, entries) = message_batch(frame.body, limits)?;
            let mut messages = Vec::with_capacity(entries.left);
            for (i, entry) in entries.enumerate() {
                messages.push(take("MESSAGE_BATCH", Some(i), &entry)?);
            }
            Ok(Received::Batch {
                credential,
                messages,
            })
        }
        _ => ClientFrame::parse_with(frame, limits).map(Received::Frame),
    }
}

/// Decodes the body of an `OUTBOUND`, or an entry of an `OUTBOUND_BATCH`
/// (`frame` names which). A reply of a tag this version does not know is
/// read as a refusal with the code `Unknown` for its request: the server
/// did something with the request, and what is not known.
pub(crate) fn read_outbound(body: &Bytes, frame: &'static str) -> Result<Outbound, FrameError> {
    codec::decode_outbound(body).or_else(|error| match codec::unknown_outbound(body) {
        Some((tag, request)) => {
            let detail = format!(
                "the server answered with a reply of kind {tag}, which this client cannot read: the outcome is unknown"
            );
            Ok(Outbound {
                request,
                reply: Reply::Refused(Refusal::new(RefusalCode::Unknown, detail)),
                promised: None,
            })
        }
        None => Err(FrameError::bad_body(frame, error.0)),
    })
}

/// Checks the count of a batch frame named `name` against `limits`.
pub(crate) fn batch_count(
    name: &'static str,
    count: usize,
    limits: &FrameLimits,
) -> Result<usize, FrameError> {
    let max = limits.batch_entries();
    if count == 0 {
        return Err(FrameError::bad_body(name, "it carries nothing"));
    }
    if count > max {
        return Err(FrameError::bad_body(
            name,
            format!("it carries {count} entries, more than the {max} allowed"),
        ));
    }
    Ok(count)
}

/// The entries of a batch frame whose layout has been checked, taken one at
/// a time from the front.
#[derive(Clone, Debug)]
struct Entries {
    body: Bytes,
    at: usize,
    left: usize,
}

impl Entries {
    /// Checks that `body` holds, from `from` on, exactly `count` entries of
    /// 1 to `max` bytes each, and nothing after the last.
    fn check(
        name: &'static str,
        body: Bytes,
        from: usize,
        count: usize,
        max: usize,
    ) -> Result<Entries, FrameError> {
        let mut at = from;
        for i in 0..count {
            let (len, used) = read_var(&body[at..]).map_err(|why| {
                let what = match why {
                    VarRefusal::EndsFirst => "is missing its length",
                    VarRefusal::NotShortest => "has a length not in its shortest form",
                    VarRefusal::Past64 => "has a length past 64 bits",
                };
                FrameError::bad_body(name, format!("entry {i} of {count} {what}"))
            })?;
            at += used;
            if len == 0 || len > max as u64 {
                return Err(FrameError::bad_body(
                    name,
                    format!("entry {i} is {len} bytes; an entry is 1 to {max} bytes"),
                ));
            }
            // The length is at most `max`, so it fits.
            let len = len as usize;
            if body.len() - at < len {
                return Err(FrameError::bad_body(
                    name,
                    format!("entry {i} of {count} is cut short"),
                ));
            }
            at += len;
        }
        if at != body.len() {
            return Err(FrameError::bad_body(
                name,
                format!("trailing bytes after the last entry: {}", body.len() - at),
            ));
        }
        Ok(Entries {
            body,
            at: from,
            left: count,
        })
    }
}

impl Iterator for Entries {
    type Item = Bytes;

    fn next(&mut self) -> Option<Bytes> {
        if self.left == 0 {
            return None;
        }
        // The layout was checked when the entries were made.
        let (len, used) = get_var(&self.body[self.at..])?;
        let start = self.at + used;
        self.at = start + len as usize;
        self.left -= 1;
        Some(self.body.slice(start..self.at))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.left, Some(self.left))
    }
}

/// An `OUTBOUND_BATCH` frame as a client receives it: the replies and pushes
/// it carries, in the order the server sent them.
///
/// [`OutboundBatch::parse`] checks the frame's layout, its count and the
/// length of every entry, and each entry is decoded as it is taken. An entry
/// that does not decode is a protocol error, as an `OUTBOUND` that does not
/// is, except an entry of a tag this version does not know, which is read
/// as a refusal with the code `Unknown` for its request.
#[derive(Clone, Debug)]
pub struct OutboundBatch {
    entries: Entries,
}

impl OutboundBatch {
    /// Checks a frame that travelled from a server to a client and holds a
    /// batch. The batch is held to `limits`: it carries between 1 and
    /// `max_batch` entries, and each is no longer than the body of an
    /// `OUTBOUND` frame.
    pub fn parse(frame: Frame, limits: &FrameLimits) -> Result<OutboundBatch, FrameError> {
        const NAME: &str = "OUTBOUND_BATCH";
        if frame.kind != OUTBOUND_BATCH {
            return Err(FrameError::UnknownType(frame.kind));
        }
        let body = frame.body;
        if body.len() < 2 {
            return Err(FrameError::bad_body(NAME, "shorter than a count"));
        }
        let count = batch_count(NAME, u16_at(&body, 0), limits)?;
        let max = limits.max_outbound().saturating_sub(1);
        let entries = Entries::check(NAME, body, 2, count, max)?;
        Ok(OutboundBatch { entries })
    }

    /// How many entries have not been taken yet.
    pub fn len(&self) -> usize {
        self.entries.left
    }

    /// Whether every entry has been taken.
    pub fn is_empty(&self) -> bool {
        self.entries.left == 0
    }
}

impl Iterator for OutboundBatch {
    type Item = Result<Outbound, FrameError>;

    fn next(&mut self) -> Option<Self::Item> {
        let entry = self.entries.next()?;
        Some(read_outbound(&entry, "OUTBOUND_BATCH"))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.entries.size_hint()
    }
}

/// Reads two little-endian bytes at `at`. The caller has checked that they
/// are there.
fn u16_at(body: &[u8], at: usize) -> usize {
    usize::from(u16::from_le_bytes([body[at], body[at + 1]]))
}

fn u64_at(body: &[u8], at: usize) -> u64 {
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&body[at..at + 8]);
    u64::from_le_bytes(raw)
}

/// Starts a frame at the end of `out` and returns where it starts.
fn begin(out: &mut Vec<u8>, kind: u8) -> usize {
    let start = out.len();
    out.extend_from_slice(&[0, 0, 0, 0, kind]);
    start
}

/// Fills in the length of the frame that starts at `start`, or takes the
/// frame back out if it is longer than `max`.
fn end(out: &mut Vec<u8>, start: usize, max: usize) -> Result<(), FrameError> {
    let len = out.len() - start - 4;
    check_len(out[start + 4], len, max).inspect_err(|_| out.truncate(start))?;
    out[start..start + 4].copy_from_slice(&(len as u32).to_le_bytes());
    Ok(())
}

/// Checks a frame length against a limit and against what the length field
/// can hold.
fn check_len(kind: u8, len: usize, max: usize) -> Result<(), FrameError> {
    let max = max.min(u32::MAX as usize);
    if len > max {
        return Err(FrameError::TooLarge { kind, len, max });
    }
    Ok(())
}

/// Appends a `MESSAGE` frame to `out`.
///
/// `max` is the largest frame length the receiver accepts. If the frame
/// would be longer, `out` is left as it was.
pub fn put_message(out: &mut Vec<u8>, message: &Message, max: usize) -> Result<(), FrameError> {
    put_message_as(out, message, max, false)
}

/// Appends a `MESSAGE` frame to `out` as [`put_message`] does, and, where
/// `promised` says [`CAP_PROMISE`] is in use, with the message's promise and
/// the incarnation of its "after".
pub(crate) fn put_message_as(
    out: &mut Vec<u8>,
    message: &Message,
    max: usize,
    promised: bool,
) -> Result<(), FrameError> {
    let start = begin(out, MESSAGE);
    encode_message_as(message, promised, out);
    end(out, start, max)
}

/// Appends the encoding of a message to `out`: with its promise and the
/// incarnation of its "after" if `promised`, without them if not.
fn encode_message_as(message: &Message, promised: bool, out: &mut Vec<u8>) {
    match promised {
        true => codec::encode_message_promised(message, out),
        false => codec::encode_message(message, out),
    }
}

/// Appends a `MESSAGE_BATCH` frame to `out`: `messages` in order, with
/// `credential` as the credential they share. A message that carries a
/// credential of its own is sent with it.
///
/// The frame is held to the receiver's `limits`: between 1 and `max_batch`
/// messages, each no longer than a `MESSAGE` frame's body may be, and the
/// whole no longer than `max_batch_frame`. If it does not fit, `out` is left
/// as it was.
pub fn put_message_batch(
    out: &mut Vec<u8>,
    credential: &[u8],
    messages: &[Message],
    limits: &FrameLimits,
) -> Result<(), FrameError> {
    put_message_batch_as(out, credential, messages, limits, false)
}

/// Appends a `MESSAGE_BATCH` frame to `out` as [`put_message_batch`] does,
/// and, where `promised` says [`CAP_PROMISE`] is in use, with each message's
/// promise and the incarnation of its "after".
pub(crate) fn put_message_batch_as(
    out: &mut Vec<u8>,
    credential: &[u8],
    messages: &[Message],
    limits: &FrameLimits,
    promised: bool,
) -> Result<(), FrameError> {
    const NAME: &str = "MESSAGE_BATCH";
    batch_count(NAME, messages.len(), limits)?;
    if credential.len() > MAX_BATCH_CREDENTIAL {
        return Err(FrameError::bad_body(
            NAME,
            format!(
                "the shared credential is {} bytes, more than the {MAX_BATCH_CREDENTIAL} a frame can carry",
                credential.len()
            ),
        ));
    }
    let start = begin(out, MESSAGE_BATCH);
    out.extend_from_slice(&(messages.len() as u16).to_le_bytes());
    out.extend_from_slice(&(credential.len() as u16).to_le_bytes());
    out.extend_from_slice(credential);
    for message in messages {
        let len = put_entry(out, |out| encode_message_as(message, promised, out));
        if let Err(error) = check_len(MESSAGE, len + 1, limits.max_frame) {
            out.truncate(start);
            return Err(error);
        }
    }
    end(out, start, limits.max_batch_frame)
}

/// Appends a `STORE_BLOB` frame to `out`.
///
/// `max` is the largest frame length the receiver accepts. If the frame
/// would be longer, `out` is left as it was.
pub fn put_store_blob(
    out: &mut Vec<u8>,
    request: RequestId,
    credential: &[u8],
    data: &[u8],
    max: usize,
) -> Result<(), FrameError> {
    check_credential(STORE_BLOB, credential)?;
    let len = data.len().saturating_add(1 + 8 + 2 + credential.len());
    check_len(STORE_BLOB, len, max)?;
    let start = begin(out, STORE_BLOB);
    out.extend_from_slice(&request.to_le_bytes());
    out.extend_from_slice(&(credential.len() as u16).to_le_bytes());
    out.extend_from_slice(credential);
    out.extend_from_slice(data);
    end(out, start, max)
}

/// Appends a `LOAD_BLOB` frame to `out`. If the credential is longer than
/// [`MAX_BLOB_CREDENTIAL`], `out` is left as it was.
pub fn put_load_blob(
    out: &mut Vec<u8>,
    request: RequestId,
    credential: &[u8],
    blob: &BlobRef,
) -> Result<(), FrameError> {
    check_credential(LOAD_BLOB, credential)?;
    out.extend_from_slice(&((LOAD_BLOB_MIN + credential.len()) as u32).to_le_bytes());
    out.push(LOAD_BLOB);
    out.extend_from_slice(&request.to_le_bytes());
    out.extend_from_slice(&blob.hash);
    out.extend_from_slice(&blob.len.to_le_bytes());
    out.extend_from_slice(&(credential.len() as u16).to_le_bytes());
    out.extend_from_slice(credential);
    Ok(())
}

/// Checks that a blob frame's credential fits its length field.
fn check_credential(kind: u8, credential: &[u8]) -> Result<(), FrameError> {
    if credential.len() > MAX_BLOB_CREDENTIAL {
        let name = if kind == STORE_BLOB {
            "STORE_BLOB"
        } else {
            "LOAD_BLOB"
        };
        return Err(FrameError::bad_body(
            name,
            format!(
                "the credential is {} bytes, more than the {MAX_BLOB_CREDENTIAL} a frame can carry",
                credential.len()
            ),
        ));
    }
    Ok(())
}

/// Appends a `PING` frame to `out`. The body may be at most [`MAX_PING`]
/// bytes; if it is longer, `out` is left as it was.
pub fn put_ping(out: &mut Vec<u8>, body: &[u8]) -> Result<(), FrameError> {
    put_small(out, PING, body)
}

/// Appends an `OUTBOUND` frame to `out`.
///
/// `max` is the largest frame length the receiver accepts. If the frame
/// would be longer, `out` is left as it was.
pub fn put_outbound(out: &mut Vec<u8>, outbound: &Outbound, max: usize) -> Result<(), FrameError> {
    put_outbound_as(out, outbound, max, false, false)
}

/// Appends an `OUTBOUND` frame to `out` as [`put_outbound`] does, wrapping
/// replies that name a position when `promised` says [`CAP_PROMISE`] is in
/// use and writing code 13 (`NotLeader`) in legacy hint-only form when
/// `hint_only_not_leader` is true.
pub(crate) fn put_outbound_as(
    out: &mut Vec<u8>,
    outbound: &Outbound,
    max: usize,
    promised: bool,
    hint_only_not_leader: bool,
) -> Result<(), FrameError> {
    let start = begin(out, OUTBOUND);
    match (promised, hint_only_not_leader) {
        (true, true) => codec::encode_promised_hint_only(outbound, out),
        (true, false) => codec::encode_promised(outbound, out),
        (false, true) => codec::encode_outbound_hint_only(outbound, out),
        (false, false) => codec::encode_outbound(outbound, out),
    }
    end(out, start, max)
}

/// Appends an `OUTBOUND_BATCH` frame to `out`: `outbounds` in order.
///
/// The frame is held to the receiver's `limits`: between 1 and `max_batch`
/// entries, each no longer than an `OUTBOUND` frame's body may be, and the
/// whole no longer than `max_batch_frame`. If it does not fit, `out` is left
/// as it was.
pub fn put_outbound_batch(
    out: &mut Vec<u8>,
    outbounds: &[Outbound],
    limits: &FrameLimits,
) -> Result<(), FrameError> {
    batch_count("OUTBOUND_BATCH", outbounds.len(), limits)?;
    let start = begin(out, OUTBOUND_BATCH);
    out.extend_from_slice(&(outbounds.len() as u16).to_le_bytes());
    for outbound in outbounds {
        let len = put_entry(out, |out| codec::encode_outbound(outbound, out));
        if let Err(error) = check_len(OUTBOUND, len + 1, limits.max_outbound()) {
            out.truncate(start);
            return Err(error);
        }
    }
    end(out, start, limits.max_batch_frame)
}

/// Moves the `OUTBOUND` frame at `at`, the last frame in `out`, into the
/// frame at `start`, which it follows directly. That frame is an `OUTBOUND`,
/// which becomes an `OUTBOUND_BATCH` of two, or an `OUTBOUND_BATCH`, which
/// gains an entry at its end.
///
/// Returns false, and leaves `out` as it was, if the batch would be longer
/// than `max_len` or carry more than `max_entries`.
pub(crate) fn join_outbound(
    out: &mut Vec<u8>,
    start: usize,
    at: usize,
    max_len: usize,
    max_entries: usize,
) -> bool {
    let length = |out: &[u8], i: usize| {
        u32::from_le_bytes([out[i], out[i + 1], out[i + 2], out[i + 3]]) as usize
    };
    let first = length(out, start);
    debug_assert_eq!(start + 4 + first, at, "the frames are not side by side");
    debug_assert_eq!(at + 4 + length(out, at), out.len(), "the frame is not last");
    debug_assert_eq!(out[at + 4], OUTBOUND);
    let entry = length(out, at) - 1;
    let (count, head) = match out[start + 4] {
        // A count, and the length of what becomes the first entry.
        OUTBOUND => (1, 2 + var_len(first - 1)),
        OUTBOUND_BATCH => (u16_at(out, start + 5), 0),
        _ => return false,
    };
    let len = first + head + var_len(entry) + entry;
    if count >= max_entries.min(MAX_BATCH) || len > max_len.min(u32::MAX as usize) {
        return false;
    }
    // The later frame first, so that `at` still points at it: its header
    // gives way to the length of its entry.
    let mut var = [0u8; 10];
    let n = var_bytes(entry, &mut var);
    out.splice(at..at + HEADER_LEN, var[..n].iter().copied());
    if head > 0 {
        let mut bytes = [0u8; 12];
        bytes[..2].copy_from_slice(&2u16.to_le_bytes());
        let n = var_bytes(first - 1, &mut var);
        bytes[2..2 + n].copy_from_slice(&var[..n]);
        let body = start + HEADER_LEN;
        out.splice(body..body, bytes[..2 + n].iter().copied());
        out[start + 4] = OUTBOUND_BATCH;
    } else {
        out[start + 5..start + 7].copy_from_slice(&((count + 1) as u16).to_le_bytes());
    }
    out[start..start + 4].copy_from_slice(&(len as u32).to_le_bytes());
    true
}

/// Appends an entry of a batch to `out`: the length of what `encode`
/// writes, as an unsigned LEB128 integer, and then what it writes. Returns
/// that length.
fn put_entry(out: &mut Vec<u8>, encode: impl FnOnce(&mut Vec<u8>)) -> usize {
    let at = out.len();
    // Most entries are shorter than 128 bytes, so their length takes one
    // byte. That byte is kept for it, and an entry is moved over only when
    // its length needs more.
    out.push(0);
    encode(out);
    let len = out.len() - at - 1;
    let mut var = [0u8; 10];
    let n = var_bytes(len, &mut var);
    out[at] = var[0];
    if n > 1 {
        out.splice(at + 1..at + 1, var[1..n].iter().copied());
    }
    len
}

/// Writes `v` as an unsigned LEB128 integer at the front of `buf` and
/// returns how many bytes it took.
fn var_bytes(v: usize, buf: &mut [u8; 10]) -> usize {
    let mut v = v as u64;
    let mut n = 0;
    while v >= 0x80 {
        buf[n] = (v as u8) | 0x80;
        v >>= 7;
        n += 1;
    }
    buf[n] = v as u8;
    n + 1
}

/// How many bytes `v` takes as an unsigned LEB128 integer.
fn var_len(v: usize) -> usize {
    let bits = usize::BITS - v.leading_zeros();
    (bits as usize).div_ceil(7).max(1)
}

/// Appends a `PONG` frame to `out`. The body may be at most [`MAX_PING`]
/// bytes; if it is longer, `out` is left as it was.
pub fn put_pong(out: &mut Vec<u8>, body: &[u8]) -> Result<(), FrameError> {
    put_small(out, PONG, body)
}

fn put_small(out: &mut Vec<u8>, kind: u8, body: &[u8]) -> Result<(), FrameError> {
    check_len(kind, body.len().saturating_add(1), 1 + MAX_PING)?;
    let start = begin(out, kind);
    out.extend_from_slice(body);
    end(out, start, 1 + MAX_PING)
}

/// Appends a `GOAWAY` frame to `out`.
///
/// A detail longer than [`MAX_GOAWAY_DETAIL`] bytes is cut short, at a
/// character boundary.
pub fn put_goaway(out: &mut Vec<u8>, code: RefusalCode, detail: &str) {
    let mut cut = detail.len().min(MAX_GOAWAY_DETAIL);
    while !detail.is_char_boundary(cut) {
        cut -= 1;
    }
    out.extend_from_slice(&((2 + cut) as u32).to_le_bytes());
    out.push(GOAWAY);
    out.push(code as u8);
    out.extend_from_slice(&detail.as_bytes()[..cut]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use zr_core::{IdemKey, Lsn, Position, Refusal};
    use zr_gateway::Reply;

    fn small() -> FrameLimits {
        FrameLimits {
            max_frame: 256,
            max_blob_frame: 4096,
            max_batch_frame: 2048,
            max_batch: 8,
        }
    }

    fn blob() -> BlobRef {
        BlobRef {
            hash: [0xab; 32],
            len: 77,
        }
    }

    /// A deterministic source of pseudo-random numbers.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    /// One of each client frame, as bytes and as the frames they decode to.
    fn client_stream() -> (Vec<u8>, Vec<ClientFrame>) {
        let message = Message::command(7, "deposit", "acct-1", vec![1u8, 2, 3])
            .with_idem(IdemKey(99))
            .with_credential("token");
        let mut bytes = Vec::new();
        put_message(&mut bytes, &message, 256).unwrap();
        put_store_blob(&mut bytes, 8, b"token", b"blob bytes", 4096).unwrap();
        put_load_blob(&mut bytes, 9, b"token", &blob()).unwrap();
        put_ping(&mut bytes, b"0123456789abcdef").unwrap();
        put_ping(&mut bytes, b"").unwrap();
        put_store_blob(&mut bytes, 10, b"", b"", 4096).unwrap();
        put_load_blob(&mut bytes, 11, b"", &blob()).unwrap();
        let frames = vec![
            ClientFrame::Message(message),
            ClientFrame::StoreBlob {
                request: 8,
                credential: Bytes::from_static(b"token"),
                data: Bytes::from_static(b"blob bytes"),
            },
            ClientFrame::LoadBlob {
                request: 9,
                credential: Bytes::from_static(b"token"),
                blob: blob(),
            },
            ClientFrame::Ping(Bytes::from_static(b"0123456789abcdef")),
            ClientFrame::Ping(Bytes::new()),
            ClientFrame::StoreBlob {
                request: 10,
                credential: Bytes::new(),
                data: Bytes::new(),
            },
            ClientFrame::LoadBlob {
                request: 11,
                credential: Bytes::new(),
                blob: blob(),
            },
        ];
        (bytes, frames)
    }

    /// Feeds `pieces` to a fresh decoder and returns what it produced.
    fn decode_pieces(
        direction: Direction,
        limits: FrameLimits,
        pieces: &[&[u8]],
    ) -> Result<(Vec<Frame>, FrameDecoder), FrameError> {
        let mut decoder = FrameDecoder::new(direction, limits);
        let mut frames = Vec::new();
        for piece in pieces {
            let mut input = *piece;
            while let Some(frame) = decoder.decode(&mut input)? {
                frames.push(frame);
            }
            assert!(input.is_empty(), "`None` must mean all input was taken");
        }
        Ok((frames, decoder))
    }

    fn parse_all(frames: Vec<Frame>) -> Vec<ClientFrame> {
        frames
            .into_iter()
            .map(|f| ClientFrame::parse(f).unwrap())
            .collect()
    }

    #[test]
    fn client_frames_round_trip() {
        let (bytes, expected) = client_stream();
        let (frames, decoder) = decode_pieces(Direction::ToServer, small(), &[&bytes]).unwrap();
        assert_eq!(parse_all(frames), expected);
        assert!(!decoder.is_mid_frame());
        assert_eq!(decoder.buffered(), 0);
    }

    #[test]
    fn server_frames_round_trip() {
        let outbound = Outbound {
            request: 3,
            reply: Reply::Accepted {
                position: Position {
                    partition: 2,
                    lsn: Lsn(5),
                },
                body: Bytes::from_static(b"ok"),
            },
            promised: None,
        };
        let mut bytes = Vec::new();
        put_outbound(&mut bytes, &outbound, 4096).unwrap();
        put_pong(&mut bytes, b"abc").unwrap();
        put_goaway(&mut bytes, RefusalCode::BadMessage, "why");
        let (frames, _) = decode_pieces(Direction::ToClient, small(), &[&bytes]).unwrap();
        assert_eq!(frames.len(), 3);
        assert_eq!(frames[0].kind, OUTBOUND);
        assert_eq!(codec::decode_outbound(&frames[0].body).unwrap(), outbound);
        assert_eq!(
            frames[1],
            Frame {
                kind: PONG,
                body: Bytes::from_static(b"abc")
            }
        );
        assert_eq!(frames[2].kind, GOAWAY);
        assert_eq!(&frames[2].body[..], b"\x06why");
    }

    #[test]
    fn any_split_of_the_input_gives_the_same_frames() {
        let (bytes, expected) = client_stream();
        for cut in 0..=bytes.len() {
            let (frames, decoder) = decode_pieces(
                Direction::ToServer,
                small(),
                &[&bytes[..cut], &bytes[cut..]],
            )
            .unwrap();
            assert_eq!(parse_all(frames), expected, "split at {cut}");
            assert!(!decoder.is_mid_frame());
        }
        let pieces: Vec<&[u8]> = bytes.chunks(1).collect();
        let (frames, _) = decode_pieces(Direction::ToServer, small(), &pieces).unwrap();
        assert_eq!(parse_all(frames), expected);
        for size in [2, 3, 5, 7, 11, 64] {
            let pieces: Vec<&[u8]> = bytes.chunks(size).collect();
            let (frames, _) = decode_pieces(Direction::ToServer, small(), &pieces).unwrap();
            assert_eq!(parse_all(frames), expected, "pieces of {size}");
        }
    }

    #[test]
    fn every_truncation_leaves_the_decoder_waiting_inside_a_frame() {
        let (bytes, expected) = client_stream();
        let mut boundaries = vec![0];
        let mut at = 0;
        while at < bytes.len() {
            let len = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
            at += 4 + len;
            boundaries.push(at);
        }
        assert_eq!(boundaries.len(), expected.len() + 1);
        for cut in 0..=bytes.len() {
            let (frames, decoder) =
                decode_pieces(Direction::ToServer, small(), &[&bytes[..cut]]).unwrap();
            let whole = boundaries.iter().filter(|&&b| b != 0 && b <= cut).count();
            assert_eq!(frames.len(), whole, "cut at {cut}");
            assert_eq!(
                decoder.is_mid_frame(),
                !boundaries.contains(&cut),
                "cut at {cut}"
            );
        }
    }

    #[test]
    fn bad_headers_are_errors_and_the_decoder_stays_failed() {
        let cases: [(&[u8], FrameError); 5] = [
            (&[0, 0, 0, 0], FrameError::ZeroLength),
            (&[1, 0, 0, 0, 10], FrameError::UnknownType(10)),
            (&[1, 0, 0, 0, 0], FrameError::UnknownType(0)),
            // A GOAWAY does not travel towards the server.
            (&[2, 0, 0, 0, 5, 6], FrameError::UnknownType(5)),
            (
                &[1, 1, 0, 0, MESSAGE],
                FrameError::TooLarge {
                    kind: MESSAGE,
                    len: 257,
                    max: 256,
                },
            ),
        ];
        for (bytes, expected) in cases {
            let mut decoder = FrameDecoder::new(Direction::ToServer, small());
            let mut input = bytes;
            assert_eq!(decoder.decode(&mut input), Err(expected.clone()));
            assert_eq!(decoder.buffered(), 0);
            // Good bytes after the error change nothing.
            let (good, _) = client_stream();
            let mut input = &good[..];
            assert_eq!(decoder.decode(&mut input), Err(expected));
        }
    }

    #[test]
    fn limits_depend_on_the_type_and_the_direction() {
        let limits = small();
        let header = |len: u32, kind: u8| {
            let mut h = len.to_le_bytes().to_vec();
            h.push(kind);
            h
        };
        let accepts = |direction, len: u32, kind: u8| {
            let bytes = header(len, kind);
            let mut decoder = FrameDecoder::new(direction, limits);
            decoder.decode(&mut &bytes[..]).is_ok()
        };
        use Direction::{ToClient, ToServer};
        assert!(accepts(ToServer, 256, MESSAGE));
        assert!(!accepts(ToServer, 257, MESSAGE));
        assert!(accepts(ToServer, 4096, STORE_BLOB));
        assert!(!accepts(ToServer, 4097, STORE_BLOB));
        assert!(accepts(ToServer, 51 + 65535, LOAD_BLOB));
        assert!(!accepts(ToServer, 51 + 65536, LOAD_BLOB));
        assert!(accepts(ToServer, 17, PING));
        assert!(!accepts(ToServer, 18, PING));
        assert!(accepts(ToClient, 4096, OUTBOUND));
        assert!(!accepts(ToClient, 4097, OUTBOUND));
        assert!(accepts(ToClient, 17, PONG));
        assert!(!accepts(ToClient, 18, PONG));
        assert!(accepts(ToClient, 1026, GOAWAY));
        assert!(!accepts(ToClient, 1027, GOAWAY));
        assert!(!accepts(ToClient, 10, STORE_BLOB));
        assert!(!accepts(ToClient, 49, LOAD_BLOB));
        // The limit for an outbound is the larger of the two.
        let odd = FrameLimits {
            max_frame: 500,
            max_blob_frame: 100,
            ..FrameLimits::default()
        };
        let bytes = header(500, OUTBOUND);
        let mut decoder = FrameDecoder::new(ToClient, odd);
        assert!(decoder.decode(&mut &bytes[..]).is_ok());
    }

    #[test]
    fn memory_is_set_aside_only_as_the_body_arrives() {
        let limits = FrameLimits::default();
        let mut decoder = FrameDecoder::new(Direction::ToServer, limits);
        // A header that promises the largest blob frame, and ten bytes of it.
        let mut bytes = (DEFAULT_MAX_BLOB_FRAME as u32).to_le_bytes().to_vec();
        bytes.push(STORE_BLOB);
        bytes.extend_from_slice(&[7u8; 10]);
        assert_eq!(decoder.decode(&mut &bytes[..]), Ok(None));
        assert!(decoder.is_mid_frame());
        assert_eq!(decoder.buffered(), HEADER_LEN + 10);
        assert!(decoder.body.capacity() <= MIN_BODY_RESERVE);
        // As more arrives, what is set aside stays within twice what came.
        let chunk = [7u8; 1000];
        let mut received = 10;
        for _ in 0..200 {
            assert_eq!(decoder.decode(&mut &chunk[..]), Ok(None));
            received += chunk.len();
            assert!(decoder.body.capacity() <= (2 * received).max(MIN_BODY_RESERVE));
            assert!(decoder.body.capacity() < DEFAULT_MAX_BLOB_FRAME);
        }
    }

    #[test]
    fn a_body_that_arrives_in_pieces_ends_exactly_sized() {
        let data: Vec<u8> = (0..3000u32).map(|i| i as u8).collect();
        let mut bytes = Vec::new();
        put_store_blob(&mut bytes, 1, b"", &data, 4096).unwrap();
        for size in [1, 7, 100, 1023, 1024, 1025, 2999] {
            let pieces: Vec<&[u8]> = bytes.chunks(size).collect();
            let (frames, _) = decode_pieces(Direction::ToServer, small(), &pieces).unwrap();
            assert_eq!(frames.len(), 1);
            assert_eq!(&frames[0].body[10..], &data[..], "pieces of {size}");
        }
    }

    #[test]
    fn garbage_never_panics_and_is_never_held_past_the_limit() {
        let limits = small();
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        for round in 0..4000 {
            let direction = if round % 2 == 0 {
                Direction::ToServer
            } else {
                Direction::ToClient
            };
            let mut decoder = FrameDecoder::new(direction, limits);
            let len = rng.below(600);
            let mut bytes: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
            if round % 3 == 0 && len >= 5 {
                // Make the header plausible so that bodies are exercised too.
                let n = (rng.below(300) as u32).to_le_bytes();
                bytes[..4].copy_from_slice(&n);
                bytes[4] = 1 + rng.below(5) as u8;
            }
            let mut input = &bytes[..];
            let mut failed = false;
            while !input.is_empty() {
                let step = 1 + rng.below(40).min(input.len() - 1);
                let (mut piece, rest) = input.split_at(step);
                input = rest;
                loop {
                    match decoder.decode(&mut piece) {
                        Ok(Some(frame)) => {
                            assert!(frame.body.len() < limits.max_blob_frame);
                            let _ = ClientFrame::parse(frame);
                        }
                        Ok(None) => break,
                        Err(_) => {
                            failed = true;
                            break;
                        }
                    }
                }
                assert!(decoder.buffered() <= HEADER_LEN + limits.max_blob_frame);
                if failed {
                    break;
                }
            }
        }
    }

    #[test]
    fn encoders_refuse_what_is_too_large_and_leave_the_buffer_alone() {
        let mut out = b"keep".to_vec();
        let big = Message::command(1, "n", "k", vec![0u8; 300]);
        assert!(matches!(
            put_message(&mut out, &big, 256),
            Err(FrameError::TooLarge {
                kind: MESSAGE,
                max: 256,
                ..
            })
        ));
        assert_eq!(out, b"keep");
        assert!(put_store_blob(&mut out, 1, b"", &[0u8; 4096], 4096).is_err());
        let long = vec![b'c'; MAX_BLOB_CREDENTIAL + 1];
        assert!(put_store_blob(&mut out, 1, &long, b"", usize::MAX).is_err());
        assert!(put_load_blob(&mut out, 1, &long, &blob()).is_err());
        assert_eq!(out, b"keep");
        assert!(put_ping(&mut out, &[0u8; 17]).is_err());
        assert!(put_pong(&mut out, &[0u8; 17]).is_err());
        assert_eq!(out, b"keep");
        let outbound = Outbound {
            request: 1,
            reply: Reply::Rejected {
                body: Bytes::from(vec![0u8; 300]),
            },
            promised: None,
        };
        assert!(put_outbound(&mut out, &outbound, 256).is_err());
        assert_eq!(out, b"keep");
        // Exactly at the limit is fine.
        put_store_blob(&mut out, 1, b"", &[0u8; 4096 - 11], 4096).unwrap();
        assert_eq!(out.len(), 4 + 4 + 4096);
    }

    #[test]
    fn a_blob_frame_whose_credential_does_not_fit_its_body_is_refused() {
        let parse = |kind: u8, body: Vec<u8>| {
            ClientFrame::parse(Frame {
                kind,
                body: Bytes::from(body),
            })
        };
        let mut store = 1u64.to_le_bytes().to_vec();
        store.extend_from_slice(&5u16.to_le_bytes());
        store.extend_from_slice(b"tok");
        assert!(matches!(
            parse(STORE_BLOB, store),
            Err(FrameError::BadBody {
                frame: "STORE_BLOB",
                ..
            })
        ));
        assert!(parse(STORE_BLOB, vec![0u8; 9]).is_err());
        let mut load = Vec::new();
        put_load_blob(&mut load, 1, b"tok", &blob()).unwrap();
        let body = load[5..].to_vec();
        assert!(parse(LOAD_BLOB, body.clone()).is_ok());
        // One byte short, one byte over, and no credential length at all.
        assert!(parse(LOAD_BLOB, body[..body.len() - 1].to_vec()).is_err());
        let mut over = body.clone();
        over.push(0);
        assert!(parse(LOAD_BLOB, over).is_err());
        assert!(parse(LOAD_BLOB, body[..48].to_vec()).is_err());
    }

    #[test]
    fn a_long_goaway_detail_is_cut_at_a_character_boundary() {
        let detail = "é".repeat(MAX_GOAWAY_DETAIL);
        let mut out = Vec::new();
        put_goaway(&mut out, RefusalCode::Internal, &detail);
        let (frames, _) =
            decode_pieces(Direction::ToClient, FrameLimits::default(), &[&out]).unwrap();
        let body = &frames[0].body;
        assert_eq!(body[0], RefusalCode::Internal as u8);
        let text = std::str::from_utf8(&body[1..]).unwrap();
        assert_eq!(text.len(), MAX_GOAWAY_DETAIL);
        assert!(detail.starts_with(text));
        // An odd limit falls inside a two-byte character and backs off.
        let detail = format!("x{}", "é".repeat(MAX_GOAWAY_DETAIL));
        let mut out = Vec::new();
        put_goaway(&mut out, RefusalCode::Internal, &detail);
        assert_eq!(out.len(), HEADER_LEN + 1 + MAX_GOAWAY_DETAIL - 1);
        assert!(std::str::from_utf8(&out[HEADER_LEN + 1..]).is_ok());
    }

    #[test]
    fn bodies_that_do_not_decode_are_errors() {
        let frame = |kind, body: &'static [u8]| Frame {
            kind,
            body: Bytes::from_static(body),
        };
        let bad = |f: Frame| match ClientFrame::parse(f) {
            Err(FrameError::BadBody { frame, .. }) => frame,
            other => panic!("expected a bad body, got {other:?}"),
        };
        assert_eq!(bad(frame(MESSAGE, b"")), "MESSAGE");
        assert_eq!(bad(frame(MESSAGE, b"\x09\x00\x01")), "MESSAGE");
        assert_eq!(bad(frame(STORE_BLOB, b"1234567")), "STORE_BLOB");
        assert_eq!(bad(frame(LOAD_BLOB, b"")), "LOAD_BLOB");
        assert_eq!(bad(frame(LOAD_BLOB, &[0u8; 47])), "LOAD_BLOB");
        assert_eq!(bad(frame(LOAD_BLOB, &[0u8; 49])), "LOAD_BLOB");
        assert_eq!(bad(frame(PING, &[0u8; 17])), "PING");
        assert_eq!(
            ClientFrame::parse(frame(77, b"")),
            Err(FrameError::UnknownType(77))
        );
        // Every truncation of a message body is an error, never a panic.
        let mut body = Vec::new();
        codec::encode_message(&Message::query(5, "balance", "acct", "payload"), &mut body);
        for cut in 0..body.len() {
            let f = Frame {
                kind: MESSAGE,
                body: Bytes::copy_from_slice(&body[..cut]),
            };
            assert!(ClientFrame::parse(f).is_err(), "cut at {cut}");
        }
    }

    #[test]
    fn errors_read_as_plain_sentences() {
        assert_eq!(FrameError::ZeroLength.to_string(), "frame length is zero");
        assert_eq!(
            FrameError::UnknownType(9).to_string(),
            "unknown frame type 9"
        );
        assert_eq!(
            FrameError::TooLarge {
                kind: 1,
                len: 300,
                max: 256
            }
            .to_string(),
            "frame of type 1 has length 300, over the limit of 256"
        );
        assert_eq!(
            FrameError::bad_body("MESSAGE", "message truncated").to_string(),
            "bad MESSAGE frame: message truncated"
        );
        let refusal = Refusal::new(RefusalCode::BadMessage, "x");
        assert_eq!(refusal.code as u8, 6);
    }

    /// Messages for a batch: one carries a credential of its own, and one is
    /// long enough that its length takes two bytes.
    fn batch_messages() -> Vec<Message> {
        vec![
            Message::command(1, "deposit", "acct-1", "5").with_idem(IdemKey(7)),
            Message::query(2, "balance", "acct-1", "").with_credential("own token"),
            Message::command(3, "note", "acct-2", vec![b'n'; 150]),
        ]
    }

    /// Replies for a batch, one long enough that its length takes two bytes.
    fn batch_outbounds() -> Vec<Outbound> {
        vec![
            Outbound {
                request: 1,
                reply: Reply::Accepted {
                    position: Position {
                        partition: 2,
                        lsn: Lsn(5),
                    },
                    body: Bytes::from_static(b"5"),
                },
                promised: None,
            },
            Outbound {
                request: 2,
                reply: Reply::Refused(Refusal::new(RefusalCode::Unauthorized, "no")),
                promised: None,
            },
            Outbound {
                request: 3,
                reply: Reply::Rejected {
                    body: Bytes::from(vec![b'r'; 150]),
                },
                promised: None,
            },
        ]
    }

    /// The body of the one frame that `put` writes.
    fn body_of(put: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
        let mut out = Vec::new();
        put(&mut out);
        out[HEADER_LEN..].to_vec()
    }

    fn parse_batch(body: &[u8], limits: &FrameLimits) -> Result<ClientFrame, FrameError> {
        let frame = Frame {
            kind: MESSAGE_BATCH,
            body: Bytes::copy_from_slice(body),
        };
        ClientFrame::parse_with(frame, limits)
    }

    fn parse_outbounds(body: &[u8], limits: &FrameLimits) -> Result<Vec<Outbound>, FrameError> {
        let frame = Frame {
            kind: OUTBOUND_BATCH,
            body: Bytes::copy_from_slice(body),
        };
        OutboundBatch::parse(frame, limits)?.collect()
    }

    /// The detail of a body that could not be decoded.
    fn detail<T: fmt::Debug>(result: Result<T, FrameError>) -> String {
        match result {
            Err(FrameError::BadBody { detail, .. }) => detail,
            other => panic!("expected a bad body, got {other:?}"),
        }
    }

    #[test]
    fn batch_frames_round_trip() {
        let limits = small();
        let messages = batch_messages();
        let mut bytes = Vec::new();
        put_message_batch(&mut bytes, b"shared", &messages, &limits).unwrap();
        put_message(&mut bytes, &messages[0], limits.max_frame).unwrap();
        let (frames, decoder) = decode_pieces(Direction::ToServer, limits, &[&bytes]).unwrap();
        assert_eq!(decoder.buffered(), 0);
        let parsed: Vec<ClientFrame> = frames
            .into_iter()
            .map(|f| ClientFrame::parse_with(f, &limits).unwrap())
            .collect();
        let batch = ClientFrame::MessageBatch {
            credential: Bytes::from_static(b"shared"),
            messages: messages.clone(),
        };
        assert_eq!(
            parsed,
            vec![batch, ClientFrame::Message(messages[0].clone())]
        );
        // Without limits of its own, a batch is held to the defaults.
        let body = body_of(|out| put_message_batch(out, b"", &messages, &limits).unwrap());
        let frame = Frame {
            kind: MESSAGE_BATCH,
            body: Bytes::from(body),
        };
        assert!(matches!(
            ClientFrame::parse(frame),
            Ok(ClientFrame::MessageBatch { messages: m, .. }) if m == messages
        ));

        let outbounds = batch_outbounds();
        let mut bytes = Vec::new();
        put_outbound_batch(&mut bytes, &outbounds, &limits).unwrap();
        let (frames, _) = decode_pieces(Direction::ToClient, limits, &[&bytes]).unwrap();
        assert_eq!(frames.len(), 1);
        let mut batch = OutboundBatch::parse(frames[0].clone(), &limits).unwrap();
        assert_eq!(batch.len(), 3);
        assert_eq!(batch.next(), Some(Ok(outbounds[0].clone())));
        assert_eq!(batch.len(), 2);
        let rest: Vec<Outbound> = batch.by_ref().map(Result::unwrap).collect();
        assert_eq!(rest, outbounds[1..]);
        assert!(batch.is_empty());
        assert_eq!(batch.next(), None);
    }

    #[test]
    fn every_truncation_of_a_batch_is_an_error() {
        let limits = small();
        let body =
            body_of(|out| put_message_batch(out, b"shared", &batch_messages(), &limits).unwrap());
        assert!(parse_batch(&body, &limits).is_ok());
        for cut in 0..body.len() {
            assert!(
                matches!(
                    parse_batch(&body[..cut], &limits),
                    Err(FrameError::BadBody {
                        frame: "MESSAGE_BATCH",
                        ..
                    })
                ),
                "cut at {cut}"
            );
        }
        let body = body_of(|out| put_outbound_batch(out, &batch_outbounds(), &limits).unwrap());
        assert!(parse_outbounds(&body, &limits).is_ok());
        for cut in 0..body.len() {
            assert!(
                matches!(
                    parse_outbounds(&body[..cut], &limits),
                    Err(FrameError::BadBody {
                        frame: "OUTBOUND_BATCH",
                        ..
                    })
                ),
                "cut at {cut}"
            );
        }
    }

    #[test]
    fn a_batch_that_carries_nothing_or_too_much_is_an_error() {
        let limits = small();
        let query = Message::query(1, "q", "k", "");
        let wide = FrameLimits::default();
        // A count of zero, alone and with an entry after it.
        assert_eq!(
            detail(parse_batch(&[0, 0, 0, 0], &limits)),
            "it carries nothing"
        );
        let mut body = body_of(|out| {
            put_message_batch(out, b"", std::slice::from_ref(&query), &limits).unwrap()
        });
        body[0] = 0;
        assert_eq!(detail(parse_batch(&body, &limits)), "it carries nothing");
        assert_eq!(
            detail(parse_outbounds(&[0, 0], &limits)),
            "it carries nothing"
        );
        // One more than the limit, and the limit itself.
        let nine = vec![query.clone(); 9];
        let body = body_of(|out| put_message_batch(out, b"", &nine, &wide).unwrap());
        assert_eq!(
            detail(parse_batch(&body, &limits)),
            "it carries 9 entries, more than the 8 allowed"
        );
        let body = body_of(|out| put_message_batch(out, b"", &nine[..8], &limits).unwrap());
        assert!(parse_batch(&body, &limits).is_ok());
        let nine = vec![batch_outbounds()[0].clone(); 9];
        let body = body_of(|out| put_outbound_batch(out, &nine, &wide).unwrap());
        assert_eq!(
            detail(parse_outbounds(&body, &limits)),
            "it carries 9 entries, more than the 8 allowed"
        );
        let body = body_of(|out| put_outbound_batch(out, &nine[..8], &limits).unwrap());
        assert_eq!(parse_outbounds(&body, &limits).unwrap().len(), 8);
        // A count that says more than the frame holds.
        let mut body =
            body_of(|out| put_message_batch(out, b"", &[query.clone(), query], &limits).unwrap());
        body[0] = 3;
        assert_eq!(
            detail(parse_batch(&body, &limits)),
            "entry 2 of 3 is missing its length"
        );
        // A huge count with nothing behind it is found out before anything
        // is set aside for it.
        assert_eq!(
            detail(parse_batch(&[0xff, 0x0f, 0, 0], &wide)),
            "entry 0 of 4095 is missing its length"
        );
        // However large the limit, a count says at most 65,535.
        let unbounded = FrameLimits {
            max_batch: usize::MAX,
            ..wide
        };
        assert_eq!(batch_count("X", MAX_BATCH, &unbounded), Ok(MAX_BATCH));
        assert!(batch_count("X", MAX_BATCH + 1, &unbounded).is_err());
    }

    #[test]
    fn a_byte_after_the_last_entry_is_an_error() {
        let limits = small();
        let mut body =
            body_of(|out| put_message_batch(out, b"shared", &batch_messages(), &limits).unwrap());
        body.push(0);
        assert_eq!(
            detail(parse_batch(&body, &limits)),
            "trailing bytes after the last entry: 1"
        );
        let mut body = body_of(|out| put_outbound_batch(out, &batch_outbounds(), &limits).unwrap());
        body.extend_from_slice(&[1, 2]);
        assert_eq!(
            detail(parse_outbounds(&body, &limits)),
            "trailing bytes after the last entry: 2"
        );
    }

    #[test]
    fn an_entry_longer_than_the_body_of_its_single_frame_is_an_error() {
        // A MESSAGE frame of at most 64 bytes carries a message of at most
        // 63, and so does an entry of a batch.
        let limits = FrameLimits {
            max_frame: 64,
            ..small()
        };
        let message = |n: usize| Message::command(1, "n", "k", vec![b'p'; n]);
        let mut encoded = Vec::new();
        codec::encode_message(&message(54), &mut encoded);
        assert_eq!(encoded.len(), 63);
        let body = body_of(|out| put_message_batch(out, b"", &[message(54)], &limits).unwrap());
        assert!(parse_batch(&body, &limits).is_ok());
        let wide = FrameLimits::default();
        let body = body_of(|out| put_message_batch(out, b"", &[message(55)], &wide).unwrap());
        assert_eq!(
            detail(parse_batch(&body, &limits)),
            "entry 0 is 64 bytes; an entry is 1 to 63 bytes"
        );
        // The encoder refuses it as it would refuse a MESSAGE frame.
        let mut out = b"keep".to_vec();
        assert_eq!(
            put_message_batch(&mut out, b"", &[message(55)], &limits),
            Err(FrameError::TooLarge {
                kind: MESSAGE,
                len: 65,
                max: 64
            })
        );
        assert_eq!(out, b"keep");
        // No message is empty, and a length must end.
        assert_eq!(
            detail(parse_batch(&[1, 0, 0, 0, 0], &limits)),
            "entry 0 is 0 bytes; an entry is 1 to 63 bytes"
        );
        // A length that does not end, that is past 64 bits, or that is in a
        // longer form than its shortest: each is told as what it is.
        assert_eq!(
            detail(parse_batch(&[1, 0, 0, 0, 0x81], &limits)),
            "entry 0 of 1 is missing its length"
        );
        let mut body = vec![1, 0, 0, 0];
        body.extend_from_slice(&[0xff; 11]);
        assert_eq!(
            detail(parse_batch(&body, &limits)),
            "entry 0 of 1 has a length past 64 bits"
        );
        assert_eq!(
            detail(parse_batch(&[1, 0, 0, 0, 0x81, 0x00, 7], &limits)),
            "entry 0 of 1 has a length not in its shortest form"
        );
        // An entry of an outbound batch is held to the body of an OUTBOUND.
        let limits = FrameLimits {
            max_frame: 64,
            max_blob_frame: 64,
            ..small()
        };
        let reply = |n: usize| Outbound {
            request: 1,
            reply: Reply::Rejected {
                body: Bytes::from(vec![b'r'; n]),
            },
            promised: None,
        };
        let body = body_of(|out| put_outbound_batch(out, &[reply(60)], &limits).unwrap());
        assert_eq!(parse_outbounds(&body, &limits), Ok(vec![reply(60)]));
        let body = body_of(|out| put_outbound_batch(out, &[reply(61)], &wide).unwrap());
        assert_eq!(
            detail(parse_outbounds(&body, &limits)),
            "entry 0 is 64 bytes; an entry is 1 to 63 bytes"
        );
    }

    #[test]
    fn a_batch_is_decoded_whole_or_not_at_all() {
        let limits = small();
        // The layout is right, but the second message does not decode.
        let mut first = Vec::new();
        codec::encode_message(&Message::query(1, "q", "k", ""), &mut first);
        let mut body = vec![2, 0, 0, 0, first.len() as u8];
        body.extend_from_slice(&first);
        body.extend_from_slice(&[3, 9, 0, 1]);
        assert_eq!(
            detail(parse_batch(&body, &limits)),
            "message 1: unknown message kind"
        );
        // The entries of an outbound batch are decoded as they are taken.
        let good = batch_outbounds()[0].clone();
        let mut first = Vec::new();
        codec::encode_outbound(&good, &mut first);
        let mut body = vec![2, 0, first.len() as u8];
        body.extend_from_slice(&first);
        // A tag with nothing after it.
        body.extend_from_slice(&[1, first[0]]);
        let frame = Frame {
            kind: OUTBOUND_BATCH,
            body: Bytes::from(body),
        };
        let mut batch = OutboundBatch::parse(frame, &limits).unwrap();
        assert_eq!(batch.next(), Some(Ok(good)));
        assert!(matches!(
            batch.next(),
            Some(Err(FrameError::BadBody {
                frame: "OUTBOUND_BATCH",
                ..
            }))
        ));
        // Only a batch is read as one.
        let frame = Frame {
            kind: OUTBOUND,
            body: Bytes::new(),
        };
        assert_eq!(
            OutboundBatch::parse(frame, &limits).err(),
            Some(FrameError::UnknownType(OUTBOUND))
        );
    }

    #[test]
    fn batch_frames_have_their_own_limit_and_travel_one_way() {
        let limits = small();
        let accepts = |direction, len: u32, kind: u8| {
            let mut bytes = len.to_le_bytes().to_vec();
            bytes.push(kind);
            let mut decoder = FrameDecoder::new(direction, limits);
            decoder.decode(&mut &bytes[..]).is_ok()
        };
        use Direction::{ToClient, ToServer};
        assert!(accepts(ToServer, 2048, MESSAGE_BATCH));
        assert!(!accepts(ToServer, 2049, MESSAGE_BATCH));
        assert!(accepts(ToClient, 2048, OUTBOUND_BATCH));
        assert!(!accepts(ToClient, 2049, OUTBOUND_BATCH));
        assert!(!accepts(ToClient, 10, MESSAGE_BATCH));
        assert!(!accepts(ToServer, 10, OUTBOUND_BATCH));
        let mut decoder = FrameDecoder::new(ToServer, limits);
        assert_eq!(
            decoder.decode(&mut &[10, 0, 0, 0, OUTBOUND_BATCH][..]),
            Err(FrameError::UnknownType(OUTBOUND_BATCH))
        );
    }

    #[test]
    fn batch_encoders_refuse_what_does_not_fit_and_leave_the_buffer_alone() {
        let limits = small();
        let mut out = b"keep".to_vec();
        let query = Message::query(1, "q", "k", "");
        assert!(put_message_batch(&mut out, b"", &[], &limits).is_err());
        assert!(put_message_batch(&mut out, b"", &vec![query.clone(); 9], &limits).is_err());
        let long = vec![b'c'; MAX_BATCH_CREDENTIAL + 1];
        let wide = FrameLimits::default();
        assert!(put_message_batch(&mut out, &long, std::slice::from_ref(&query), &wide).is_err());
        let big = Message::command(1, "n", "k", vec![0u8; 300]);
        assert!(matches!(
            put_message_batch(&mut out, b"", &[query.clone(), big], &limits),
            Err(FrameError::TooLarge {
                kind: MESSAGE,
                max: 256,
                ..
            })
        ));
        // Eight messages of 255 bytes each fit a MESSAGE frame, but not
        // together a batch frame of 2048.
        let full = Message::command(1, "n", "k", vec![0u8; 245]);
        let mut encoded = Vec::new();
        codec::encode_message(&full, &mut encoded);
        assert_eq!(encoded.len(), 255);
        assert_eq!(
            put_message_batch(&mut out, b"", &vec![full; 8], &limits),
            Err(FrameError::TooLarge {
                kind: MESSAGE_BATCH,
                len: 1 + 4 + 8 * 257,
                max: 2048
            })
        );
        assert_eq!(out, b"keep");
        let outbound = batch_outbounds()[0].clone();
        assert!(put_outbound_batch(&mut out, &[], &limits).is_err());
        assert!(put_outbound_batch(&mut out, &vec![outbound.clone(); 9], &limits).is_err());
        let huge = Outbound {
            request: 1,
            reply: Reply::Rejected {
                body: Bytes::from(vec![0u8; 4096]),
            },
            promised: None,
        };
        assert!(matches!(
            put_outbound_batch(&mut out, &[outbound, huge], &limits),
            Err(FrameError::TooLarge {
                kind: OUTBOUND,
                max: 4096,
                ..
            })
        ));
        assert_eq!(out, b"keep");
    }

    #[test]
    fn joining_outbounds_writes_what_the_batch_encoder_writes() {
        let limits = FrameLimits::default();
        let outbounds = batch_outbounds();
        let mut out = b"before".to_vec();
        let start = out.len();
        put_outbound(&mut out, &outbounds[0], usize::MAX).unwrap();
        for count in 2..=outbounds.len() {
            let at = out.len();
            put_outbound(&mut out, &outbounds[count - 1], usize::MAX).unwrap();
            assert!(join_outbound(&mut out, start, at, usize::MAX, usize::MAX));
            let mut expected = b"before".to_vec();
            put_outbound_batch(&mut expected, &outbounds[..count], &limits).unwrap();
            assert_eq!(out, expected, "{count} entries");
        }
        // A first entry whose length takes two bytes.
        let mut out = Vec::new();
        put_outbound(&mut out, &outbounds[2], usize::MAX).unwrap();
        let at = out.len();
        put_outbound(&mut out, &outbounds[0], usize::MAX).unwrap();
        assert!(join_outbound(&mut out, 0, at, usize::MAX, usize::MAX));
        let mut expected = Vec::new();
        let pair = [outbounds[2].clone(), outbounds[0].clone()];
        put_outbound_batch(&mut expected, &pair, &limits).unwrap();
        assert_eq!(out, expected);
    }

    #[test]
    fn a_join_over_either_cap_leaves_the_frames_as_they_were() {
        let outbounds = batch_outbounds();
        let mut out = Vec::new();
        put_outbound(&mut out, &outbounds[0], usize::MAX).unwrap();
        let at = out.len();
        put_outbound(&mut out, &outbounds[1], usize::MAX).unwrap();
        let before = out.clone();
        assert!(!join_outbound(&mut out, 0, at, usize::MAX, 1));
        assert_eq!(out, before);
        let mut joined = out.clone();
        assert!(join_outbound(&mut joined, 0, at, usize::MAX, 2));
        let len = joined.len() - 4;
        assert!(!join_outbound(&mut out, 0, at, len - 1, 2));
        assert_eq!(out, before);
        assert!(join_outbound(&mut out, 0, at, len, 2));
        assert_eq!(out, joined);
        // A third entry would be one more than two.
        let at = out.len();
        put_outbound(&mut out, &outbounds[2], usize::MAX).unwrap();
        let before = out.clone();
        assert!(!join_outbound(&mut out, 0, at, usize::MAX, 2));
        assert_eq!(out, before);
        // Only replies and pushes are joined.
        let mut out = Vec::new();
        put_pong(&mut out, b"p").unwrap();
        let at = out.len();
        put_outbound(&mut out, &outbounds[0], usize::MAX).unwrap();
        let before = out.clone();
        assert!(!join_outbound(&mut out, 0, at, usize::MAX, usize::MAX));
        assert_eq!(out, before);
    }

    #[test]
    fn garbage_batches_never_panic_and_are_never_held_past_the_limit() {
        let limits = small();
        let mut rng = Rng(0x2545_f491_4f6c_dd1d);
        let messages =
            body_of(|out| put_message_batch(out, b"shared", &batch_messages(), &limits).unwrap());
        let outbounds =
            body_of(|out| put_outbound_batch(out, &batch_outbounds(), &limits).unwrap());
        for round in 0..4000 {
            let body: Vec<u8> = if round % 2 == 0 {
                // Random bytes behind a small count.
                let len = rng.below(300);
                let mut body: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
                if len >= 2 {
                    body[0] = rng.below(10) as u8;
                    body[1] = 0;
                }
                body
            } else {
                // A good batch with a few bytes changed.
                let mut body = if round % 4 == 1 {
                    messages.clone()
                } else {
                    outbounds.clone()
                };
                for _ in 0..1 + rng.below(3) {
                    let i = rng.below(body.len());
                    body[i] = rng.next() as u8;
                }
                body
            };
            let _ = parse_batch(&body, &limits);
            let _ = parse_outbounds(&body, &limits);
        }
        // Frames that promise a batch are held to the batch limit as they
        // arrive in pieces.
        for round in 0..400 {
            let (direction, kind) = if round % 2 == 0 {
                (Direction::ToServer, MESSAGE_BATCH)
            } else {
                (Direction::ToClient, OUTBOUND_BATCH)
            };
            let mut bytes = (rng.below(2 * limits.max_batch_frame) as u32 + 1)
                .to_le_bytes()
                .to_vec();
            bytes.push(kind);
            bytes.extend((0..rng.below(3000)).map(|_| rng.next() as u8));
            let mut decoder = FrameDecoder::new(direction, limits);
            for piece in bytes.chunks(1 + rng.below(500)) {
                let mut input = piece;
                match decoder.decode(&mut input) {
                    Ok(Some(frame)) => assert!(frame.body.len() < limits.max_batch_frame),
                    Ok(None) => {}
                    Err(_) => break,
                }
                assert!(decoder.buffered() <= HEADER_LEN + limits.max_batch_frame);
            }
        }
    }
}
