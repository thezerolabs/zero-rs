//! The messages replicas send each other, and their encoding.
//!
//! These messages are the peer protocol, which has versions numbered from 1.
//! A link between two nodes speaks one version, the highest that both
//! nodes' ranges of [`Versions`] hold, and a message is encoded and read at
//! the version of the link it goes over. At a given version every message
//! is frozen, its tag, its bytes, and that nothing comes after them. A
//! change a node cannot do without comes as a new version; an addition a
//! node can do without comes as a new tag, which a node that does not know
//! it drops ([`DecodeError::UnknownTag`]) and counts. Every message of
//! every version begins with the same 15 bytes, which a node reads without
//! knowing the version: the tag, the cluster, the partition and the sender.
//! What follows the sender may differ from one version to the next. A field
//! added at a version has a meaning stated for its absence at the versions
//! before it, and a value a version cannot say is not sent at it.
//!
//! Every message carries the cluster, the partition, the sender and the
//! sender's view. A position is the position of a record; a batch is named
//! by its first position and its chain hash. Batches travel as the bytes the
//! log stores, and every one is checked against the chain before it is kept.
//! A snapshot travels as the bytes of its file, in chunks, each checked by
//! its CRC-32C as it comes and the whole file by its own checksums before it
//! is installed.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::Bytes;
use zr_core::Lsn;
use zr_wal::batch::{BatchHeader, BatchMark, batch_header_hash_for};

use crate::members::GroupRecord;

/// One message between two replicas of a group.
///
/// A later version of the peer protocol may add to it, so it is built
/// outside this crate with [`Message::new`] or [`Message::in_epoch`].
///
/// ```
/// use zero_rs_cluster::{Body, Message};
///
/// let msg = Message::new(1, 0, 0, 0, Body::StartViewChange);
/// assert_eq!(msg.cluster_id, 1);
/// ```
///
/// ```compile_fail,E0639
/// use zero_rs_cluster::{Body, Message};
///
/// let _ = Message {
///     cluster_id: 1,
///     partition: 0,
///     from: 0,
///     epoch: 0,
///     stint: 0,
///     view: 0,
///     body: Body::StartViewChange,
/// };
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Message {
    /// The cluster of the sender.
    pub cluster_id: u64,
    /// The partition whose group the sender belongs to.
    pub partition: u32,
    /// The sender's node number.
    pub from: u16,
    /// The membership epoch the sender acts in (`0` at version 1).
    pub epoch: u32,
    /// The sender's membership stint in this partition (`0` at version 1).
    pub stint: u64,
    /// The sender's view.
    pub view: u64,
    /// What the message says.
    pub body: Body,
}

/// One batch header carried inside [`Body::Headers`], paired with its
/// control-entry mark (`Plain`, `Group` bit 0, or `Incarnation` bit 1).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MarkedHeader {
    /// The batch header fields.
    pub header: BatchHeader,
    /// Control-entry mark carried by the standalone batch frame.
    pub mark: BatchMark,
}

impl MarkedHeader {
    /// Wraps an ordinary (unmarked) batch header.
    #[inline]
    pub const fn plain(header: BatchHeader) -> Self {
        Self {
            header,
            mark: BatchMark::Plain,
        }
    }

    /// Wraps a marked membership-change entry batch header (`BATCH_FLAG_GROUP`).
    #[inline]
    pub const fn marked(header: BatchHeader) -> Self {
        Self {
            header,
            mark: BatchMark::Group,
        }
    }

    /// Wraps a marked incarnation-change entry batch header
    /// (`BATCH_FLAG_INCARNATION`).
    #[inline]
    pub const fn incarnation(header: BatchHeader) -> Self {
        Self {
            header,
            mark: BatchMark::Incarnation,
        }
    }

    /// Wraps `header` with explicit [`BatchMark`].
    #[inline]
    pub const fn with_mark(header: BatchHeader, mark: BatchMark) -> Self {
        Self { header, mark }
    }

    /// Wraps `header` with [`BatchMark::Group`] when `marked` is `true`, else
    /// [`BatchMark::Plain`].
    #[inline]
    pub const fn from_group_flag(header: BatchHeader, marked: bool) -> Self {
        Self {
            header,
            mark: if marked {
                BatchMark::Group
            } else {
                BatchMark::Plain
            },
        }
    }

    /// Whether this header carries the membership-change group-entry mark.
    #[inline]
    pub const fn is_group(&self) -> bool {
        self.mark.is_group()
    }

    /// Whether this header carries the incarnation-change entry mark.
    #[inline]
    pub const fn is_incarnation(&self) -> bool {
        self.mark.is_incarnation()
    }

    /// Whether this header carries any control-entry mark (`Group` or
    /// `Incarnation`).
    #[inline]
    pub const fn is_control(&self) -> bool {
        self.mark.is_control()
    }

    /// Chain hash of this header, including bit 31 of `count` for group entries
    /// and bit 30 of `count` for incarnation entries.
    #[inline]
    pub fn hash(&self) -> u64 {
        batch_header_hash_for(&self.header, self.mark)
    }
}

/// A replica's report of its standby store position and newest sealed
/// checkpoint, carried at the end of a version 2 [`Body::PrepareOk`]
/// (49 bytes, little-endian).
///
/// All zero ([`StorePosition::NONE`] or [`Default::default`]) means the
/// partition has no table store, and is the value read when decoding a
/// version 1 message where the field is absent.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct StorePosition {
    /// Log position of the newest record the replica's standby has applied,
    /// in the same units as [`Body::PrepareOk`]'s `head`.
    pub applied: u64,
    /// Number of boundaries past the newest boundary whose run and chosen
    /// pieces are all installed.
    pub runs_owed: u64,
    /// Number of the boundary of the replica's newest sealed checkpoint.
    /// Boundaries are numbered from 1; 0 with [`Self::FLAG_HAS_TABLES`] set
    /// means the partition has tables and nothing sealed yet.
    pub sealed_boundary: u64,
    /// Log position at which `sealed_boundary` closed.
    pub sealed_position: u64,
    /// First 16 bytes of the SHA-256 of the seal's payload (the bytes after
    /// its 32-byte header).
    pub seal_hash: [u8; 16],
    /// Status flags: bit 0 ([`Self::FLAG_RECEIVING`]) receiving a checkpoint,
    /// bit 1 ([`Self::FLAG_HAS_TABLES`]) partition has tables; bits 2 to 7
    /// must be zero.
    pub flags: u8,
}

impl StorePosition {
    /// Encoded size of a store position on the peer wire at version 2.
    pub const WIRE_BYTES: usize = 49;
    /// Flag bit 0: receiving a checkpoint stream (from its first byte to
    /// install or abandonment).
    pub const FLAG_RECEIVING: u8 = 1 << 0;
    /// Flag bit 1: the partition has tables.
    pub const FLAG_HAS_TABLES: u8 = 1 << 1;
    /// Mask of defined `flags` bits; all other bits must be zero.
    pub const FLAGS_MASK: u8 = Self::FLAG_RECEIVING | Self::FLAG_HAS_TABLES;
    /// All-zero report meaning no table store (also the absent value at
    /// version 1).
    pub const NONE: StorePosition = StorePosition {
        applied: 0,
        runs_owed: 0,
        sealed_boundary: 0,
        sealed_position: 0,
        seal_hash: [0; 16],
        flags: 0,
    };

    /// Returns whether every field is zero (no table store).
    pub const fn is_none(&self) -> bool {
        self.applied == 0
            && self.runs_owed == 0
            && self.sealed_boundary == 0
            && self.sealed_position == 0
            && self.flags == 0
            && u128::from_ne_bytes(self.seal_hash) == 0
    }
}

/// What a message says. A later version of the peer protocol may add to
/// it.
///
/// ```
/// use zero_rs_cluster::Body;
///
/// let is_svc = matches!(Body::StartViewChange, Body::StartViewChange);
/// assert!(is_svc);
/// ```
///
/// ```compile_fail,E0004
/// use zero_rs_cluster::Body;
///
/// fn tag(body: &Body) -> u8 {
///     match body {
///         Body::Prepare { .. } => 1,
///         Body::PrepareOk { .. } => 2,
///         Body::Commit { .. } => 3,
///         Body::StartViewChange => 4,
///         Body::DoViewChange { .. } => 5,
///         Body::StartView { .. } => 6,
///         Body::HeadersRequest { .. } => 7,
///         Body::Headers { .. } => 8,
///         Body::RepairRequest { .. } => 9,
///         Body::Repair { .. } => 10,
///         Body::Recovery { .. } => 11,
///         Body::RecoveryResponse { .. } => 12,
///         Body::InstallSnap { .. } => 13,
///         Body::SnapRequest { .. } => 14,
///         Body::PreVote { .. } => 15,
///         Body::PreVoteAnswer { .. } => 16,
///         Body::Epoch { .. } => 17,
///         Body::ArchiveSegRequest { .. } => 18,
///         Body::ArchiveSegReply { .. } => 19,
///         Body::GossipPush { .. } => 20,
///         Body::GossipDigest { .. } => 21,
///         Body::GossipDiff { .. } => 22,
///         Body::LowWater { .. } => 23,
///     }
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Body {
    /// From the primary: a batch to append after the one before it, and the
    /// commit points.
    Prepare {
        /// The primary's durable commit point.
        commit: u64,
        /// The primary's replicated-memory commit point. Equals `commit` when
        /// decoded at version 1 or when memory acknowledgements are off.
        commit_mem: u64,
        /// Memory quorum requested for this batch, or 0 when no command in
        /// the batch asks for acknowledgement from replicated memory. 0 when
        /// decoded at version 1.
        want: u8,
        /// The batch, as the log stores it.
        frame: Bytes,
    },
    /// To the primary: the sender's log matches the primary's up to `head`,
    /// whose chain hash is `hash`, and holds it durably in this view. A head
    /// of 0 acknowledges nothing and only answers heartbeat `round`.
    PrepareOk {
        /// The last position acknowledged durably.
        head: u64,
        /// The chain hash there.
        hash: u64,
        /// The latest heartbeat round the sender has seen.
        round: u64,
        /// For how long, from when it sent this, the sender takes no part
        /// in a view change, in nanoseconds of its clock: its lease to the
        /// primary. 0 promises nothing.
        lease: u64,
        /// The last position the sender's log matches in memory with its disk
        /// write queued. Equals `head` when decoded at version 1 or when
        /// memory acknowledgements are off.
        memory: u64,
        /// The chain hash at `memory`. Equals `hash` when decoded at
        /// version 1 or when memory acknowledgements are off.
        memory_hash: u64,
        /// The sender's oldest kept checkpoint position for group replay
        /// low-water tracking, or 0 when no mark is reported (0 at version 1).
        low_water: u64,
        /// The sender's standby store position and newest sealed checkpoint
        /// ([`StorePosition::NONE`] when absent at version 1 or without a
        /// table store).
        store: StorePosition,
    },
    /// From the primary, every heartbeat and for each read: the commit
    /// points, how far the primary's log goes, and the heartbeat round.
    Commit {
        /// The primary's durable commit point.
        commit: u64,
        /// The primary's replicated-memory commit point. Equals `commit` when
        /// decoded at version 1 or when memory acknowledgements are off.
        commit_mem: u64,
        /// The last position of the primary's log.
        head: u64,
        /// The heartbeat round, answered by each backup.
        round: u64,
    },
    /// The sender has started a view change to the message's view.
    StartViewChange,
    /// To the primary of the new view: the sender's log, for choosing the
    /// log the view starts from.
    DoViewChange {
        /// The last view in which the sender's log was accepted.
        log_view: u64,
        /// The sender's commit point.
        commit: u64,
        /// The last position of the sender's log. Where `whole` is false
        /// its last batch may end later: a batch whose header is gone is
        /// taken to end where it starts.
        head: u64,
        /// The chain hash there, or 0 where it is not known.
        head_hash: u64,
        /// Whether the sender's log may be the one the view starts from:
        /// the chain hash of every batch known, and every batch above the
        /// commit point intact. A log that is not whole is never chosen.
        /// Its head is at least the first position of its last batch: exact
        /// unless that batch lost its header (D315).
        whole: bool,
        /// View-change flags: bit 0 ([`Body::DVC_FLAG_LOST`]) lost memory,
        /// bit 1 ([`Body::DVC_FLAG_ACCEPT_LOSS`]) operator accepted loss,
        /// bit 2 ([`Body::DVC_FLAG_AUTO_ALLOWED`]) automatic incarnation
        /// change allowed; bits 3 to 7 must be zero (0 at version 1).
        flags: u8,
        /// Least memory quorum acknowledged under while exposed, or 0 when
        /// not exposed (0 at version 1).
        q_rec: u8,
        /// Incarnation number of the sender's log at `head` (0 at version 1).
        incarnation: u32,
        /// Decision time of `incarnation`, in milliseconds since the Unix
        /// epoch, or 0 when never changed (0 at version 1).
        incarnation_at: u64,
    },
    /// From the new primary: the view has started, with this log.
    StartView {
        /// The new primary's commit point.
        commit: u64,
        /// The last position of the new primary's log.
        head: u64,
        /// Incarnation number of the new primary's log at `head` (0 at
        /// version 1).
        incarnation: u32,
        /// Decision time of `incarnation`, in milliseconds since the Unix
        /// epoch, or 0 when never changed (0 at version 1).
        incarnation_at: u64,
    },
    /// Asks for the headers of the batches after position `after`.
    HeadersRequest {
        /// The last position before the batches wanted.
        after: u64,
    },
    /// The headers of the sender's batches after `after`, as many as fit.
    Headers {
        /// Whether the sender is in normal status in its view.
        normal: bool,
        /// The sender's log view.
        log_view: u64,
        /// The last position of the sender's log.
        head: u64,
        /// The chain hash there.
        head_hash: u64,
        /// The position the headers follow.
        after: u64,
        /// The chain hash at `after` in the sender's log.
        after_hash: u64,
        /// The last position the sender released: its log starts after
        /// it. When `after` is below it the sender has no headers to give,
        /// and the asker needs a snapshot unless its own log reaches it.
        base: u64,
        /// The chain hash at `base`.
        base_hash: u64,
        /// The headers, in order, each paired with its group-entry mark. Fewer
        /// than asked for when the sender cannot tell what follows.
        headers: Vec<MarkedHeader>,
    },
    /// Asks for the batch at `first` whose chain hash is `hash`.
    RepairRequest {
        /// The batch's first position.
        first: u64,
        /// Its chain hash.
        hash: u64,
    },
    /// The batch asked for, or `None` if the sender does not hold it intact.
    Repair {
        /// The batch's first position.
        first: u64,
        /// Its chain hash.
        hash: u64,
        /// The last position the sender released. A batch at or below it is
        /// held by the sender's snapshots, not by its log.
        base: u64,
        /// The batch, as the log stores it.
        frame: Option<Bytes>,
    },
    /// From a replica that does not trust its own state: which view is the
    /// group in?
    Recovery {
        /// A number the answers must repeat.
        nonce: u64,
    },
    /// The answer of a replica to a recovery request.
    RecoveryResponse {
        /// The nonce of the recovery.
        nonce: u64,
        /// The sender's commit point.
        commit: u64,
        /// The last position of the sender's log.
        head: u64,
        /// Incarnation number of the sender's log at `head` (0 at version 1).
        incarnation: u32,
        /// Decision time of `incarnation`, in milliseconds since the Unix
        /// epoch, or 0 when never changed (0 at version 1).
        incarnation_at: u64,
        /// Whether the sender is in normal status (`true` at version 1).
        normal: bool,
        /// The sender's log view (`0` at version 1).
        log_view: u64,
        /// The chain hash at `head`, or `0` if unknown (`0` at version 1).
        head_hash: u64,
    },
    /// A chunk of the sender's snapshot taken at `snap_lsn`, for a replica
    /// that needs what the sender's log no longer holds. A `total_len` of 0
    /// says the sender has no such snapshot to give.
    InstallSnap {
        /// The position the snapshot was taken at. 0 with no snapshot.
        snap_lsn: u64,
        /// The length of the snapshot's file.
        total_len: u64,
        /// The last position at or before `snap_lsn` where a batch of the
        /// sender's log ends: the receiver's log starts after it.
        base: u64,
        /// The chain hash at `base`, which the batch after it must name as
        /// its parent.
        base_hash: u64,
        /// Where the chunk starts in the file.
        offset: u64,
        /// The CRC-32C of the chunk.
        crc: u32,
        /// The bytes.
        chunk: Bytes,
    },
    /// Asks for the chunks of a snapshot from `offset` on: those of the
    /// sender's newest snapshot when `snap_lsn` is 0.
    SnapRequest {
        /// The position of the snapshot wanted, or 0 for the newest.
        snap_lsn: u64,
        /// Where in its file to start.
        offset: u64,
    },
    /// From a replica whose wait for its primary, or for the view it is
    /// changing to, has run out: has the receiver stopped hearing from it
    /// too? The sender has not raised its view, and does so only when
    /// enough of its peers say yes.
    PreVote {
        /// A number the answers must repeat.
        nonce: u64,
    },
    /// The answer to a pre-vote.
    PreVoteAnswer {
        /// The nonce of the pre-vote.
        nonce: u64,
        /// Whether the sender has not heard from the primary for an
        /// election timeout either, and would take part in a view change.
        yes: bool,
    },
    /// Membership notice carrying the canonical wire encoding of a
    /// [`crate::GroupRecord`] (tag 17, version 2 and later).
    Epoch {
        /// Canonical little-endian encoded epoch record.
        record: Bytes,
    },
    /// Requests a byte range of a closed archive segment from a peer (tag 18,
    /// version 2 and later; carried in the links' control class).
    ArchiveSegRequest {
        /// Target record LSN of the requested closed segment (must be non-zero;
        /// matches the segment starting at or containing this LSN).
        first_lsn: u64,
        /// Group life (incarnation) identifier of the archive.
        incarnation: u64,
        /// Byte offset within the closed segment file to read from.
        offset: u64,
        /// Maximum chunk bytes requested in the reply (must be non-zero).
        max_bytes: u32,
        /// Expected SHA-256 digest of the segment, or all zeroes when unknown.
        digest: [u8; 32],
    },
    /// Replies to [`Body::ArchiveSegRequest`] with a verified slice of a closed
    /// archive segment or an absence notice (tag 19, version 2 and later;
    /// carried in the links' bulk class).
    ArchiveSegReply {
        /// First record LSN of the matched closed segment (must be non-zero).
        first_lsn: u64,
        /// Group life (incarnation) identifier of the archive.
        incarnation: u64,
        /// Total byte length of the segment when `found` is `true`, or `0`
        /// when absent.
        total_len: u64,
        /// Byte offset of `chunk` within the segment (`0` when absent).
        offset: u64,
        /// SHA-256 digest of the segment (`[0u8; 32]` when absent).
        digest: [u8; 32],
        /// Whether this peer holds a verified local copy of the segment.
        found: bool,
        /// Segment chunk bytes (zero-copy slice on decode; empty when absent).
        chunk: Bytes,
    },
    /// Pushes encoded placement table entries and node entries to a peer on
    /// change (tag 20, version 2 and later; carried in the links' control class).
    GossipPush {
        /// Encoded placement `Entries` wire bytes (non-empty, bounded by
        /// [`Body::GOSSIP_MAX_PAYLOAD_BYTES`], zero-copy slice on decode).
        payload: Bytes,
    },
    /// Sends a placement table digest to a peer for periodic or link-up repair
    /// (tag 21, version 2 and later; carried in the links' control class).
    GossipDigest {
        /// Partition count `P` of the sender's fleet (`1..=MAX_PARTITIONS`).
        partitions: u32,
        /// Canonical placement `Digest` bytes of exact length
        /// `digest_len(partitions)` (bounded by
        /// [`Body::GOSSIP_MAX_PAYLOAD_BYTES`], zero-copy slice on decode).
        digest: Bytes,
    },
    /// Replies to [`Body::GossipDigest`] (or answers back) with encoded
    /// differing placement entries (tag 22, version 2 and later; carried in
    /// the links' control class).
    GossipDiff {
        /// Encoded placement `Entries` wire bytes (non-empty, bounded by
        /// [`Body::GOSSIP_MAX_PAYLOAD_BYTES`], zero-copy slice on decode).
        payload: Bytes,
    },
    /// Broadcasts the current primary's aggregated replay low-water mark to
    /// group members in the active view so backup nodes can also advance local
    /// cryptographic erasure gates at `LowWaterPassed` (tag 23, version 2 and
    /// later; carried in the links' control class).
    LowWater {
        /// Aggregated group replay low-water mark reported by the primary.
        low_water: u64,
    },
}

impl Body {
    /// Wire tag byte of [`Body::ArchiveSegRequest`] (control traffic class).
    pub const ARCHIVE_SEG_REQUEST_TAG: u8 = ARCHIVE_SEG_REQUEST;
    /// Wire tag byte of [`Body::ArchiveSegReply`] (bulk traffic class).
    pub const ARCHIVE_SEG_REPLY_TAG: u8 = ARCHIVE_SEG_REPLY;
    /// Wire tag byte of [`Body::GossipPush`] (control traffic class).
    pub const GOSSIP_PUSH_TAG: u8 = GOSSIP_PUSH;
    /// Wire tag byte of [`Body::GossipDigest`] (control traffic class).
    pub const GOSSIP_DIGEST_TAG: u8 = GOSSIP_DIGEST;
    /// Wire tag byte of [`Body::GossipDiff`] (control traffic class).
    pub const GOSSIP_DIFF_TAG: u8 = GOSSIP_DIFF;
    /// Wire tag byte of [`Body::LowWater`] (control traffic class).
    pub const LOW_WATER_TAG: u8 = LOW_WATER;
    /// Hard upper bound in bytes on a single gossip push, digest, or diff
    /// payload carried over a peer link (1 MiB).
    pub const GOSSIP_MAX_PAYLOAD_BYTES: usize = 1 << 20;
    /// [`Body::DoViewChange`] flag bit 0: the sender restarted while exposed
    /// and may have lost replicated memory.
    pub const DVC_FLAG_LOST: u8 = 1 << 0;
    /// [`Body::DoViewChange`] flag bit 1: the operator authorised waiving the
    /// memory-holder quorum to restart the partition.
    pub const DVC_FLAG_ACCEPT_LOSS: u8 = 1 << 1;
    /// [`Body::DoViewChange`] flag bit 2: the sender's setting allows an
    /// automatic incarnation change when every voting replica is present.
    pub const DVC_FLAG_AUTO_ALLOWED: u8 = 1 << 2;
    /// Mask of defined [`Body::DoViewChange`] `flags` bits; bits 3 to 7 must
    /// be zero.
    pub const DVC_FLAGS_MASK: u8 =
        Self::DVC_FLAG_LOST | Self::DVC_FLAG_ACCEPT_LOSS | Self::DVC_FLAG_AUTO_ALLOWED;
}

/// Why bytes are not a message.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecodeError {
    /// A tag that no message of the version has: a message added in a
    /// later version, which a node that does not know it drops. Its first
    /// 15 bytes, which every message of every version begins with, were
    /// whole; what follows them may be of any length.
    UnknownTag(u8),
    /// A version of the peer protocol this process does not know.
    UnknownVersion(u16),
    /// Bytes that are not a message of the version, and what is wrong.
    Malformed(&'static str),
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecodeError::UnknownTag(tag) => {
                write!(f, "a message of tag {tag}, which the version does not have")
            }
            DecodeError::UnknownVersion(version) => write!(
                f,
                "version {version} of the peer protocol, which this build does not know"
            ),
            DecodeError::Malformed(what) => f.write_str(what),
        }
    }
}

impl std::error::Error for DecodeError {}

/// Why [`Message::encode_at`] refused to encode a message.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EncodeError {
    /// A version of the peer protocol this build does not know.
    UnknownVersion(u16),
    /// The version has no wire form for this message, so nothing is written
    /// and the caller must not send it.
    NoForm {
        /// The version asked for.
        version: u16,
        /// What could not be expressed at that version.
        what: &'static str,
    },
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EncodeError::UnknownVersion(version) => write!(
                f,
                "version {version} of the peer protocol, which this build does not know"
            ),
            EncodeError::NoForm { version, what } => {
                write!(f, "version {version} has no form for {what}")
            }
        }
    }
}

impl std::error::Error for EncodeError {}

/// The first version of the peer protocol: the messages as they were before
/// the protocol had versions.
const FIRST: u16 = 1;

/// The newest version of the peer protocol, the one a release built from
/// this source speaks.
const NEWEST: u16 = 2;

/// A version made up for the tests of groups whose nodes speak different
/// versions, one past the newest, so that it is never a version a release
/// speaks. A process knows it only once a test has asked it to, as it runs
/// ([`Versions::rehearse`]), so what a version means never hangs on how
/// the build was made.
const REHEARSED: u16 = NEWEST + 1;

/// Whether a test of upgrades has asked this process to know
/// [`REHEARSED`]. Read only for a version past the newest, so a version a
/// release speaks never reads it.
static REHEARSING: AtomicBool = AtomicBool::new(false);

/// Whether this process can encode and read `version`: one from the first
/// to the newest, or the version made up for tests once a test asked for
/// it.
fn knows(version: u16) -> bool {
    (FIRST..=NEWEST).contains(&version) || rehearsed(version)
}

/// Whether a message of `version` is of the version made up for the tests
/// of upgrades, which this process has been asked to know, in which a
/// [`Body::PrepareOk`] ends with the head inverted: a pair of nodes that
/// agreed on the wrong version could not read each other's
/// acknowledgements.
fn rehearsed(version: u16) -> bool {
    version == REHEARSED && REHEARSING.load(Ordering::Relaxed)
}

/// A range of versions of the peer protocol: those a node speaks, from the
/// lowest to the highest. A link between two nodes speaks the highest
/// version that both their ranges hold ([`Versions::shared`]), and is
/// refused if they hold none.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct Versions {
    lowest: u16,
    highest: u16,
}

impl Versions {
    /// The versions a build of this source can encode and read.
    pub const KNOWN: Versions = Versions {
        lowest: FIRST,
        highest: NEWEST,
    };

    /// The versions this process can encode and read: [`Versions::KNOWN`],
    /// and the version made up for the tests of upgrades past it once a
    /// test has asked for it.
    ///
    /// Hidden from the documentation, as [`Versions::rehearse`] is, since
    /// what it says hangs on whether a test has called that: in a process
    /// that runs a group it is always [`Versions::KNOWN`], which is what to
    /// read. The runtime and the simulator ask it, so that the tests of
    /// upgrades reach them.
    #[doc(hidden)]
    pub fn known() -> Versions {
        let highest = if REHEARSING.load(Ordering::Relaxed) {
            REHEARSED
        } else {
            NEWEST
        };
        Versions {
            lowest: FIRST,
            highest,
        }
    }

    /// For tests alone: makes this process know, from now on, a version of
    /// the peer protocol made up for the tests of a group whose nodes speak
    /// different versions, and returns it. It is the one past
    /// [`Versions::KNOWN`], at which a [`Body::PrepareOk`] ends with its
    /// head inverted, so that a pair of nodes that agreed on the wrong
    /// version could not read each other's acknowledgements. No release
    /// speaks it, and a process that runs a group must never call this.
    #[doc(hidden)]
    pub fn rehearse() -> u16 {
        REHEARSING.store(true, Ordering::Relaxed);
        REHEARSED
    }

    /// The versions a node speaks unless told otherwise: the newest alone,
    /// since no earlier release says its versions in a hello, so none
    /// meets a node of this one in a group. A later release that raises the
    /// newest keeps the one before it here too, so that a group is upgraded
    /// one node at a time. A build that knows a version made up for tests
    /// speaks it only when told to.
    pub const RELEASED: Versions = Versions {
        lowest: NEWEST,
        highest: NEWEST,
    };

    /// The versions from `lowest` to `highest`. `None` if `lowest` is 0,
    /// which is no version, or above `highest`.
    pub const fn new(lowest: u16, highest: u16) -> Option<Versions> {
        if lowest == 0 || lowest > highest {
            None
        } else {
            Some(Versions { lowest, highest })
        }
    }

    /// The lowest version of the range.
    pub const fn lowest(self) -> u16 {
        self.lowest
    }

    /// The highest version of the range.
    pub const fn highest(self) -> u16 {
        self.highest
    }

    /// Whether the range holds `version`.
    pub const fn contains(self, version: u16) -> bool {
        self.lowest <= version && version <= self.highest
    }

    /// Whether every version of this range is in `other`.
    pub const fn within(self, other: Versions) -> bool {
        other.lowest <= self.lowest && self.highest <= other.highest
    }

    /// The highest version both ranges hold, if they hold one: the version
    /// of a link between two nodes that speak them. It is the same whichever
    /// end asks.
    pub const fn shared(self, other: Versions) -> Option<u16> {
        let lowest = if self.lowest > other.lowest {
            self.lowest
        } else {
            other.lowest
        };
        let highest = if self.highest < other.highest {
            self.highest
        } else {
            other.highest
        };
        if lowest <= highest {
            Some(highest)
        } else {
            None
        }
    }
}

impl Default for Versions {
    /// [`Versions::RELEASED`].
    fn default() -> Versions {
        Versions::RELEASED
    }
}

impl fmt::Display for Versions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.lowest == self.highest {
            write!(f, "version {}", self.lowest)
        } else {
            write!(f, "versions {} to {}", self.lowest, self.highest)
        }
    }
}

const PREPARE: u8 = 1;
const PREPARE_OK: u8 = 2;
const COMMIT: u8 = 3;
const START_VIEW_CHANGE: u8 = 4;
const DO_VIEW_CHANGE: u8 = 5;
const START_VIEW: u8 = 6;
const HEADERS_REQUEST: u8 = 7;
const HEADERS: u8 = 8;
const REPAIR_REQUEST: u8 = 9;
const REPAIR: u8 = 10;
const RECOVERY: u8 = 11;
const RECOVERY_RESPONSE: u8 = 12;
const INSTALL_SNAP: u8 = 13;
const SNAP_REQUEST: u8 = 14;
const PRE_VOTE: u8 = 15;
const PRE_VOTE_ANSWER: u8 = 16;
const EPOCH: u8 = 17;
const ARCHIVE_SEG_REQUEST: u8 = 18;
const ARCHIVE_SEG_REPLY: u8 = 19;
const GOSSIP_PUSH: u8 = 20;
const GOSSIP_DIGEST: u8 = 21;
const GOSSIP_DIFF: u8 = 22;
const LOW_WATER: u8 = 23;

fn check_gossip_payload_wire(
    payload: &[u8],
    empty_err: &'static str,
    limit_err: &'static str,
) -> Result<(), &'static str> {
    if payload.is_empty() {
        return Err(empty_err);
    }
    if payload.len() > Body::GOSSIP_MAX_PAYLOAD_BYTES {
        return Err(limit_err);
    }
    Ok(())
}

fn check_gossip_digest_wire(partitions: u32, digest: &[u8]) -> Result<(), &'static str> {
    if partitions == 0 || partitions > zr_core::placement::MAX_PARTITIONS {
        return Err("a GossipDigest with invalid partition count");
    }
    let expected = zr_core::placement::digest_len(partitions);
    if expected > Body::GOSSIP_MAX_PAYLOAD_BYTES || digest.len() > Body::GOSSIP_MAX_PAYLOAD_BYTES {
        return Err("a GossipDigest payload exceeds limit");
    }
    if digest.len() != expected {
        return Err("a GossipDigest of another length");
    }
    // Mirrors `zr_core::placement::digest::valid_point` without allocating.
    let resume = u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]);
    let valid_resume = resume < partitions
        || (resume >= zr_core::placement::MAX_PARTITIONS
            && u16::try_from(resume - zr_core::placement::MAX_PARTITIONS)
                .is_ok_and(|n| n != u16::MAX));
    if !valid_resume {
        return Err("a GossipDigest resume point outside the table");
    }
    Ok(())
}

/// The size of one header in a version-1 Headers message.
const HEADER_BYTES_V1: usize = 36;

/// The size of one header in a version-2 Headers message (36 header bytes plus
/// one group-entry mark byte).
const HEADER_BYTES_V2: usize = 37;

fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_frame(out: &mut Vec<u8>, frame: &Bytes) {
    put_u32(out, frame.len() as u32);
    out.extend_from_slice(frame);
}

impl Message {
    /// A message of the cluster `cluster_id`, for `partition`'s group, from
    /// node `from` in epoch `0` with stint `0` in its view `view`, saying
    /// `body`. The parameters come in that order:
    /// `new(cluster_id, partition, from, view, body)`. Use
    /// [`Message::in_epoch`] or [`Message::with_epoch`] to set a non-zero
    /// epoch or stint.
    pub fn new(cluster_id: u64, partition: u32, from: u16, view: u64, body: Body) -> Message {
        Message {
            cluster_id,
            partition,
            from,
            epoch: 0,
            stint: 0,
            view,
            body,
        }
    }

    /// A message carrying an explicit membership `epoch` and sender `stint`.
    pub fn in_epoch(
        cluster_id: u64,
        partition: u32,
        from: u16,
        epoch: u32,
        stint: u64,
        view: u64,
        body: Body,
    ) -> Message {
        Message {
            cluster_id,
            partition,
            from,
            epoch,
            stint,
            view,
            body,
        }
    }

    /// Returns this message with its header `epoch` and `stint` set.
    pub fn with_epoch(mut self, epoch: u32, stint: u64) -> Message {
        self.epoch = epoch;
        self.stint = stint;
        self
    }

    /// Appends the encoding of the message at `version` of the peer
    /// protocol to `out`: the version of the link it goes over. There is no
    /// version by default: a message means what its version says. A
    /// version this process does not know, one outside
    /// [`Versions::KNOWN`] unless it is the version of the tests of
    /// upgrades, is refused with [`EncodeError::UnknownVersion`]; a message
    /// whose meaning `version` cannot express (such as a non-absent
    /// version-2 field at version 1, or reserved flag bits set at version 2)
    /// is refused with [`EncodeError::NoForm`]. On any error nothing is
    /// appended.
    pub fn encode_at(&self, version: u16, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        if !knows(version) {
            return Err(EncodeError::UnknownVersion(version));
        }
        self.check_form(version)?;
        self.write(version, out);
        Ok(())
    }

    fn check_form(&self, version: u16) -> Result<(), EncodeError> {
        let no_form = |what| Err(EncodeError::NoForm { version, what });
        if version < 2 {
            if self.epoch != 0 {
                return no_form("a message in a non-zero epoch");
            }
            if self.stint != 0 {
                return no_form("a message with a non-zero stint");
            }
            match &self.body {
                Body::Prepare {
                    commit,
                    commit_mem,
                    want,
                    ..
                } => {
                    if *commit_mem != *commit {
                        return no_form("a Prepare with a memory commit point");
                    }
                    if *want != 0 {
                        return no_form("a Prepare asking for memory acknowledgement");
                    }
                }
                Body::PrepareOk {
                    head,
                    hash,
                    memory,
                    memory_hash,
                    low_water,
                    store,
                    ..
                } => {
                    if *memory != *head || *memory_hash != *hash {
                        return no_form("a PrepareOk with a memory point");
                    }
                    if *low_water != 0 {
                        return no_form("a PrepareOk with a low-water mark");
                    }
                    if !store.is_none() {
                        return no_form("a PrepareOk with a store position");
                    }
                }
                Body::Commit {
                    commit, commit_mem, ..
                } if *commit_mem != *commit => {
                    return no_form("a Commit with a memory commit point");
                }
                Body::DoViewChange {
                    whole,
                    flags,
                    q_rec,
                    incarnation,
                    incarnation_at,
                    ..
                } => {
                    if !*whole {
                        return no_form("a DoViewChange that is not whole");
                    }
                    if *flags != 0 {
                        return no_form("a DoViewChange with view-change flags");
                    }
                    if *q_rec != 0 {
                        return no_form("a DoViewChange with a recorded memory quorum");
                    }
                    if *incarnation != 0 || *incarnation_at != 0 {
                        return no_form("a DoViewChange with an incarnation");
                    }
                }
                Body::StartView {
                    incarnation,
                    incarnation_at,
                    ..
                } if *incarnation != 0 || *incarnation_at != 0 => {
                    return no_form("a StartView with an incarnation");
                }
                Body::Headers { headers, .. } if headers.iter().any(MarkedHeader::is_control) => {
                    return no_form("a Headers with a marked batch header");
                }
                Body::RecoveryResponse {
                    incarnation,
                    incarnation_at,
                    normal,
                    log_view,
                    head_hash,
                    ..
                } => {
                    if *incarnation != 0 || *incarnation_at != 0 {
                        return no_form("a RecoveryResponse with an incarnation");
                    }
                    if !*normal {
                        return no_form("a RecoveryResponse from a replica not in normal status");
                    }
                    if *log_view != 0 {
                        return no_form("a RecoveryResponse with a log view");
                    }
                    if *head_hash != 0 {
                        return no_form("a RecoveryResponse with a head hash");
                    }
                }
                Body::Epoch { .. } => {
                    return no_form("an Epoch notice");
                }
                Body::ArchiveSegRequest { .. } => {
                    return no_form("an ArchiveSegRequest");
                }
                Body::ArchiveSegReply { .. } => {
                    return no_form("an ArchiveSegReply");
                }
                Body::GossipPush { .. } => {
                    return no_form("a GossipPush");
                }
                Body::GossipDigest { .. } => {
                    return no_form("a GossipDigest");
                }
                Body::GossipDiff { .. } => {
                    return no_form("a GossipDiff");
                }
                Body::LowWater { .. } => {
                    return no_form("a LowWater notice");
                }
                _ => {}
            }
        } else {
            match &self.body {
                Body::PrepareOk { store, .. } if store.flags & !StorePosition::FLAGS_MASK != 0 => {
                    return no_form("a PrepareOk with reserved store flag bits");
                }
                Body::DoViewChange { flags, .. } if *flags & !Body::DVC_FLAGS_MASK != 0 => {
                    return no_form("a DoViewChange with reserved flag bits");
                }
                Body::Epoch { record } => {
                    if let Err(what) = GroupRecord::check_wire(record) {
                        return no_form(what);
                    }
                }
                Body::ArchiveSegRequest {
                    first_lsn,
                    max_bytes,
                    ..
                } => {
                    if *first_lsn == 0 {
                        return no_form("an ArchiveSegRequest with zero first_lsn");
                    }
                    if *max_bytes == 0 {
                        return no_form("an ArchiveSegRequest with zero max_bytes");
                    }
                }
                Body::ArchiveSegReply {
                    first_lsn,
                    total_len,
                    offset,
                    digest,
                    found,
                    chunk,
                    ..
                } => {
                    if *first_lsn == 0 {
                        return no_form("an ArchiveSegReply with zero first_lsn");
                    }
                    if !*found {
                        if *total_len != 0
                            || *offset != 0
                            || *digest != [0u8; 32]
                            || !chunk.is_empty()
                        {
                            return no_form(
                                "an ArchiveSegReply marked absent carries segment data",
                            );
                        }
                    } else {
                        if *total_len == 0 {
                            return no_form("an ArchiveSegReply with zero total_len");
                        }
                        if chunk.is_empty() {
                            return no_form("an ArchiveSegReply marked found with empty chunk");
                        }
                        if u32::try_from(chunk.len()).is_err() {
                            return no_form("an ArchiveSegReply chunk exceeds u32 length");
                        }
                        if offset
                            .checked_add(chunk.len() as u64)
                            .is_none_or(|end| end > *total_len)
                        {
                            return no_form("an ArchiveSegReply chunk past the end of its segment");
                        }
                    }
                }
                Body::GossipPush { payload } => {
                    if let Err(what) = check_gossip_payload_wire(
                        payload,
                        "a GossipPush with empty payload",
                        "a GossipPush payload exceeds limit",
                    ) {
                        return no_form(what);
                    }
                }
                Body::GossipDigest { partitions, digest } => {
                    if let Err(what) = check_gossip_digest_wire(*partitions, digest) {
                        return no_form(what);
                    }
                }
                Body::GossipDiff { payload } => {
                    if let Err(what) = check_gossip_payload_wire(
                        payload,
                        "a GossipDiff with empty payload",
                        "a GossipDiff payload exceeds limit",
                    ) {
                        return no_form(what);
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn write(&self, version: u16, out: &mut Vec<u8>) {
        let tag = match &self.body {
            Body::Prepare { .. } => PREPARE,
            Body::PrepareOk { .. } => PREPARE_OK,
            Body::Commit { .. } => COMMIT,
            Body::StartViewChange => START_VIEW_CHANGE,
            Body::DoViewChange { .. } => DO_VIEW_CHANGE,
            Body::StartView { .. } => START_VIEW,
            Body::HeadersRequest { .. } => HEADERS_REQUEST,
            Body::Headers { .. } => HEADERS,
            Body::RepairRequest { .. } => REPAIR_REQUEST,
            Body::Repair { .. } => REPAIR,
            Body::Recovery { .. } => RECOVERY,
            Body::RecoveryResponse { .. } => RECOVERY_RESPONSE,
            Body::InstallSnap { .. } => INSTALL_SNAP,
            Body::SnapRequest { .. } => SNAP_REQUEST,
            Body::PreVote { .. } => PRE_VOTE,
            Body::PreVoteAnswer { .. } => PRE_VOTE_ANSWER,
            Body::Epoch { .. } => EPOCH,
            Body::ArchiveSegRequest { .. } => ARCHIVE_SEG_REQUEST,
            Body::ArchiveSegReply { .. } => ARCHIVE_SEG_REPLY,
            Body::GossipPush { .. } => GOSSIP_PUSH,
            Body::GossipDigest { .. } => GOSSIP_DIGEST,
            Body::GossipDiff { .. } => GOSSIP_DIFF,
            Body::LowWater { .. } => LOW_WATER,
        };
        out.push(tag);
        put_u64(out, self.cluster_id);
        put_u32(out, self.partition);
        out.extend_from_slice(&self.from.to_le_bytes());
        if version >= 2 {
            put_u32(out, self.epoch);
            put_u64(out, self.stint);
        }
        put_u64(out, self.view);
        match &self.body {
            Body::Prepare {
                commit,
                commit_mem,
                want,
                frame,
            } => {
                put_u64(out, *commit);
                put_frame(out, frame);
                if version >= 2 {
                    put_u64(out, *commit_mem);
                    out.push(*want);
                }
            }
            Body::PrepareOk {
                head,
                hash,
                round,
                lease,
                memory,
                memory_hash,
                low_water,
                store,
            } => {
                put_u64(out, *head);
                put_u64(out, *hash);
                put_u64(out, *round);
                put_u64(out, *lease);
                if version >= 2 {
                    put_u64(out, *memory);
                    put_u64(out, *memory_hash);
                    put_u64(out, *low_water);
                    put_u64(out, store.applied);
                    put_u64(out, store.runs_owed);
                    put_u64(out, store.sealed_boundary);
                    put_u64(out, store.sealed_position);
                    out.extend_from_slice(&store.seal_hash);
                    out.push(store.flags);
                }
                if rehearsed(version) {
                    put_u64(out, !*head);
                }
            }
            Body::Commit {
                commit,
                commit_mem,
                head,
                round,
            } => {
                put_u64(out, *commit);
                put_u64(out, *head);
                put_u64(out, *round);
                if version >= 2 {
                    put_u64(out, *commit_mem);
                }
            }
            Body::StartViewChange => {}
            Body::DoViewChange {
                log_view,
                commit,
                head,
                head_hash,
                whole,
                flags,
                q_rec,
                incarnation,
                incarnation_at,
            } => {
                put_u64(out, *log_view);
                put_u64(out, *commit);
                put_u64(out, *head);
                put_u64(out, *head_hash);
                if version >= 2 {
                    out.push(u8::from(*whole));
                    out.push(*flags);
                    out.push(*q_rec);
                    put_u32(out, *incarnation);
                    put_u64(out, *incarnation_at);
                }
            }
            Body::StartView {
                commit,
                head,
                incarnation,
                incarnation_at,
            } => {
                put_u64(out, *commit);
                put_u64(out, *head);
                if version >= 2 {
                    put_u32(out, *incarnation);
                    put_u64(out, *incarnation_at);
                }
            }
            Body::HeadersRequest { after } => put_u64(out, *after),
            Body::Headers {
                normal,
                log_view,
                head,
                head_hash,
                after,
                after_hash,
                base,
                base_hash,
                headers,
            } => {
                out.push(u8::from(*normal));
                put_u64(out, *log_view);
                put_u64(out, *head);
                put_u64(out, *head_hash);
                put_u64(out, *after);
                put_u64(out, *after_hash);
                put_u64(out, *base);
                put_u64(out, *base_hash);
                let n = headers.len().min(u16::MAX as usize);
                out.extend_from_slice(&(n as u16).to_le_bytes());
                for mh in &headers[..n] {
                    let h = &mh.header;
                    put_u64(out, h.first.0);
                    put_u32(out, h.count);
                    put_u64(out, h.view);
                    put_u64(out, h.parent);
                    put_u32(out, h.body_len);
                    put_u32(out, h.body_crc);
                    if version >= 2 {
                        out.push(mh.mark.as_byte());
                    }
                }
            }
            Body::RepairRequest { first, hash } => {
                put_u64(out, *first);
                put_u64(out, *hash);
            }
            Body::Repair {
                first,
                hash,
                base,
                frame,
            } => {
                put_u64(out, *first);
                put_u64(out, *hash);
                put_u64(out, *base);
                match frame {
                    Some(frame) => {
                        out.push(1);
                        put_frame(out, frame);
                    }
                    None => out.push(0),
                }
            }
            Body::Recovery { nonce } => put_u64(out, *nonce),
            Body::RecoveryResponse {
                nonce,
                commit,
                head,
                incarnation,
                incarnation_at,
                normal,
                log_view,
                head_hash,
            } => {
                put_u64(out, *nonce);
                put_u64(out, *commit);
                put_u64(out, *head);
                if version >= 2 {
                    put_u32(out, *incarnation);
                    put_u64(out, *incarnation_at);
                    out.push(u8::from(*normal));
                    put_u64(out, *log_view);
                    put_u64(out, *head_hash);
                }
            }
            Body::InstallSnap {
                snap_lsn,
                total_len,
                base,
                base_hash,
                offset,
                crc,
                chunk,
            } => {
                put_u64(out, *snap_lsn);
                put_u64(out, *total_len);
                put_u64(out, *base);
                put_u64(out, *base_hash);
                put_u64(out, *offset);
                put_u32(out, *crc);
                put_frame(out, chunk);
            }
            Body::SnapRequest { snap_lsn, offset } => {
                put_u64(out, *snap_lsn);
                put_u64(out, *offset);
            }
            Body::PreVote { nonce } => put_u64(out, *nonce),
            Body::PreVoteAnswer { nonce, yes } => {
                put_u64(out, *nonce);
                out.push(u8::from(*yes));
            }
            Body::Epoch { record } => {
                out.extend_from_slice(record);
            }
            Body::ArchiveSegRequest {
                first_lsn,
                incarnation,
                offset,
                max_bytes,
                digest,
            } => {
                put_u64(out, *first_lsn);
                put_u64(out, *incarnation);
                put_u64(out, *offset);
                put_u32(out, *max_bytes);
                out.extend_from_slice(digest);
            }
            Body::ArchiveSegReply {
                first_lsn,
                incarnation,
                total_len,
                offset,
                digest,
                found,
                chunk,
            } => {
                put_u64(out, *first_lsn);
                put_u64(out, *incarnation);
                put_u64(out, *total_len);
                put_u64(out, *offset);
                out.extend_from_slice(digest);
                out.push(u8::from(*found));
                put_frame(out, chunk);
            }
            Body::GossipPush { payload } => put_frame(out, payload),
            Body::GossipDigest { partitions, digest } => {
                put_u32(out, *partitions);
                put_frame(out, digest);
            }
            Body::GossipDiff { payload } => put_frame(out, payload),
            Body::LowWater { low_water } => put_u64(out, *low_water),
        }
    }

    /// Reads one message of `version` of the peer protocol, the version of
    /// the link it came over, that fills `bytes` exactly. Batches in it are
    /// slices of `bytes`, not copies. Nothing is allocated before the
    /// lengths it depends on are checked against what is there. A tag the
    /// version does not have is [`DecodeError::UnknownTag`] once the first
    /// 15 bytes, which every message of every version begins with, are
    /// whole, however long what follows them is: a message added in a later
    /// version, which the caller drops and counts. A version this process
    /// does not know, one outside [`Versions::KNOWN`] unless it is the
    /// version of the tests of upgrades, is refused.
    pub fn decode_at(version: u16, bytes: &Bytes) -> Result<Message, DecodeError> {
        if !knows(version) {
            return Err(DecodeError::UnknownVersion(version));
        }
        Message::read(version, bytes)
    }

    fn read(version: u16, bytes: &Bytes) -> Result<Message, DecodeError> {
        let mut r = Reader { bytes, at: 0 };
        let tag = r.u8()?;
        let cluster_id = r.u64()?;
        let partition = r.u32()?;
        let from = r.u16()?;
        let max_tag = if version >= 2 {
            LOW_WATER
        } else {
            PRE_VOTE_ANSWER
        };
        if !(PREPARE..=max_tag).contains(&tag) {
            return Err(DecodeError::UnknownTag(tag));
        }
        let (epoch, stint) = if version >= 2 {
            (r.u32()?, r.u64()?)
        } else {
            (0, 0)
        };
        let view = r.u64()?;
        let body = match tag {
            PREPARE => {
                let commit = r.u64()?;
                let frame = r.frame()?;
                let (commit_mem, want) = if version >= 2 {
                    (r.u64()?, r.u8()?)
                } else {
                    (commit, 0)
                };
                Body::Prepare {
                    commit,
                    commit_mem,
                    want,
                    frame,
                }
            }
            PREPARE_OK => {
                let head = r.u64()?;
                let hash = r.u64()?;
                let round = r.u64()?;
                let lease = r.u64()?;
                let (memory, memory_hash, low_water, store) = if version >= 2 {
                    let memory = r.u64()?;
                    let memory_hash = r.u64()?;
                    let low_water = r.u64()?;
                    let applied = r.u64()?;
                    let runs_owed = r.u64()?;
                    let sealed_boundary = r.u64()?;
                    let sealed_position = r.u64()?;
                    let mut seal_hash = [0u8; 16];
                    seal_hash.copy_from_slice(r.take(16)?);
                    let flags = r.u8()?;
                    if flags & !StorePosition::FLAGS_MASK != 0 {
                        return Err(DecodeError::Malformed("reserved flag bits are set"));
                    }
                    (
                        memory,
                        memory_hash,
                        low_water,
                        StorePosition {
                            applied,
                            runs_owed,
                            sealed_boundary,
                            sealed_position,
                            seal_hash,
                            flags,
                        },
                    )
                } else {
                    (head, hash, 0, StorePosition::NONE)
                };
                if rehearsed(version) && r.u64()? != !head {
                    return Err(DecodeError::Malformed(
                        "an acknowledgement whose mark does not match its head",
                    ));
                }
                Body::PrepareOk {
                    head,
                    hash,
                    round,
                    lease,
                    memory,
                    memory_hash,
                    low_water,
                    store,
                }
            }
            COMMIT => {
                let commit = r.u64()?;
                let head = r.u64()?;
                let round = r.u64()?;
                let commit_mem = if version >= 2 { r.u64()? } else { commit };
                Body::Commit {
                    commit,
                    commit_mem,
                    head,
                    round,
                }
            }
            START_VIEW_CHANGE => Body::StartViewChange,
            DO_VIEW_CHANGE => {
                let log_view = r.u64()?;
                let commit = r.u64()?;
                let head = r.u64()?;
                let head_hash = r.u64()?;
                let (whole, flags, q_rec, incarnation, incarnation_at) = if version >= 2 {
                    let whole = match r.u8()? {
                        0 => false,
                        1 => true,
                        _ => return Err(DecodeError::Malformed("a flag is neither 0 nor 1")),
                    };
                    let flags = r.u8()?;
                    if flags & !Body::DVC_FLAGS_MASK != 0 {
                        return Err(DecodeError::Malformed("reserved flag bits are set"));
                    }
                    let q_rec = r.u8()?;
                    let incarnation = r.u32()?;
                    let incarnation_at = r.u64()?;
                    (whole, flags, q_rec, incarnation, incarnation_at)
                } else {
                    (true, 0, 0, 0, 0)
                };
                Body::DoViewChange {
                    log_view,
                    commit,
                    head,
                    head_hash,
                    whole,
                    flags,
                    q_rec,
                    incarnation,
                    incarnation_at,
                }
            }
            START_VIEW => {
                let commit = r.u64()?;
                let head = r.u64()?;
                let (incarnation, incarnation_at) = if version >= 2 {
                    (r.u32()?, r.u64()?)
                } else {
                    (0, 0)
                };
                Body::StartView {
                    commit,
                    head,
                    incarnation,
                    incarnation_at,
                }
            }
            HEADERS_REQUEST => Body::HeadersRequest { after: r.u64()? },
            HEADERS => {
                let normal = match r.u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(DecodeError::Malformed("a flag is neither 0 nor 1")),
                };
                let log_view = r.u64()?;
                let head = r.u64()?;
                let head_hash = r.u64()?;
                let after = r.u64()?;
                let after_hash = r.u64()?;
                let base = r.u64()?;
                let base_hash = r.u64()?;
                let n = r.u16()? as usize;
                let header_bytes = if version >= 2 {
                    HEADER_BYTES_V2
                } else {
                    HEADER_BYTES_V1
                };
                if n.checked_mul(header_bytes)
                    .is_none_or(|need| need > r.left())
                {
                    return Err(DecodeError::Malformed("more headers than bytes"));
                }
                let mut headers = Vec::with_capacity(n);
                for _ in 0..n {
                    let h = BatchHeader {
                        first: Lsn(r.u64()?),
                        count: r.u32()?,
                        view: r.u64()?,
                        parent: r.u64()?,
                        body_len: r.u32()?,
                        body_crc: r.u32()?,
                    };
                    let mark = if version >= 2 {
                        BatchMark::from_byte(r.u8()?)
                            .ok_or(DecodeError::Malformed("a header mark is unknown"))?
                    } else {
                        BatchMark::Plain
                    };
                    if h.first.0 == 0
                        || h.count == 0
                        || h.first.0.checked_add(u64::from(h.count)).is_none()
                    {
                        return Err(DecodeError::Malformed("a header names no positions"));
                    }
                    if mark.is_control() && h.count != 1 {
                        return Err(DecodeError::Malformed(
                            "a marked header must hold one record",
                        ));
                    }
                    headers.push(MarkedHeader { header: h, mark });
                }
                Body::Headers {
                    normal,
                    log_view,
                    head,
                    head_hash,
                    after,
                    after_hash,
                    base,
                    base_hash,
                    headers,
                }
            }
            REPAIR_REQUEST => Body::RepairRequest {
                first: r.u64()?,
                hash: r.u64()?,
            },
            REPAIR => {
                let first = r.u64()?;
                let hash = r.u64()?;
                let base = r.u64()?;
                let frame = match r.u8()? {
                    0 => None,
                    1 => Some(r.frame()?),
                    _ => return Err(DecodeError::Malformed("a flag is neither 0 nor 1")),
                };
                Body::Repair {
                    first,
                    hash,
                    base,
                    frame,
                }
            }
            RECOVERY => Body::Recovery { nonce: r.u64()? },
            RECOVERY_RESPONSE => {
                let nonce = r.u64()?;
                let commit = r.u64()?;
                let head = r.u64()?;
                let (incarnation, incarnation_at, normal, log_view, head_hash) = if version >= 2 {
                    let incarnation = r.u32()?;
                    let incarnation_at = r.u64()?;
                    let normal = match r.u8()? {
                        0 => false,
                        1 => true,
                        _ => return Err(DecodeError::Malformed("a flag is neither 0 nor 1")),
                    };
                    let log_view = r.u64()?;
                    let head_hash = r.u64()?;
                    (incarnation, incarnation_at, normal, log_view, head_hash)
                } else {
                    (0, 0, true, 0, 0)
                };
                Body::RecoveryResponse {
                    nonce,
                    commit,
                    head,
                    incarnation,
                    incarnation_at,
                    normal,
                    log_view,
                    head_hash,
                }
            }
            INSTALL_SNAP => {
                let snap_lsn = r.u64()?;
                let total_len = r.u64()?;
                let base = r.u64()?;
                let base_hash = r.u64()?;
                let offset = r.u64()?;
                let crc = r.u32()?;
                let chunk = r.frame()?;
                if offset
                    .checked_add(chunk.len() as u64)
                    .is_none_or(|end| end > total_len)
                {
                    return Err(DecodeError::Malformed(
                        "a chunk past the end of its snapshot",
                    ));
                }
                if base > snap_lsn {
                    return Err(DecodeError::Malformed("a snapshot whose base is after it"));
                }
                Body::InstallSnap {
                    snap_lsn,
                    total_len,
                    base,
                    base_hash,
                    offset,
                    crc,
                    chunk,
                }
            }
            SNAP_REQUEST => Body::SnapRequest {
                snap_lsn: r.u64()?,
                offset: r.u64()?,
            },
            PRE_VOTE => Body::PreVote { nonce: r.u64()? },
            PRE_VOTE_ANSWER => {
                let nonce = r.u64()?;
                let yes = match r.u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(DecodeError::Malformed("a flag is neither 0 nor 1")),
                };
                Body::PreVoteAnswer { nonce, yes }
            }
            EPOCH => {
                let record = r.rest();
                GroupRecord::check_wire(&record).map_err(DecodeError::Malformed)?;
                Body::Epoch { record }
            }
            ARCHIVE_SEG_REQUEST => {
                let first_lsn = r.u64()?;
                let incarnation = r.u64()?;
                let offset = r.u64()?;
                let max_bytes = r.u32()?;
                let mut digest = [0u8; 32];
                digest.copy_from_slice(r.take(32)?);
                if first_lsn == 0 {
                    return Err(DecodeError::Malformed(
                        "an ArchiveSegRequest with zero first_lsn",
                    ));
                }
                if max_bytes == 0 {
                    return Err(DecodeError::Malformed(
                        "an ArchiveSegRequest with zero max_bytes",
                    ));
                }
                Body::ArchiveSegRequest {
                    first_lsn,
                    incarnation,
                    offset,
                    max_bytes,
                    digest,
                }
            }
            ARCHIVE_SEG_REPLY => {
                let first_lsn = r.u64()?;
                let incarnation = r.u64()?;
                let total_len = r.u64()?;
                let offset = r.u64()?;
                let mut digest = [0u8; 32];
                digest.copy_from_slice(r.take(32)?);
                let found = match r.u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(DecodeError::Malformed("a flag is neither 0 nor 1")),
                };
                let chunk = r.frame()?;
                if first_lsn == 0 {
                    return Err(DecodeError::Malformed(
                        "an ArchiveSegReply with zero first_lsn",
                    ));
                }
                if !found {
                    if total_len != 0 || offset != 0 || digest != [0u8; 32] || !chunk.is_empty() {
                        return Err(DecodeError::Malformed(
                            "an ArchiveSegReply marked absent carries segment data",
                        ));
                    }
                } else {
                    if total_len == 0 {
                        return Err(DecodeError::Malformed(
                            "an ArchiveSegReply with zero total_len",
                        ));
                    }
                    if chunk.is_empty() {
                        return Err(DecodeError::Malformed(
                            "an ArchiveSegReply marked found with empty chunk",
                        ));
                    }
                    if offset
                        .checked_add(chunk.len() as u64)
                        .is_none_or(|end| end > total_len)
                    {
                        return Err(DecodeError::Malformed(
                            "an ArchiveSegReply chunk past the end of its segment",
                        ));
                    }
                }
                Body::ArchiveSegReply {
                    first_lsn,
                    incarnation,
                    total_len,
                    offset,
                    digest,
                    found,
                    chunk,
                }
            }
            GOSSIP_PUSH => {
                let payload = r.frame()?;
                check_gossip_payload_wire(
                    &payload,
                    "a GossipPush with empty payload",
                    "a GossipPush payload exceeds limit",
                )
                .map_err(DecodeError::Malformed)?;
                Body::GossipPush { payload }
            }
            GOSSIP_DIGEST => {
                let partitions = r.u32()?;
                let digest = r.frame()?;
                check_gossip_digest_wire(partitions, &digest).map_err(DecodeError::Malformed)?;
                Body::GossipDigest { partitions, digest }
            }
            GOSSIP_DIFF => {
                let payload = r.frame()?;
                check_gossip_payload_wire(
                    &payload,
                    "a GossipDiff with empty payload",
                    "a GossipDiff payload exceeds limit",
                )
                .map_err(DecodeError::Malformed)?;
                Body::GossipDiff { payload }
            }
            LOW_WATER => Body::LowWater {
                low_water: r.u64()?,
            },
            _ => return Err(DecodeError::UnknownTag(tag)),
        };
        if r.left() != 0 {
            return Err(DecodeError::Malformed("bytes after the message"));
        }
        Ok(Message {
            cluster_id,
            partition,
            from,
            epoch,
            stint,
            view,
            body,
        })
    }
}

struct Reader<'a> {
    bytes: &'a Bytes,
    at: usize,
}

impl Reader<'_> {
    fn left(&self) -> usize {
        self.bytes.len() - self.at
    }

    fn take(&mut self, n: usize) -> Result<&[u8], DecodeError> {
        if self.left() < n {
            return Err(DecodeError::Malformed("message cut short"));
        }
        let s = &self.bytes[self.at..self.at + n];
        self.at += n;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, DecodeError> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, DecodeError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self) -> Result<u64, DecodeError> {
        let b = self.take(8)?;
        let mut x = [0u8; 8];
        x.copy_from_slice(b);
        Ok(u64::from_le_bytes(x))
    }

    fn frame(&mut self) -> Result<Bytes, DecodeError> {
        let n = self.u32()? as usize;
        if self.left() < n {
            return Err(DecodeError::Malformed("batch longer than the message"));
        }
        let frame = self.bytes.slice(self.at..self.at + n);
        self.at += n;
        Ok(frame)
    }

    fn rest(&mut self) -> Bytes {
        let slice = self.bytes.slice(self.at..);
        self.at = self.bytes.len();
        slice
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zr_core::Records;
    use zr_wal::batch::{check_batch, encode_batch};

    fn frame() -> Bytes {
        let mut r = Records::new();
        r.push(b"one");
        r.push(b"two");
        let mut out = Vec::new();
        encode_batch(&mut out, Lsn(5), 2, 77, &r);
        Bytes::from(out)
    }

    fn sample_epoch_record() -> Bytes {
        use crate::members::{AddressUse, Member, MemberAddress, Members};
        let members = Members::from_vec(vec![
            Member {
                node: 0,
                stint: 0,
                addresses: vec![MemberAddress {
                    use_kind: AddressUse::Peer,
                    address: "127.0.0.1:7001".to_owned(),
                }],
            },
            Member {
                node: 1,
                stint: 2,
                addresses: vec![MemberAddress {
                    use_kind: AddressUse::Peer,
                    address: "127.0.0.1:7002".to_owned(),
                }],
            },
        ])
        .unwrap();
        let rec = GroupRecord {
            epoch: 3,
            q: 42,
            hash: 0x1122_3344_5566_7788,
            first_view: 5,
            members,
        };
        rec.to_bytes()
    }

    fn v1_no_form_reason(body: &Body) -> Option<&'static str> {
        match body {
            Body::DoViewChange { whole: false, .. } => Some("a DoViewChange that is not whole"),
            Body::Headers { headers, .. } if headers.iter().any(MarkedHeader::is_control) => {
                Some("a Headers with a marked batch header")
            }
            Body::RecoveryResponse { normal: false, .. } => {
                Some("a RecoveryResponse from a replica not in normal status")
            }
            Body::Epoch { .. } => Some("an Epoch notice"),
            Body::ArchiveSegRequest { .. } => Some("an ArchiveSegRequest"),
            Body::ArchiveSegReply { .. } => Some("an ArchiveSegReply"),
            Body::GossipPush { .. } => Some("a GossipPush"),
            Body::GossipDigest { .. } => Some("a GossipDigest"),
            Body::GossipDiff { .. } => Some("a GossipDiff"),
            Body::LowWater { .. } => Some("a LowWater notice"),
            _ => None,
        }
    }

    fn every_body() -> Vec<Body> {
        let h = check_batch(&frame()).unwrap();
        vec![
            Body::Prepare {
                commit: 3,
                commit_mem: 3,
                want: 0,
                frame: frame(),
            },
            Body::PrepareOk {
                head: 6,
                hash: 99,
                round: 4,
                lease: 100_000_000,
                memory: 6,
                memory_hash: 99,
                low_water: 0,
                store: StorePosition::NONE,
            },
            Body::Commit {
                commit: 4,
                commit_mem: 4,
                head: 6,
                round: 2,
            },
            Body::StartViewChange,
            Body::DoViewChange {
                log_view: 1,
                commit: 2,
                head: 6,
                head_hash: 5,
                whole: true,
                flags: 0,
                q_rec: 0,
                incarnation: 0,
                incarnation_at: 0,
            },
            Body::DoViewChange {
                log_view: 1,
                commit: 2,
                head: 4,
                head_hash: 0,
                whole: false,
                flags: 0,
                q_rec: 0,
                incarnation: 0,
                incarnation_at: 0,
            },
            Body::StartView {
                commit: 2,
                head: 6,
                incarnation: 0,
                incarnation_at: 0,
            },
            Body::HeadersRequest { after: 4 },
            Body::Headers {
                normal: true,
                log_view: 2,
                head: 6,
                head_hash: 8,
                after: 4,
                after_hash: 77,
                base: 3,
                base_hash: 41,
                headers: vec![MarkedHeader::plain(h), MarkedHeader::plain(h)],
            },
            Body::Headers {
                normal: true,
                log_view: 2,
                head: 6,
                head_hash: 8,
                after: 4,
                after_hash: 77,
                base: 3,
                base_hash: 41,
                headers: vec![MarkedHeader::marked(BatchHeader { count: 1, ..h })],
            },
            Body::Headers {
                normal: false,
                log_view: 0,
                head: 0,
                head_hash: 0,
                after: 0,
                after_hash: 0,
                base: 0,
                base_hash: 0,
                headers: Vec::new(),
            },
            Body::RepairRequest { first: 5, hash: 9 },
            Body::Repair {
                first: 5,
                hash: 9,
                base: 0,
                frame: Some(frame()),
            },
            Body::Repair {
                first: 5,
                hash: 9,
                base: 11,
                frame: None,
            },
            Body::Recovery { nonce: 12 },
            Body::RecoveryResponse {
                nonce: 12,
                commit: 3,
                head: 6,
                incarnation: 0,
                incarnation_at: 0,
                normal: true,
                log_view: 0,
                head_hash: 0,
            },
            Body::RecoveryResponse {
                nonce: 12,
                commit: 3,
                head: 6,
                incarnation: 0,
                incarnation_at: 0,
                normal: false,
                log_view: 4,
                head_hash: 0xbeef,
            },
            Body::InstallSnap {
                snap_lsn: 40,
                total_len: 100,
                base: 38,
                base_hash: 0xabc,
                offset: 64,
                crc: 0x1234_5678,
                chunk: Bytes::from_static(b"thirty-six bytes of a snapshot file"),
            },
            Body::InstallSnap {
                snap_lsn: 0,
                total_len: 0,
                base: 0,
                base_hash: 0,
                offset: 0,
                crc: 0,
                chunk: Bytes::new(),
            },
            Body::SnapRequest {
                snap_lsn: 40,
                offset: 64,
            },
            Body::PreVote { nonce: 13 },
            Body::PreVoteAnswer {
                nonce: 13,
                yes: true,
            },
            Body::PreVoteAnswer {
                nonce: 13,
                yes: false,
            },
            Body::Epoch {
                record: sample_epoch_record(),
            },
            Body::ArchiveSegRequest {
                first_lsn: 1,
                incarnation: 7,
                offset: 128,
                max_bytes: 65_536,
                digest: [0x11; 32],
            },
            Body::ArchiveSegReply {
                first_lsn: 1,
                incarnation: 7,
                total_len: 256,
                offset: 128,
                digest: [0x11; 32],
                found: true,
                chunk: Bytes::from_static(b"archive-segment-bytes"),
            },
            Body::ArchiveSegReply {
                first_lsn: 1,
                incarnation: 7,
                total_len: 0,
                offset: 0,
                digest: [0u8; 32],
                found: false,
                chunk: Bytes::new(),
            },
            Body::GossipPush {
                payload: Bytes::from_static(b"gossip-push-entries"),
            },
            Body::GossipDigest {
                partitions: 16,
                digest: Bytes::from(vec![0u8; zr_core::placement::digest_len(16)]),
            },
            Body::GossipDiff {
                payload: Bytes::from_static(b"gossip-diff-entries"),
            },
            Body::LowWater { low_water: 42 },
        ]
    }

    /// Every version a build of this source can encode and read: those of
    /// [`Versions::KNOWN`], which no test widens, as one may widen
    /// [`Versions::known`] while another runs.
    fn every_version() -> std::ops::RangeInclusive<u16> {
        Versions::KNOWN.lowest()..=Versions::KNOWN.highest()
    }

    #[test]
    fn every_message_reads_back_as_it_was_written() {
        for version in every_version() {
            for body in every_body() {
                let m = Message {
                    cluster_id: 7,
                    partition: 3,
                    from: 2,
                    epoch: 0,
                    stint: 0,
                    view: 9,
                    body,
                };
                let mut out = Vec::new();
                let res = m.encode_at(version, &mut out);
                if version == 1
                    && let Some(what) = v1_no_form_reason(&m.body)
                {
                    assert_eq!(res, Err(EncodeError::NoForm { version: 1, what }));
                    assert!(out.is_empty());
                    continue;
                }
                res.unwrap();
                let bytes = Bytes::from(out);
                assert_eq!(
                    Message::decode_at(version, &bytes).unwrap(),
                    m,
                    "at version {version}"
                );
            }
        }
    }

    #[test]
    fn a_message_cut_short_or_followed_by_more_bytes_is_refused() {
        for version in every_version() {
            for body in every_body() {
                let m = Message {
                    cluster_id: 7,
                    partition: 3,
                    from: 2,
                    epoch: 0,
                    stint: 0,
                    view: 9,
                    body,
                };
                let mut out = Vec::new();
                let res = m.encode_at(version, &mut out);
                if version == 1
                    && let Some(what) = v1_no_form_reason(&m.body)
                {
                    assert_eq!(res, Err(EncodeError::NoForm { version: 1, what }));
                    assert!(out.is_empty());
                    continue;
                }
                res.unwrap();
                for cut in 0..out.len() {
                    let bytes = Bytes::copy_from_slice(&out[..cut]);
                    assert!(
                        Message::decode_at(version, &bytes).is_err(),
                        "{m:?} cut at {cut} at version {version}"
                    );
                }
                out.push(0);
                assert!(
                    Message::decode_at(version, &Bytes::from(out)).is_err(),
                    "{m:?} with a byte more at version {version}"
                );
            }
            assert!(
                Message::decode_at(version, &Bytes::from_static(&[0; 40])).is_err(),
                "at version {version}"
            );
        }
    }

    #[test]
    fn a_do_view_change_whose_flag_is_neither_0_nor_1_is_refused() {
        for whole in [false, true] {
            let m = Message {
                cluster_id: 7,
                partition: 3,
                from: 2,
                epoch: 0,
                stint: 0,
                view: 9,
                body: Body::DoViewChange {
                    log_view: 1,
                    commit: 2,
                    head: 6,
                    head_hash: 5,
                    whole,
                    flags: 0,
                    q_rec: 0,
                    incarnation: 0,
                    incarnation_at: 0,
                },
            };
            let mut out = Vec::new();
            m.encode_at(2, &mut out).unwrap();
            assert_eq!(out[67], u8::from(whole), "whole sits right after head_hash");
            out[67] = 2;
            assert_eq!(
                Message::decode_at(2, &Bytes::from(out)),
                Err(DecodeError::Malformed("a flag is neither 0 nor 1"))
            );
        }
    }

    #[test]
    fn a_do_view_change_without_its_last_byte_is_refused_as_cut_short() {
        // Version 2 always carries epoch, stint, whole, and the version 2
        // view-change tail, so a DoViewChange missing its last byte (or its
        // whole flag) is refused as cut short; at version 1 the 55-byte form
        // without them is the only one and reads as whole with absent defaults.
        for whole in [false, true] {
            let m = Message {
                cluster_id: 7,
                partition: 3,
                from: 2,
                epoch: 0,
                stint: 0,
                view: 9,
                body: Body::DoViewChange {
                    log_view: 1,
                    commit: 2,
                    head: 6,
                    head_hash: 5,
                    whole,
                    flags: 0,
                    q_rec: 0,
                    incarnation: 0,
                    incarnation_at: 0,
                },
            };
            let mut out = Vec::new();
            m.encode_at(2, &mut out).unwrap();
            assert_eq!(out.len(), 82);
            assert_eq!(out[67], u8::from(whole));
            assert_eq!(
                Message::decode_at(2, &Bytes::copy_from_slice(&out[..67])),
                Err(DecodeError::Malformed("message cut short"))
            );
            out.pop();
            assert_eq!(
                Message::decode_at(2, &Bytes::from(out)),
                Err(DecodeError::Malformed("message cut short"))
            );
        }
    }

    #[test]
    fn a_version_one_do_view_change_has_no_flag_and_reads_back_as_whole() {
        let m = Message::new(
            7,
            3,
            2,
            9,
            Body::DoViewChange {
                log_view: 1,
                commit: 2,
                head: 6,
                head_hash: 5,
                whole: true,
                flags: 0,
                q_rec: 0,
                incarnation: 0,
                incarnation_at: 0,
            },
        );
        let golden = "0507000000000000000300000002000900000000000000\
                      0100000000000000020000000000000006000000000000000500000000000000";
        let mut out = Vec::new();
        m.encode_at(1, &mut out).unwrap();
        assert_eq!(hex(&out), golden);
        assert_eq!(out.len(), 23 + 32);
        let bytes = Bytes::from(out.clone());
        assert_eq!(Message::decode_at(1, &bytes), Ok(m));
        for trailing in [0u8, 1u8] {
            let mut extra = out.clone();
            extra.push(trailing);
            assert_eq!(
                Message::decode_at(1, &Bytes::from(extra)),
                Err(DecodeError::Malformed("bytes after the message"))
            );
        }
    }

    #[test]
    fn a_do_view_change_that_is_not_whole_has_no_version_one_form_and_ends_with_zero_at_version_two()
     {
        let m = Message::new(
            7,
            3,
            2,
            9,
            Body::DoViewChange {
                log_view: 1,
                commit: 2,
                head: 4,
                head_hash: 0,
                whole: false,
                flags: 0,
                q_rec: 0,
                incarnation: 0,
                incarnation_at: 0,
            },
        );
        let mut out = Vec::new();
        assert!(m.encode_at(1, &mut out).is_err());
        assert!(out.is_empty());
        m.encode_at(2, &mut out).unwrap();
        assert_eq!(out[67], 0);
        assert_eq!(out.len(), 35 + 32 + 15);
        assert_eq!(Message::decode_at(2, &Bytes::from(out)), Ok(m));
    }

    #[test]
    fn a_count_of_headers_larger_than_the_message_allocates_nothing() {
        let m = Message {
            cluster_id: 1,
            partition: 0,
            from: 0,
            epoch: 0,
            stint: 0,
            view: 0,
            body: Body::Headers {
                normal: true,
                log_view: 0,
                head: 0,
                head_hash: 0,
                after: 0,
                after_hash: 0,
                base: 0,
                base_hash: 0,
                headers: Vec::new(),
            },
        };
        let mut out = Vec::new();
        m.encode_at(NEWEST, &mut out).unwrap();
        let n = out.len();
        out[n - 2..].copy_from_slice(&u16::MAX.to_le_bytes());
        assert_eq!(
            Message::decode_at(NEWEST, &Bytes::from(out)),
            Err(DecodeError::Malformed("more headers than bytes"))
        );
    }

    #[test]
    fn a_chunk_that_reaches_past_its_snapshot_or_a_base_after_the_snapshot_is_refused() {
        let chunk = |offset: u64, total_len: u64, base: u64| Message {
            cluster_id: 1,
            partition: 0,
            from: 0,
            epoch: 0,
            stint: 0,
            view: 0,
            body: Body::InstallSnap {
                snap_lsn: 10,
                total_len,
                base,
                base_hash: 0,
                offset,
                crc: 0,
                chunk: Bytes::from_static(b"0123456789"),
            },
        };
        let decode = |m: Message| {
            let mut out = Vec::new();
            m.encode_at(NEWEST, &mut out).unwrap();
            Message::decode_at(NEWEST, &Bytes::from(out))
        };
        assert!(decode(chunk(10, 20, 10)).is_ok());
        assert_eq!(
            decode(chunk(11, 20, 10)),
            Err(DecodeError::Malformed(
                "a chunk past the end of its snapshot"
            ))
        );
        assert_eq!(
            decode(chunk(u64::MAX - 3, u64::MAX, 10)),
            Err(DecodeError::Malformed(
                "a chunk past the end of its snapshot"
            ))
        );
        assert_eq!(
            decode(chunk(0, 20, 11)),
            Err(DecodeError::Malformed("a snapshot whose base is after it"))
        );
    }

    /// One message of each tag, with the bytes the first version of the
    /// peer protocol froze it as: its header, then its body, in hex.
    fn frozen() -> Vec<(Body, &'static str)> {
        let frame = Bytes::from_static(b"frame");
        vec![
            (
                Body::Prepare {
                    commit: 3,
                    commit_mem: 3,
                    want: 0,
                    frame: frame.clone(),
                },
                "0300000000000000050000006672616d65",
            ),
            (
                Body::PrepareOk {
                    head: 6,
                    hash: 99,
                    round: 4,
                    lease: 100_000_000,
                    memory: 6,
                    memory_hash: 99,
                    low_water: 0,
                    store: StorePosition::NONE,
                },
                "06000000000000006300000000000000040000000000000000e1f50500000000",
            ),
            (
                Body::Commit {
                    commit: 4,
                    commit_mem: 4,
                    head: 6,
                    round: 2,
                },
                "040000000000000006000000000000000200000000000000",
            ),
            (Body::StartViewChange, ""),
            (
                Body::DoViewChange {
                    log_view: 1,
                    commit: 2,
                    head: 6,
                    head_hash: 5,
                    whole: true,
                    flags: 0,
                    q_rec: 0,
                    incarnation: 0,
                    incarnation_at: 0,
                },
                "0100000000000000020000000000000006000000000000000500000000000000",
            ),
            (
                Body::StartView {
                    commit: 2,
                    head: 6,
                    incarnation: 0,
                    incarnation_at: 0,
                },
                "02000000000000000600000000000000",
            ),
            (Body::HeadersRequest { after: 4 }, "0400000000000000"),
            (
                Body::Headers {
                    normal: true,
                    log_view: 2,
                    head: 6,
                    head_hash: 8,
                    after: 4,
                    after_hash: 77,
                    base: 3,
                    base_hash: 41,
                    headers: vec![MarkedHeader::plain(BatchHeader {
                        first: Lsn(5),
                        count: 2,
                        view: 1,
                        parent: 77,
                        body_len: 10,
                        body_crc: 0xdead,
                    })],
                },
                "01020000000000000006000000000000000800000000000000040000000000\
                 00004d0000000000000003000000000000002900000000000000010005000000\
                 000000000200000001000000000000004d000000000000000a000000adde0000",
            ),
            (
                Body::RepairRequest { first: 5, hash: 9 },
                "05000000000000000900000000000000",
            ),
            (
                Body::Repair {
                    first: 5,
                    hash: 9,
                    base: 11,
                    frame: Some(frame),
                },
                "050000000000000009000000000000000b0000000000000001050000006672616d65",
            ),
            (Body::Recovery { nonce: 12 }, "0c00000000000000"),
            (
                Body::RecoveryResponse {
                    nonce: 12,
                    commit: 3,
                    head: 6,
                    incarnation: 0,
                    incarnation_at: 0,
                    normal: true,
                    log_view: 0,
                    head_hash: 0,
                },
                "0c0000000000000003000000000000000600000000000000",
            ),
            (
                Body::InstallSnap {
                    snap_lsn: 40,
                    total_len: 100,
                    base: 38,
                    base_hash: 0xabc,
                    offset: 64,
                    crc: 0x1234_5678,
                    chunk: Bytes::from_static(b"chunk"),
                },
                "280000000000000064000000000000002600000000000000bc0a0000000000\
                 00400000000000000078563412050000006368756e6b",
            ),
            (
                Body::SnapRequest {
                    snap_lsn: 40,
                    offset: 64,
                },
                "28000000000000004000000000000000",
            ),
            (Body::PreVote { nonce: 13 }, "0d00000000000000"),
            (
                Body::PreVoteAnswer {
                    nonce: 13,
                    yes: true,
                },
                "0d0000000000000001",
            ),
        ]
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn the_first_version_of_every_message_is_the_bytes_it_was_frozen_as() {
        let frozen = frozen();
        assert_eq!(
            frozen.len(),
            usize::from(PRE_VOTE_ANSWER),
            "one of each tag"
        );
        for (tag, (body, after)) in (PREPARE..=PRE_VOTE_ANSWER).zip(frozen) {
            let m = Message::new(7, 3, 2, 9, body);
            // The header every message begins with: the tag, the cluster,
            // the partition, the sender and the view.
            let header = format!("{tag:02x}07000000000000000300000002000900000000000000");
            // There is no version by default: the lowest a build knows is
            // the first, whose bytes are frozen.
            for version in [Versions::KNOWN.lowest(), FIRST] {
                let mut out = Vec::new();
                m.encode_at(version, &mut out).unwrap();
                assert_eq!(hex(&out), format!("{header}{after}"), "{m:?}");
                let bytes = Bytes::from(out);
                assert_eq!(Message::decode_at(version, &bytes).as_ref(), Ok(&m));
                assert_eq!(Message::decode_at(FIRST, &bytes).as_ref(), Ok(&m));
            }
        }
    }

    #[test]
    fn a_tag_the_version_does_not_have_is_told_apart_from_bytes_that_are_wrong() {
        let mut out = Vec::new();
        Message::new(7, 3, 2, 9, Body::StartViewChange)
            .encode_at(FIRST, &mut out)
            .unwrap();
        out[0] = 0xee;
        out.extend_from_slice(b"a body the version does not know");
        let bytes = Bytes::from(out);
        assert_eq!(
            Message::decode_at(NEWEST, &bytes),
            Err(DecodeError::UnknownTag(0xee))
        );
        assert_eq!(
            Message::decode_at(FIRST, &bytes),
            Err(DecodeError::UnknownTag(0xee))
        );
        // The tag is told once the first 15 bytes, which every message of
        // every version begins with, are whole: an unknown tag is unknown
        // however long what follows it is. Fewer are wrong bytes, whatever
        // the tag.
        assert_eq!(
            Message::decode_at(FIRST, &bytes.slice(..14)),
            Err(DecodeError::Malformed("message cut short"))
        );
        for len in [15, 16, 22] {
            assert_eq!(
                Message::decode_at(FIRST, &bytes.slice(..len)),
                Err(DecodeError::UnknownTag(0xee)),
                "{len} bytes"
            );
        }
        let text = DecodeError::UnknownTag(0xee).to_string();
        assert!(text.contains("238"), "{text}");
    }

    #[test]
    fn a_version_two_do_view_change_carries_its_whole_flag() {
        let base = "0507000000000000000300000002000000000000000000000000000900000000000000\
                    0100000000000000020000000000000006000000000000000500000000000000";
        for (whole, suffix) in [
            (true, "010000000000000000000000000000"),
            (false, "000000000000000000000000000000"),
        ] {
            let m = Message::new(
                7,
                3,
                2,
                9,
                Body::DoViewChange {
                    log_view: 1,
                    commit: 2,
                    head: 6,
                    head_hash: 5,
                    whole,
                    flags: 0,
                    q_rec: 0,
                    incarnation: 0,
                    incarnation_at: 0,
                },
            );
            let mut out = Vec::new();
            m.encode_at(2, &mut out).unwrap();
            assert_eq!(hex(&out), format!("{base}{suffix}"));
            assert_eq!(Message::decode_at(2, &Bytes::from(out)), Ok(m));
        }
        let err = EncodeError::NoForm {
            version: 1,
            what: "a DoViewChange that is not whole",
        };
        assert_eq!(
            err.to_string(),
            "version 1 has no form for a DoViewChange that is not whole"
        );
    }

    #[test]
    fn a_version_this_build_does_not_know_is_refused_both_ways() {
        let m = Message::new(7, 3, 2, 9, Body::StartViewChange);
        for version in [0, Versions::KNOWN.highest() + 1, u16::MAX] {
            let mut out = Vec::new();
            assert_eq!(
                m.encode_at(version, &mut out),
                Err(EncodeError::UnknownVersion(version))
            );
            assert!(out.is_empty());
            let mut good = Vec::new();
            m.encode_at(NEWEST, &mut good).unwrap();
            assert_eq!(
                Message::decode_at(version, &Bytes::from(good)),
                Err(DecodeError::UnknownVersion(version))
            );
        }
    }

    #[test]
    fn two_ranges_share_the_highest_version_both_hold_whichever_asks() {
        let v = |lowest, highest| Versions::new(lowest, highest).unwrap();
        assert_eq!(Versions::new(0, 1), None);
        assert_eq!(Versions::new(2, 1), None);
        assert_eq!(Versions::default(), Versions::RELEASED);
        assert_eq!(
            (Versions::RELEASED.lowest(), Versions::RELEASED.highest()),
            (NEWEST, NEWEST)
        );
        assert!(Versions::RELEASED.within(Versions::KNOWN));
        assert!(!Versions::RELEASED.contains(REHEARSED));
        assert_eq!(Versions::KNOWN.contains(REHEARSED), rehearsed(REHEARSED));
        let cases = [
            (v(1, 1), v(1, 1), Some(1)),
            (v(1, 1), v(1, 2), Some(1)),
            (v(1, 2), v(1, 2), Some(2)),
            (v(1, 3), v(2, 5), Some(3)),
            (v(2, 2), v(1, 3), Some(2)),
            (v(1, 1), v(2, 2), None),
            (v(1, 2), v(3, 4), None),
        ];
        for (a, b, shared) in cases {
            assert_eq!(a.shared(b), shared, "{a} and {b}");
            assert_eq!(b.shared(a), shared, "{b} and {a}");
        }
        assert!(v(1, 3).contains(2) && !v(1, 3).contains(4) && !v(2, 3).contains(1));
        assert!(v(2, 3).within(v(1, 3)) && !v(1, 3).within(v(2, 3)));
        assert_eq!(v(1, 1).to_string(), "version 1");
        assert_eq!(v(1, 2).to_string(), "versions 1 to 2");
    }

    #[test]
    fn a_build_knows_no_version_past_the_newest_whatever_features_it_was_built_with() {
        // What a version means never hangs on how the build was made: the
        // version made up for the tests of upgrades is known only once a
        // test that rehearses one says so as it runs, which none here does.
        assert_eq!(Versions::KNOWN, Versions::new(FIRST, NEWEST).unwrap());
        assert!(!rehearsed(REHEARSED));
        let m = Message::new(7, 3, 2, 9, Body::StartViewChange);
        let mut out = Vec::new();
        assert_eq!(
            m.encode_at(REHEARSED, &mut out),
            Err(EncodeError::UnknownVersion(REHEARSED))
        );
        assert!(out.is_empty());
        assert_eq!(
            Message::decode_at(REHEARSED, &Bytes::new()),
            Err(DecodeError::UnknownVersion(REHEARSED))
        );
    }

    #[test]
    fn the_peer_messages_round_trip_with_both_points_the_want_and_the_incarnation() {
        let seal_hash = [
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
            0x1e, 0x1f,
        ];
        let cases: Vec<(u8, Body, &'static str, usize)> = vec![
            (
                PREPARE,
                Body::Prepare {
                    commit: 3,
                    commit_mem: 9,
                    want: 3,
                    frame: Bytes::from_static(b"frame"),
                },
                "0300000000000000050000006672616d65090000000000000003",
                61,
            ),
            (
                PREPARE_OK,
                Body::PrepareOk {
                    head: 6,
                    hash: 99,
                    round: 4,
                    lease: 100_000_000,
                    memory: 12,
                    memory_hash: 0xfeed_face_cafe_beef,
                    low_water: 5,
                    store: StorePosition {
                        applied: 10,
                        runs_owed: 2,
                        sealed_boundary: 7,
                        sealed_position: 11,
                        seal_hash,
                        flags: StorePosition::FLAG_RECEIVING | StorePosition::FLAG_HAS_TABLES,
                    },
                },
                "06000000000000006300000000000000040000000000000000e1f50500000000\
                 0c00000000000000efbefecacefaedfe0500000000000000\
                 0a00000000000000020000000000000007000000000000000b00000000000000\
                 101112131415161718191a1b1c1d1e1f03",
                140,
            ),
            (
                COMMIT,
                Body::Commit {
                    commit: 4,
                    commit_mem: 8,
                    head: 6,
                    round: 2,
                },
                "0400000000000000060000000000000002000000000000000800000000000000",
                67,
            ),
            (
                DO_VIEW_CHANGE,
                Body::DoViewChange {
                    log_view: 1,
                    commit: 2,
                    head: 6,
                    head_hash: 5,
                    whole: false,
                    flags: Body::DVC_FLAGS_MASK,
                    q_rec: 3,
                    incarnation: 42,
                    incarnation_at: 1_700_000_000_123,
                },
                "0100000000000000020000000000000006000000000000000500000000000000\
                 0007032a0000007b68e5cf8b010000",
                82,
            ),
            (
                START_VIEW,
                Body::StartView {
                    commit: 2,
                    head: 6,
                    incarnation: 42,
                    incarnation_at: 1_700_000_000_123,
                },
                "020000000000000006000000000000002a0000007b68e5cf8b010000",
                63,
            ),
            (
                RECOVERY_RESPONSE,
                Body::RecoveryResponse {
                    nonce: 12,
                    commit: 3,
                    head: 6,
                    incarnation: 42,
                    incarnation_at: 1_700_000_000_123,
                    normal: false,
                    log_view: 7,
                    head_hash: 0x0102_0304_0506_0708,
                },
                "0c00000000000000030000000000000006000000000000002a0000007b68e5cf8b010000\
                 0007000000000000000807060504030201",
                88,
            ),
        ];
        for (tag, body, expected_body, expected_len) in cases {
            let m = Message::new(7, 3, 2, 9, body);
            let header = format!(
                "{tag:02x}07000000000000000300000002000000000000000000000000000900000000000000"
            );
            let mut out = Vec::new();
            m.encode_at(2, &mut out).unwrap();
            assert_eq!(out.len(), expected_len, "tag {tag}");
            assert_eq!(hex(&out), format!("{header}{expected_body}"), "tag {tag}");
            let bytes = Bytes::from(out.clone());
            let decoded = Message::decode_at(2, &bytes).unwrap();
            assert_eq!(decoded, m, "tag {tag}");
            if let Body::Prepare { ref frame, .. } = decoded.body {
                let within = bytes.as_ptr_range();
                assert!(
                    within.contains(&frame.as_ptr()) && frame.as_ptr_range().end <= within.end,
                    "decoded Prepare frame must slice the input buffer without copying"
                );
            }
            for cut in 0..out.len() {
                assert!(
                    Message::decode_at(2, &Bytes::copy_from_slice(&out[..cut])).is_err(),
                    "tag {tag} cut at {cut}"
                );
            }
            let mut extra = out;
            extra.push(0);
            assert_eq!(
                Message::decode_at(2, &Bytes::from(extra)),
                Err(DecodeError::Malformed("bytes after the message")),
                "tag {tag} trailing byte"
            );
        }
    }

    #[test]
    fn the_peer_messages_of_version_two_carry_every_field_with_the_mode_off_values_and_version_one_is_unchanged()
     {
        let frozen_v1 = frozen();
        assert_eq!(
            frozen_v1.len(),
            usize::from(PRE_VOTE_ANSWER),
            "one of each tag"
        );
        let v2_tails: [&str; 16] = [
            // 1: Prepare (+9: commit_mem=3, want=0)
            "030000000000000000",
            // 2: PrepareOk (+73: memory=6, memory_hash=99, low_water=0, store=49 zero bytes)
            "060000000000000063000000000000000000000000000000\
             000000000000000000000000000000000000000000000000\
             00000000000000000000000000000000000000000000000000",
            // 3: Commit (+8: commit_mem=4)
            "0400000000000000",
            // 4: StartViewChange
            "",
            // 5: DoViewChange (+15: whole=1, flags=0, q_rec=0, incarnation=0, incarnation_at=0)
            "010000000000000000000000000000",
            // 6: StartView (+12: incarnation=0, incarnation_at=0)
            "000000000000000000000000",
            // 7: HeadersRequest unchanged
            "",
            // 8: Headers (+1 mark byte for the single header)
            "00",
            // 9..=11 unchanged
            "",
            "",
            "",
            // 12: RecoveryResponse (+29: incarnation=0, incarnation_at=0, normal=1, log_view=0, head_hash=0)
            "0000000000000000000000000100000000000000000000000000000000",
            // 13..=16 unchanged
            "",
            "",
            "",
            "",
        ];
        for ((tag, (body, v1_after)), v2_tail) in
            (PREPARE..=PRE_VOTE_ANSWER).zip(frozen_v1).zip(v2_tails)
        {
            let m = Message::new(7, 3, 2, 9, body);
            let header_v1 = format!("{tag:02x}07000000000000000300000002000900000000000000");
            let header_v2 = format!(
                "{tag:02x}07000000000000000300000002000000000000000000000000000900000000000000"
            );

            let mut out_v1 = Vec::new();
            m.encode_at(1, &mut out_v1).unwrap();
            assert_eq!(
                hex(&out_v1),
                format!("{header_v1}{v1_after}"),
                "v1 tag {tag}"
            );
            let bytes_v1 = Bytes::from(out_v1);
            let decoded_v1 = Message::decode_at(1, &bytes_v1).unwrap();
            assert_eq!(decoded_v1, m, "v1 round-trip tag {tag}");
            if let Body::Prepare { ref frame, .. } = decoded_v1.body {
                let within = bytes_v1.as_ptr_range();
                assert!(within.contains(&frame.as_ptr()) && frame.as_ptr_range().end <= within.end);
            }

            let mut out_v2 = Vec::new();
            m.encode_at(2, &mut out_v2).unwrap();
            assert_eq!(
                hex(&out_v2),
                format!("{header_v2}{v1_after}{v2_tail}"),
                "v2 tag {tag}"
            );
            if tag == PREPARE_OK {
                assert_eq!(out_v2.len(), 140);
            }
            assert_eq!(
                Message::decode_at(2, &Bytes::from(out_v2)),
                Ok(m),
                "v2 round-trip tag {tag}"
            );
        }
    }

    #[test]
    fn no_message_at_peer_version_one_carries_a_value_version_one_cannot_say() {
        let base_prepare = || Body::Prepare {
            commit: 3,
            commit_mem: 3,
            want: 0,
            frame: Bytes::from_static(b"frame"),
        };
        let base_prepare_ok = || Body::PrepareOk {
            head: 6,
            hash: 99,
            round: 4,
            lease: 100_000_000,
            memory: 6,
            memory_hash: 99,
            low_water: 0,
            store: StorePosition::NONE,
        };
        let base_dvc = || Body::DoViewChange {
            log_view: 1,
            commit: 2,
            head: 6,
            head_hash: 5,
            whole: true,
            flags: 0,
            q_rec: 0,
            incarnation: 0,
            incarnation_at: 0,
        };

        let mut refused: Vec<(&'static str, Body)> = vec![
            (
                "Prepare commit_mem > commit",
                match base_prepare() {
                    Body::Prepare { commit, frame, .. } => Body::Prepare {
                        commit,
                        commit_mem: 4,
                        want: 0,
                        frame,
                    },
                    _ => unreachable!(),
                },
            ),
            (
                "Prepare commit_mem < commit",
                match base_prepare() {
                    Body::Prepare { commit, frame, .. } => Body::Prepare {
                        commit,
                        commit_mem: 2,
                        want: 0,
                        frame,
                    },
                    _ => unreachable!(),
                },
            ),
            (
                "Prepare want nonzero",
                match base_prepare() {
                    Body::Prepare {
                        commit,
                        commit_mem,
                        frame,
                        ..
                    } => Body::Prepare {
                        commit,
                        commit_mem,
                        want: 2,
                        frame,
                    },
                    _ => unreachable!(),
                },
            ),
            (
                "PrepareOk memory > head",
                match base_prepare_ok() {
                    Body::PrepareOk {
                        head,
                        hash,
                        round,
                        lease,
                        memory_hash,
                        low_water,
                        store,
                        ..
                    } => Body::PrepareOk {
                        head,
                        hash,
                        round,
                        lease,
                        memory: 7,
                        memory_hash,
                        low_water,
                        store,
                    },
                    _ => unreachable!(),
                },
            ),
            (
                "PrepareOk memory < head",
                match base_prepare_ok() {
                    Body::PrepareOk {
                        head,
                        hash,
                        round,
                        lease,
                        memory_hash,
                        low_water,
                        store,
                        ..
                    } => Body::PrepareOk {
                        head,
                        hash,
                        round,
                        lease,
                        memory: 5,
                        memory_hash,
                        low_water,
                        store,
                    },
                    _ => unreachable!(),
                },
            ),
            (
                "PrepareOk memory_hash != hash",
                match base_prepare_ok() {
                    Body::PrepareOk {
                        head,
                        hash,
                        round,
                        lease,
                        memory,
                        low_water,
                        store,
                        ..
                    } => Body::PrepareOk {
                        head,
                        hash,
                        round,
                        lease,
                        memory,
                        memory_hash: 100,
                        low_water,
                        store,
                    },
                    _ => unreachable!(),
                },
            ),
            (
                "PrepareOk low_water nonzero",
                match base_prepare_ok() {
                    Body::PrepareOk {
                        head,
                        hash,
                        round,
                        lease,
                        memory,
                        memory_hash,
                        store,
                        ..
                    } => Body::PrepareOk {
                        head,
                        hash,
                        round,
                        lease,
                        memory,
                        memory_hash,
                        low_water: 1,
                        store,
                    },
                    _ => unreachable!(),
                },
            ),
            (
                "PrepareOk store.applied nonzero",
                Body::PrepareOk {
                    head: 6,
                    hash: 99,
                    round: 4,
                    lease: 0,
                    memory: 6,
                    memory_hash: 99,
                    low_water: 0,
                    store: StorePosition {
                        applied: 1,
                        ..StorePosition::NONE
                    },
                },
            ),
            (
                "PrepareOk store.runs_owed nonzero",
                Body::PrepareOk {
                    head: 6,
                    hash: 99,
                    round: 4,
                    lease: 0,
                    memory: 6,
                    memory_hash: 99,
                    low_water: 0,
                    store: StorePosition {
                        runs_owed: 1,
                        ..StorePosition::NONE
                    },
                },
            ),
            (
                "PrepareOk store.sealed_boundary nonzero",
                Body::PrepareOk {
                    head: 6,
                    hash: 99,
                    round: 4,
                    lease: 0,
                    memory: 6,
                    memory_hash: 99,
                    low_water: 0,
                    store: StorePosition {
                        sealed_boundary: 1,
                        ..StorePosition::NONE
                    },
                },
            ),
            (
                "PrepareOk store.sealed_position nonzero",
                Body::PrepareOk {
                    head: 6,
                    hash: 99,
                    round: 4,
                    lease: 0,
                    memory: 6,
                    memory_hash: 99,
                    low_water: 0,
                    store: StorePosition {
                        sealed_position: 1,
                        ..StorePosition::NONE
                    },
                },
            ),
            (
                "PrepareOk store.flags receiving",
                Body::PrepareOk {
                    head: 6,
                    hash: 99,
                    round: 4,
                    lease: 0,
                    memory: 6,
                    memory_hash: 99,
                    low_water: 0,
                    store: StorePosition {
                        flags: StorePosition::FLAG_RECEIVING,
                        ..StorePosition::NONE
                    },
                },
            ),
            (
                "PrepareOk store.flags has_tables",
                Body::PrepareOk {
                    head: 6,
                    hash: 99,
                    round: 4,
                    lease: 0,
                    memory: 6,
                    memory_hash: 99,
                    low_water: 0,
                    store: StorePosition {
                        flags: StorePosition::FLAG_HAS_TABLES,
                        ..StorePosition::NONE
                    },
                },
            ),
            (
                "Commit commit_mem > commit",
                Body::Commit {
                    commit: 4,
                    commit_mem: 5,
                    head: 6,
                    round: 2,
                },
            ),
            (
                "Commit commit_mem < commit",
                Body::Commit {
                    commit: 4,
                    commit_mem: 3,
                    head: 6,
                    round: 2,
                },
            ),
            (
                "DoViewChange whole false",
                match base_dvc() {
                    Body::DoViewChange {
                        log_view,
                        commit,
                        head,
                        head_hash,
                        ..
                    } => Body::DoViewChange {
                        log_view,
                        commit,
                        head,
                        head_hash,
                        whole: false,
                        flags: 0,
                        q_rec: 0,
                        incarnation: 0,
                        incarnation_at: 0,
                    },
                    _ => unreachable!(),
                },
            ),
            (
                "DoViewChange flag lost",
                match base_dvc() {
                    Body::DoViewChange {
                        log_view,
                        commit,
                        head,
                        head_hash,
                        ..
                    } => Body::DoViewChange {
                        log_view,
                        commit,
                        head,
                        head_hash,
                        whole: true,
                        flags: Body::DVC_FLAG_LOST,
                        q_rec: 0,
                        incarnation: 0,
                        incarnation_at: 0,
                    },
                    _ => unreachable!(),
                },
            ),
            (
                "DoViewChange flag accept_loss",
                match base_dvc() {
                    Body::DoViewChange {
                        log_view,
                        commit,
                        head,
                        head_hash,
                        ..
                    } => Body::DoViewChange {
                        log_view,
                        commit,
                        head,
                        head_hash,
                        whole: true,
                        flags: Body::DVC_FLAG_ACCEPT_LOSS,
                        q_rec: 0,
                        incarnation: 0,
                        incarnation_at: 0,
                    },
                    _ => unreachable!(),
                },
            ),
            (
                "DoViewChange flag auto_allowed",
                match base_dvc() {
                    Body::DoViewChange {
                        log_view,
                        commit,
                        head,
                        head_hash,
                        ..
                    } => Body::DoViewChange {
                        log_view,
                        commit,
                        head,
                        head_hash,
                        whole: true,
                        flags: Body::DVC_FLAG_AUTO_ALLOWED,
                        q_rec: 0,
                        incarnation: 0,
                        incarnation_at: 0,
                    },
                    _ => unreachable!(),
                },
            ),
            (
                "DoViewChange q_rec nonzero",
                match base_dvc() {
                    Body::DoViewChange {
                        log_view,
                        commit,
                        head,
                        head_hash,
                        ..
                    } => Body::DoViewChange {
                        log_view,
                        commit,
                        head,
                        head_hash,
                        whole: true,
                        flags: 0,
                        q_rec: 2,
                        incarnation: 0,
                        incarnation_at: 0,
                    },
                    _ => unreachable!(),
                },
            ),
            (
                "DoViewChange incarnation nonzero",
                match base_dvc() {
                    Body::DoViewChange {
                        log_view,
                        commit,
                        head,
                        head_hash,
                        ..
                    } => Body::DoViewChange {
                        log_view,
                        commit,
                        head,
                        head_hash,
                        whole: true,
                        flags: 0,
                        q_rec: 0,
                        incarnation: 1,
                        incarnation_at: 0,
                    },
                    _ => unreachable!(),
                },
            ),
            (
                "DoViewChange incarnation_at nonzero",
                match base_dvc() {
                    Body::DoViewChange {
                        log_view,
                        commit,
                        head,
                        head_hash,
                        ..
                    } => Body::DoViewChange {
                        log_view,
                        commit,
                        head,
                        head_hash,
                        whole: true,
                        flags: 0,
                        q_rec: 0,
                        incarnation: 0,
                        incarnation_at: 1,
                    },
                    _ => unreachable!(),
                },
            ),
            (
                "StartView incarnation nonzero",
                Body::StartView {
                    commit: 2,
                    head: 6,
                    incarnation: 1,
                    incarnation_at: 0,
                },
            ),
            (
                "StartView incarnation_at nonzero",
                Body::StartView {
                    commit: 2,
                    head: 6,
                    incarnation: 0,
                    incarnation_at: 1,
                },
            ),
            (
                "RecoveryResponse incarnation nonzero",
                Body::RecoveryResponse {
                    nonce: 12,
                    commit: 3,
                    head: 6,
                    incarnation: 1,
                    incarnation_at: 0,
                    normal: true,
                    log_view: 0,
                    head_hash: 0,
                },
            ),
            (
                "RecoveryResponse incarnation_at nonzero",
                Body::RecoveryResponse {
                    nonce: 12,
                    commit: 3,
                    head: 6,
                    incarnation: 0,
                    incarnation_at: 1,
                    normal: true,
                    log_view: 0,
                    head_hash: 0,
                },
            ),
            (
                "RecoveryResponse normal false",
                Body::RecoveryResponse {
                    nonce: 12,
                    commit: 3,
                    head: 6,
                    incarnation: 0,
                    incarnation_at: 0,
                    normal: false,
                    log_view: 0,
                    head_hash: 0,
                },
            ),
            (
                "RecoveryResponse log_view nonzero",
                Body::RecoveryResponse {
                    nonce: 12,
                    commit: 3,
                    head: 6,
                    incarnation: 0,
                    incarnation_at: 0,
                    normal: true,
                    log_view: 2,
                    head_hash: 0,
                },
            ),
            (
                "RecoveryResponse head_hash nonzero",
                Body::RecoveryResponse {
                    nonce: 12,
                    commit: 3,
                    head: 6,
                    incarnation: 0,
                    incarnation_at: 0,
                    normal: true,
                    log_view: 0,
                    head_hash: 99,
                },
            ),
            (
                "Headers marked header",
                Body::Headers {
                    normal: true,
                    log_view: 1,
                    head: 5,
                    head_hash: 9,
                    after: 4,
                    after_hash: 8,
                    base: 0,
                    base_hash: 0,
                    headers: vec![MarkedHeader::marked(BatchHeader {
                        first: Lsn(5),
                        count: 1,
                        view: 1,
                        parent: 8,
                        body_len: 10,
                        body_crc: 1,
                    })],
                },
            ),
            (
                "Epoch notice",
                Body::Epoch {
                    record: sample_epoch_record(),
                },
            ),
        ];
        for i in 0..16 {
            let mut seal_hash = [0u8; 16];
            seal_hash[i] = 1;
            refused.push((
                "PrepareOk store.seal_hash byte nonzero",
                Body::PrepareOk {
                    head: 6,
                    hash: 99,
                    round: 4,
                    lease: 0,
                    memory: 6,
                    memory_hash: 99,
                    low_water: 0,
                    store: StorePosition {
                        seal_hash,
                        ..StorePosition::NONE
                    },
                },
            ));
        }

        for (label, body) in refused {
            let m = Message::new(7, 3, 2, 9, body);
            let mut out = vec![0xaa, 0xbb];
            let res = m.encode_at(1, &mut out);
            assert!(
                matches!(res, Err(EncodeError::NoForm { version: 1, .. })),
                "{label}: got {res:?}"
            );
            assert_eq!(out, [0xaa, 0xbb], "{label} appended bytes on error");

            let mut v2 = Vec::new();
            m.encode_at(2, &mut v2)
                .unwrap_or_else(|e| panic!("{label} must encode at version 2: {e}"));
            assert_eq!(
                Message::decode_at(2, &Bytes::from(v2)),
                Ok(m),
                "{label} round-trip at version 2"
            );
        }
    }

    #[test]
    fn a_version_two_prepare_ok_maps_the_store_position_byte_for_byte() {
        assert_eq!(StorePosition::WIRE_BYTES, 49);
        assert!(StorePosition::NONE.is_none());
        assert_eq!(StorePosition::default(), StorePosition::NONE);

        let wrap = |store: StorePosition| {
            Message::new(
                7,
                3,
                2,
                9,
                Body::PrepareOk {
                    head: 6,
                    hash: 99,
                    round: 4,
                    lease: 100_000_000,
                    memory: 6,
                    memory_hash: 99,
                    low_water: 0,
                    store,
                },
            )
        };

        // All zero writes 49 zero bytes at the end (offsets 91..140).
        let mut empty = Vec::new();
        wrap(StorePosition::NONE).encode_at(2, &mut empty).unwrap();
        assert_eq!(empty.len(), 140);
        assert_eq!(&empty[91..140], &[0u8; 49]);

        // Round-trip every field at 0, 1, and its largest valid value and pin each offset.
        for v in [0u64, 1, u64::MAX] {
            let samples = [
                (
                    StorePosition {
                        applied: v,
                        ..StorePosition::NONE
                    },
                    91..99,
                ),
                (
                    StorePosition {
                        runs_owed: v,
                        ..StorePosition::NONE
                    },
                    99..107,
                ),
                (
                    StorePosition {
                        sealed_boundary: v,
                        ..StorePosition::NONE
                    },
                    107..115,
                ),
                (
                    StorePosition {
                        sealed_position: v,
                        ..StorePosition::NONE
                    },
                    115..123,
                ),
            ];
            for (store, range) in samples {
                assert_eq!(store.is_none(), v == 0);
                let m = wrap(store);
                let mut out = Vec::new();
                m.encode_at(2, &mut out).unwrap();
                assert_eq!(out.len(), 140);
                assert_eq!(&out[range], &v.to_le_bytes());
                assert_eq!(Message::decode_at(2, &Bytes::from(out)), Ok(m));
            }
        }
        for seal_hash in [[0u8; 16], [1u8; 16], [0xffu8; 16]] {
            let store = StorePosition {
                seal_hash,
                ..StorePosition::NONE
            };
            let m = wrap(store);
            let mut out = Vec::new();
            m.encode_at(2, &mut out).unwrap();
            assert_eq!(&out[123..139], &seal_hash);
            assert_eq!(Message::decode_at(2, &Bytes::from(out)), Ok(m));
        }
        for flags in 0..=StorePosition::FLAGS_MASK {
            let store = StorePosition {
                flags,
                ..StorePosition::NONE
            };
            let m = wrap(store);
            let mut out = Vec::new();
            m.encode_at(2, &mut out).unwrap();
            assert_eq!(out[139], flags);
            assert_eq!(Message::decode_at(2, &Bytes::from(out)), Ok(m));
        }

        // Reserved flag bits (2 to 7) are refused on both encode and decode.
        for bit in 2..8u8 {
            let bad = 1u8 << bit;
            let m = wrap(StorePosition {
                flags: bad,
                ..StorePosition::NONE
            });
            let mut out = Vec::new();
            assert!(matches!(
                m.encode_at(2, &mut out),
                Err(EncodeError::NoForm { version: 2, .. })
            ));
            assert!(out.is_empty());

            let mut wire = empty.clone();
            wire[139] = bad;
            assert_eq!(
                Message::decode_at(2, &Bytes::from(wire)),
                Err(DecodeError::Malformed("reserved flag bits are set"))
            );
        }
    }

    #[test]
    fn a_version_two_do_view_change_rejects_reserved_flag_bits() {
        let wrap = |flags: u8| {
            Message::new(
                7,
                3,
                2,
                9,
                Body::DoViewChange {
                    log_view: 1,
                    commit: 2,
                    head: 6,
                    head_hash: 5,
                    whole: true,
                    flags,
                    q_rec: 0,
                    incarnation: 0,
                    incarnation_at: 0,
                },
            )
        };
        for flags in 0..=Body::DVC_FLAGS_MASK {
            let m = wrap(flags);
            let mut out = Vec::new();
            m.encode_at(2, &mut out).unwrap();
            assert_eq!(out.len(), 82);
            assert_eq!(out[68], flags);
            assert_eq!(Message::decode_at(2, &Bytes::from(out)), Ok(m));
        }
        let mut base = Vec::new();
        wrap(0).encode_at(2, &mut base).unwrap();
        for bad in [1u8 << 3, 1 << 4, 1 << 5, 1 << 6, 1 << 7, 0xff] {
            let mut out = Vec::new();
            assert!(matches!(
                wrap(bad).encode_at(2, &mut out),
                Err(EncodeError::NoForm { version: 2, .. })
            ));
            assert!(out.is_empty());

            let mut wire = base.clone();
            wire[68] = bad;
            assert_eq!(
                Message::decode_at(2, &Bytes::from(wire)),
                Err(DecodeError::Malformed("reserved flag bits are set"))
            );
        }
    }

    #[test]
    fn a_revised_message_at_version_one_and_version_two_never_decode_as_each_other() {
        let revised = [
            Body::Prepare {
                commit: 3,
                commit_mem: 3,
                want: 0,
                frame: Bytes::from_static(b"frame"),
            },
            Body::Prepare {
                commit: 3,
                commit_mem: 3,
                want: 0,
                frame: Bytes::new(),
            },
            Body::PrepareOk {
                head: 6,
                hash: 99,
                round: 4,
                lease: 100_000_000,
                memory: 6,
                memory_hash: 99,
                low_water: 0,
                store: StorePosition::NONE,
            },
            Body::Commit {
                commit: 4,
                commit_mem: 4,
                head: 6,
                round: 2,
            },
            Body::DoViewChange {
                log_view: 1,
                commit: 2,
                head: 6,
                head_hash: 5,
                whole: true,
                flags: 0,
                q_rec: 0,
                incarnation: 0,
                incarnation_at: 0,
            },
            Body::StartView {
                commit: 2,
                head: 6,
                incarnation: 0,
                incarnation_at: 0,
            },
            Body::RecoveryResponse {
                nonce: 12,
                commit: 3,
                head: 6,
                incarnation: 0,
                incarnation_at: 0,
                normal: true,
                log_view: 0,
                head_hash: 0,
            },
        ];
        for body in revised {
            let m = Message::new(7, 3, 2, 9, body);
            let (mut v1, mut v2) = (Vec::new(), Vec::new());
            m.encode_at(1, &mut v1).unwrap();
            m.encode_at(2, &mut v2).unwrap();
            assert_eq!(
                Message::decode_at(2, &Bytes::from(v1)),
                Err(DecodeError::Malformed("message cut short")),
                "{m:?}"
            );
            assert_eq!(
                Message::decode_at(1, &Bytes::from(v2)),
                Err(DecodeError::Malformed("bytes after the message")),
                "{m:?}"
            );
        }
        // An empty-frame version 2 Prepare whose commit_mem equals 9 (the
        // tail length) must still fail at version 1 without length aliasing.
        let alias_probe = Message::new(
            7,
            3,
            2,
            9,
            Body::Prepare {
                commit: 3,
                commit_mem: 9,
                want: 0,
                frame: Bytes::new(),
            },
        );
        let mut wire = Vec::new();
        alias_probe.encode_at(2, &mut wire).unwrap();
        assert_eq!(
            Message::decode_at(1, &Bytes::from(wire)),
            Err(DecodeError::Malformed("bytes after the message"))
        );
    }

    #[test]
    fn epoch_stint_notice_and_mark_fields_are_enforced_by_version() {
        // Non-zero epoch and stint round-trip at v2 (with `from` still at bytes 13..15)
        // and are refused at v1 without writing any bytes.
        let msg = Message::in_epoch(
            7,
            3,
            0x1234,
            99,
            0x0102_0304_0506_0708,
            42,
            Body::StartViewChange,
        );
        let mut v1 = Vec::new();
        assert!(matches!(
            msg.encode_at(1, &mut v1),
            Err(EncodeError::NoForm { version: 1, .. })
        ));
        assert!(v1.is_empty());
        let stint_only = Message::new(7, 3, 2, 9, Body::StartViewChange).with_epoch(0, 5);
        assert!(matches!(
            stint_only.encode_at(1, &mut v1),
            Err(EncodeError::NoForm { version: 1, .. })
        ));
        assert!(v1.is_empty());

        let mut v2 = Vec::new();
        msg.encode_at(2, &mut v2).unwrap();
        assert_eq!(v2.len(), 35);
        assert_eq!(&v2[13..15], &0x1234u16.to_le_bytes());
        assert_eq!(&v2[15..19], &99u32.to_le_bytes());
        assert_eq!(&v2[19..27], &0x0102_0304_0506_0708u64.to_le_bytes());
        assert_eq!(&v2[27..35], &42u64.to_le_bytes());
        assert_eq!(Message::decode_at(2, &Bytes::from(v2)), Ok(msg));

        // Tag 17 (Epoch notice) slices zero-copy at v2 and returns UnknownTag(17) at v1.
        let notice = Message::in_epoch(
            7,
            3,
            2,
            3,
            1,
            5,
            Body::Epoch {
                record: sample_epoch_record(),
            },
        );
        let mut notice_wire = Vec::new();
        notice.encode_at(2, &mut notice_wire).unwrap();
        let notice_bytes = Bytes::from(notice_wire);
        assert_eq!(
            Message::decode_at(1, &notice_bytes),
            Err(DecodeError::UnknownTag(EPOCH))
        );
        let decoded = Message::decode_at(2, &notice_bytes).unwrap();
        assert_eq!(decoded, notice);
        if let Body::Epoch { ref record } = decoded.body {
            let within = notice_bytes.as_ptr_range();
            assert!(within.contains(&record.as_ptr()) && record.as_ptr_range().end <= within.end);
        }

        // Malformed Epoch notice bytes are refused on both encode and decode at v2.
        let bad_notice = Message::in_epoch(
            7,
            3,
            2,
            3,
            1,
            5,
            Body::Epoch {
                record: Bytes::from_static(&[1, 2, 3]),
            },
        );
        let mut bad_out = Vec::new();
        assert!(matches!(
            bad_notice.encode_at(2, &mut bad_out),
            Err(EncodeError::NoForm { version: 2, .. })
        ));
        assert!(bad_out.is_empty());

        // Non-boolean marked byte in Headers and normal byte in RecoveryResponse fail at v2.
        let hdr_msg = Message::new(
            7,
            3,
            2,
            9,
            Body::Headers {
                normal: true,
                log_view: 1,
                head: 5,
                head_hash: 9,
                after: 4,
                after_hash: 8,
                base: 0,
                base_hash: 0,
                headers: vec![MarkedHeader::plain(BatchHeader {
                    first: Lsn(5),
                    count: 1,
                    view: 1,
                    parent: 8,
                    body_len: 10,
                    body_crc: 1,
                })],
            },
        );
        let mut hdr_wire = Vec::new();
        hdr_msg.encode_at(2, &mut hdr_wire).unwrap();
        let last = hdr_wire.len() - 1;
        // Mark byte 2 is valid (Incarnation) on a count == 1 header at v2, rejected at v1.
        hdr_wire[last] = 2;
        let decoded_inc = Message::decode_at(2, &Bytes::from(hdr_wire.clone())).unwrap();
        assert!(matches!(
            decoded_inc.body,
            Body::Headers { ref headers, .. } if headers.len() == 1 && headers[0].is_incarnation()
        ));
        let mut inc_v1 = Vec::new();
        assert!(decoded_inc.encode_at(1, &mut inc_v1).is_err());
        // Mark bytes outside 0..=2 fail at v2.
        hdr_wire[last] = 3;
        assert_eq!(
            Message::decode_at(2, &Bytes::from(hdr_wire)),
            Err(DecodeError::Malformed("a header mark is unknown"))
        );

        let rec_msg = Message::new(
            7,
            3,
            2,
            9,
            Body::RecoveryResponse {
                nonce: 1,
                commit: 2,
                head: 3,
                incarnation: 0,
                incarnation_at: 0,
                normal: true,
                log_view: 0,
                head_hash: 0,
            },
        );
        let mut rec_wire = Vec::new();
        rec_msg.encode_at(2, &mut rec_wire).unwrap();
        // normal byte sits at 35 + 24 + 12 = 71.
        assert_eq!(rec_wire[71], 1);
        rec_wire[71] = 2;
        assert_eq!(
            Message::decode_at(2, &Bytes::from(rec_wire)),
            Err(DecodeError::Malformed("a flag is neither 0 nor 1"))
        );

        let bad_marked = Message::new(
            7,
            3,
            2,
            9,
            Body::Headers {
                normal: true,
                log_view: 1,
                head: 6,
                head_hash: 9,
                after: 4,
                after_hash: 8,
                base: 0,
                base_hash: 0,
                headers: vec![MarkedHeader::marked(BatchHeader {
                    first: Lsn(5),
                    count: 2,
                    view: 1,
                    parent: 8,
                    body_len: 10,
                    body_crc: 1,
                })],
            },
        );
        let mut bad_marked_wire = Vec::new();
        bad_marked.encode_at(2, &mut bad_marked_wire).unwrap();
        assert_eq!(
            Message::decode_at(2, &Bytes::from(bad_marked_wire)),
            Err(DecodeError::Malformed(
                "a marked header must hold one record"
            ))
        );
    }

    #[test]
    fn archive_segment_tags_round_trip_at_v2_and_unknown_at_v1() {
        let req = Message::in_epoch(
            7,
            3,
            2,
            4,
            11,
            9,
            Body::ArchiveSegRequest {
                first_lsn: 41,
                incarnation: 5,
                offset: 1024,
                max_bytes: 65_536,
                digest: [0xaa; 32],
            },
        );
        let mut req_wire = Vec::new();
        req.encode_at(2, &mut req_wire).unwrap();
        assert_eq!(req_wire[0], Body::ARCHIVE_SEG_REQUEST_TAG);
        // 35-byte v2 header + 8 + 8 + 8 + 4 + 32 = 95 bytes.
        assert_eq!(req_wire.len(), 95);
        let req_bytes = Bytes::from(req_wire);
        assert_eq!(Message::decode_at(2, &req_bytes), Ok(req.clone()));
        assert_eq!(
            Message::decode_at(1, &req_bytes),
            Err(DecodeError::UnknownTag(Body::ARCHIVE_SEG_REQUEST_TAG))
        );
        let mut v1_out = Vec::new();
        assert_eq!(
            Message::new(7, 3, 2, 9, req.body.clone()).encode_at(1, &mut v1_out),
            Err(EncodeError::NoForm {
                version: 1,
                what: "an ArchiveSegRequest",
            })
        );
        assert!(v1_out.is_empty());

        let reply = Message::in_epoch(
            7,
            3,
            1,
            4,
            12,
            9,
            Body::ArchiveSegReply {
                first_lsn: 41,
                incarnation: 5,
                total_len: 4096,
                offset: 1024,
                digest: [0xaa; 32],
                found: true,
                chunk: Bytes::from_static(b"verified-segment-slice"),
            },
        );
        let mut reply_wire = Vec::new();
        reply.encode_at(2, &mut reply_wire).unwrap();
        assert_eq!(reply_wire[0], Body::ARCHIVE_SEG_REPLY_TAG);
        let reply_bytes = Bytes::from(reply_wire.clone());
        let decoded = Message::decode_at(2, &reply_bytes).unwrap();
        assert_eq!(decoded, reply);
        if let Body::ArchiveSegReply { ref chunk, .. } = decoded.body {
            let within = reply_bytes.as_ptr_range();
            assert!(within.contains(&chunk.as_ptr()) && chunk.as_ptr_range().end <= within.end);
        }
        assert_eq!(
            Message::decode_at(1, &reply_bytes),
            Err(DecodeError::UnknownTag(Body::ARCHIVE_SEG_REPLY_TAG))
        );

        // Absent reply round-trips cleanly.
        let absent = Message::new(
            7,
            3,
            1,
            9,
            Body::ArchiveSegReply {
                first_lsn: 41,
                incarnation: 5,
                total_len: 0,
                offset: 0,
                digest: [0u8; 32],
                found: false,
                chunk: Bytes::new(),
            },
        );
        let mut absent_wire = Vec::new();
        absent.encode_at(2, &mut absent_wire).unwrap();
        assert_eq!(Message::decode_at(2, &Bytes::from(absent_wire)), Ok(absent));

        // Invalid request/reply shapes are rejected on both encode and decode.
        for bad_body in [
            Body::ArchiveSegRequest {
                first_lsn: 0,
                incarnation: 5,
                offset: 0,
                max_bytes: 1024,
                digest: [0u8; 32],
            },
            Body::ArchiveSegRequest {
                first_lsn: 1,
                incarnation: 5,
                offset: 0,
                max_bytes: 0,
                digest: [0u8; 32],
            },
            Body::ArchiveSegReply {
                first_lsn: 0,
                incarnation: 5,
                total_len: 0,
                offset: 0,
                digest: [0u8; 32],
                found: false,
                chunk: Bytes::new(),
            },
            Body::ArchiveSegReply {
                first_lsn: 1,
                incarnation: 5,
                total_len: 10,
                offset: 0,
                digest: [0u8; 32],
                found: false,
                chunk: Bytes::new(),
            },
            Body::ArchiveSegReply {
                first_lsn: 1,
                incarnation: 5,
                total_len: 0,
                offset: 0,
                digest: [0u8; 32],
                found: true,
                chunk: Bytes::from_static(b"x"),
            },
            Body::ArchiveSegReply {
                first_lsn: 1,
                incarnation: 5,
                total_len: 10,
                offset: 0,
                digest: [0u8; 32],
                found: true,
                chunk: Bytes::new(),
            },
            Body::ArchiveSegReply {
                first_lsn: 1,
                incarnation: 5,
                total_len: 10,
                offset: 8,
                digest: [0u8; 32],
                found: true,
                chunk: Bytes::from_static(b"abc"),
            },
        ] {
            let mut out = Vec::new();
            assert!(matches!(
                Message::new(7, 3, 1, 9, bad_body).encode_at(2, &mut out),
                Err(EncodeError::NoForm { version: 2, .. })
            ));
            assert!(out.is_empty());
        }

        // Corrupted wire requests fail decode with explicit Malformed reasons.
        let mut req_zero_lsn = req_bytes.to_vec();
        req_zero_lsn[35..43].copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(
            Message::decode_at(2, &Bytes::from(req_zero_lsn)),
            Err(DecodeError::Malformed(
                "an ArchiveSegRequest with zero first_lsn"
            ))
        );
        let mut req_zero_max = req_bytes.to_vec();
        req_zero_max[59..63].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            Message::decode_at(2, &Bytes::from(req_zero_max)),
            Err(DecodeError::Malformed(
                "an ArchiveSegRequest with zero max_bytes"
            ))
        );

        // Corrupted wire replies fail decode with explicit Malformed reasons.
        // Byte 99 is the `found` flag; setting it to 2 fails flag validation.
        let mut bad_flag = reply_wire.clone();
        bad_flag[99] = 2;
        assert_eq!(
            Message::decode_at(2, &Bytes::from(bad_flag)),
            Err(DecodeError::Malformed("a flag is neither 0 nor 1"))
        );
        // Setting `found` to 0 while leaving non-zero metadata/chunk fails.
        let mut absent_with_data = reply_wire.clone();
        absent_with_data[99] = 0;
        assert_eq!(
            Message::decode_at(2, &Bytes::from(absent_with_data)),
            Err(DecodeError::Malformed(
                "an ArchiveSegReply marked absent carries segment data"
            ))
        );
        // Shrinking `total_len` below `offset + chunk.len()` fails.
        let mut past_end = reply_wire.clone();
        past_end[51..59].copy_from_slice(&1030u64.to_le_bytes());
        assert_eq!(
            Message::decode_at(2, &Bytes::from(past_end)),
            Err(DecodeError::Malformed(
                "an ArchiveSegReply chunk past the end of its segment"
            ))
        );
        // Overflowing `offset + chunk.len()` in u64 arithmetic fails cleanly.
        let mut offset_overflow = reply_wire;
        offset_overflow[59..67].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(
            Message::decode_at(2, &Bytes::from(offset_overflow)),
            Err(DecodeError::Malformed(
                "an ArchiveSegReply chunk past the end of its segment"
            ))
        );
    }

    #[test]
    fn gossip_tags_round_trip_zero_copy_at_v2_and_fail_cleanly_at_v1_and_on_bad_frames() {
        let valid_digest = Bytes::from(vec![0u8; zr_core::placement::digest_len(32)]);
        let push = Message::new(
            7,
            0,
            1,
            0,
            Body::GossipPush {
                payload: Bytes::from_static(b"gossip-push-bytes"),
            },
        );
        let digest = Message::new(
            7,
            0,
            1,
            0,
            Body::GossipDigest {
                partitions: 32,
                digest: valid_digest.clone(),
            },
        );
        let diff = Message::new(
            7,
            0,
            1,
            0,
            Body::GossipDiff {
                payload: Bytes::from_static(b"gossip-diff-bytes"),
            },
        );

        for (msg, expected_tag, v1_what) in [
            (push, Body::GOSSIP_PUSH_TAG, "a GossipPush"),
            (digest, Body::GOSSIP_DIGEST_TAG, "a GossipDigest"),
            (diff, Body::GOSSIP_DIFF_TAG, "a GossipDiff"),
        ] {
            let mut v1_out = Vec::new();
            assert_eq!(
                msg.encode_at(1, &mut v1_out),
                Err(EncodeError::NoForm {
                    version: 1,
                    what: v1_what,
                })
            );
            assert!(v1_out.is_empty());

            let mut wire = Vec::new();
            msg.encode_at(2, &mut wire).unwrap();
            assert_eq!(wire[0], expected_tag);
            let buf = Bytes::from(wire);

            // Version 1 treats tags 20..=22 as unknown tags.
            assert_eq!(
                Message::decode_at(1, &buf),
                Err(DecodeError::UnknownTag(expected_tag))
            );

            // Version 2 decodes zero-copy inside `buf`.
            let decoded = Message::decode_at(2, &buf).unwrap();
            assert_eq!(decoded, msg);
            let within = buf.as_ptr_range();
            let slice = match &decoded.body {
                Body::GossipPush { payload } | Body::GossipDiff { payload } => payload,
                Body::GossipDigest { digest, .. } => digest,
                _ => panic!("expected gossip body"),
            };
            assert!(within.contains(&slice.as_ptr()));
            assert!(slice.as_ptr_range().end <= within.end);
        }

        // Invalid encode forms leave output buffer untouched.
        for bad in [
            Body::GossipPush {
                payload: Bytes::new(),
            },
            Body::GossipPush {
                payload: Bytes::from(vec![1u8; Body::GOSSIP_MAX_PAYLOAD_BYTES + 1]),
            },
            Body::GossipDigest {
                partitions: 0,
                digest: valid_digest.clone(),
            },
            Body::GossipDigest {
                partitions: 32,
                digest: Bytes::from_static(b"too-short"),
            },
            Body::GossipDigest {
                partitions: 32,
                digest: {
                    let mut raw = vec![0u8; zr_core::placement::digest_len(32)];
                    raw[0..4].copy_from_slice(&99u32.to_le_bytes());
                    Bytes::from(raw)
                },
            },
            Body::GossipDiff {
                payload: Bytes::new(),
            },
            Body::GossipDiff {
                payload: Bytes::from(vec![2u8; Body::GOSSIP_MAX_PAYLOAD_BYTES + 1]),
            },
        ] {
            let mut out = Vec::new();
            assert!(matches!(
                Message::new(7, 0, 1, 0, bad).encode_at(2, &mut out),
                Err(EncodeError::NoForm { version: 2, .. })
            ));
            assert!(out.is_empty());
        }

        // Corrupted wire digest fails decode with explicit reasons.
        let mut digest_wire = Vec::new();
        Message::new(
            7,
            0,
            1,
            0,
            Body::GossipDigest {
                partitions: 32,
                digest: valid_digest,
            },
        )
        .encode_at(2, &mut digest_wire)
        .unwrap();

        let mut bad_p = digest_wire.clone();
        bad_p[35..39].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            Message::decode_at(2, &Bytes::from(bad_p)),
            Err(DecodeError::Malformed(
                "a GossipDigest with invalid partition count"
            ))
        );

        let mut bad_resume = digest_wire.clone();
        bad_resume[43..47].copy_from_slice(&50u32.to_le_bytes());
        assert_eq!(
            Message::decode_at(2, &Bytes::from(bad_resume)),
            Err(DecodeError::Malformed(
                "a GossipDigest resume point outside the table"
            ))
        );

        // Node resume point (`MAX_PARTITIONS + node_id`) is valid for node < 65,535
        // and rejected for reserved node 65,535.
        let mut node_resume = digest_wire.clone();
        node_resume[43..47]
            .copy_from_slice(&(zr_core::placement::MAX_PARTITIONS + 7).to_le_bytes());
        assert!(Message::decode_at(2, &Bytes::from(node_resume)).is_ok());

        let mut reserved_node_resume = digest_wire;
        reserved_node_resume[43..47].copy_from_slice(
            &(zr_core::placement::MAX_PARTITIONS + u32::from(u16::MAX)).to_le_bytes(),
        );
        assert_eq!(
            Message::decode_at(2, &Bytes::from(reserved_node_resume)),
            Err(DecodeError::Malformed(
                "a GossipDigest resume point outside the table"
            ))
        );

        // First partition count whose digest length exceeds `GOSSIP_MAX_PAYLOAD_BYTES`
        // (`digest_len(8_387_521) == 1_048_580 > 1_048_576`) is rejected on encode.
        let mut huge_p_out = Vec::new();
        assert_eq!(
            Message::new(
                7,
                0,
                1,
                0,
                Body::GossipDigest {
                    partitions: 8_387_521,
                    digest: Bytes::from_static(b"xxxx"),
                },
            )
            .encode_at(2, &mut huge_p_out),
            Err(EncodeError::NoForm {
                version: 2,
                what: "a GossipDigest payload exceeds limit",
            })
        );
        assert!(huge_p_out.is_empty());

        // Wire-decoded GossipPush exceeding `GOSSIP_MAX_PAYLOAD_BYTES` fails decode.
        let oversized_len = (Body::GOSSIP_MAX_PAYLOAD_BYTES + 1) as u32;
        let mut oversized_wire = Vec::with_capacity(35 + 4 + oversized_len as usize);
        oversized_wire.push(Body::GOSSIP_PUSH_TAG);
        oversized_wire.extend_from_slice(&7u64.to_le_bytes()); // cluster_id
        oversized_wire.extend_from_slice(&0u32.to_le_bytes()); // partition
        oversized_wire.extend_from_slice(&1u16.to_le_bytes()); // from
        oversized_wire.extend_from_slice(&0u32.to_le_bytes()); // epoch
        oversized_wire.extend_from_slice(&0u64.to_le_bytes()); // stint
        oversized_wire.extend_from_slice(&0u64.to_le_bytes()); // view
        oversized_wire.extend_from_slice(&oversized_len.to_le_bytes());
        oversized_wire.resize(oversized_wire.len() + oversized_len as usize, 0xAB);
        assert_eq!(
            Message::decode_at(2, &Bytes::from(oversized_wire)),
            Err(DecodeError::Malformed("a GossipPush payload exceeds limit"))
        );
    }

    // The version made up for the tests of upgrades is tested where a test
    // can ask for it without the others here seeing it: in
    // `tests/rehearsal.rs`, a process of its own.
}
