//! The write-ahead log: one append-only log per partition, in preallocated
//! segment files.
//!
//! # What it promises
//!
//! * [`Log::poll_append`](zr_core::Log::poll_append) reports success only
//!   after the batch has been written and synced. A batch is written with one
//!   write, so it is in the log whole or not at all.
//! * After a write or a sync fails, the log stops for good. The sync is never
//!   retried.
//! * Opening a log cuts off a torn last batch and wipes whatever follows it.
//!   Damage anywhere else is reported and never skipped, except where it
//!   cannot be told from a torn write (below). With more than one write in
//!   flight that reaches past the last batch, and the open says what it cut
//!   ([`Log::cut_at_open`](zr_core::Log::cut_at_open)).
//!
//! # Telling a torn write from damage
//!
//! A crash can cut the last write short. The log assumes what disks and
//! file systems provide: each 512-byte sector a write touched ends up new or
//! old, never a mixture, and a write that fails part of the way leaves some
//! first part of itself. Because segments are filled with zeros before use
//! and the tail is wiped at every open that does not follow a close in order,
//! the part of a batch that was not written is zero, and so is everything
//! after the batch. A last batch that fits that picture is cut off quietly;
//! it was never acknowledged. A batch
//! that fails its checks in any other way, or that is followed by more
//! data, held acknowledged records, and opening or reading the log reports
//! it. The one case that cannot be told apart is damage confined to the
//! body of the very last batch, which looks exactly like a torn write.
//!
//! With more than one write in flight ([`WalConfig::writes_in_flight`]), a
//! crash can tear a batch while batches begun after it, with it still in
//! flight, are written whole. None of them was acknowledged, and the open
//! cuts them all off. Each batch header records how many writes were in
//! flight when it began, so a batch begun after the torn one was durable
//! shows that the log went on, and the open refuses. But damage at rest to
//! one of the last batches, when each batch after it began while it was in
//! flight, leaves the bytes of such a crash: that batch is cut off as torn,
//! and the batches after it with it, acknowledged though they were. Under a
//! steady load with `K` writes in flight that is any of the last `K`
//! batches. The open says what it cut beyond the first batch, with the
//! positions ([`Log::cut_at_open`](zr_core::Log::cut_at_open)), and cannot
//! say whether they had been acknowledged.
//!
//! When the header of the torn batch is lost, what is left of the batch is
//! searched for a batch that the log goes on with: if there is one, a batch
//! is missing before it and the log is damaged. The bytes searched are a
//! client's, the records of the torn batch. So that they cannot pass for a
//! batch, every batch header is sealed with the log's secret, which no
//! client knows (see [`LogSecret`] and the format below).
//!
//! # On disk
//!
//! A log is a directory of segment files named `NNNNNNNNNN.seg` by sequence
//! number. Every segment is created at its full size, filled with zeros and
//! synced before it is used, so that appending changes no file metadata. The
//! next segment is prepared ahead of time, away from the writer.
//!
//! Segments are written in format 5. A segment starts with a 64-byte
//! header, all integers little-endian:
//!
//! | bytes | content |
//! |---|---|
//! | 0..8 | magic `ZRWAL\0\0` and format version 5 |
//! | 8..16 | sequence number |
//! | 16..24 | position of the segment's first record |
//! | 24..32 | size of the segment in bytes |
//! | 32..40 | the cluster the log belongs to, 0 for a log on its own |
//! | 40..48 | chain hash of the last batch of the segment before, or 0 |
//! | 48..56 | the log's secret |
//! | 56..57 | segment kind: 0 for a zero-filled segment, 1 for a reused segment |
//! | 57..60 | reserved, zero |
//! | 60..64 | CRC-32C of bytes 0..60 |
//!
//! The header is written together with the segment's first batch, in the same
//! write. The first segment of a log has its header written and synced on
//! its own before that, when the log is created, so that the secret is
//! durable before any record is written (DX11314). Batches follow one another
//! with no gaps. A batch never spans segments. Each batch is a 48-byte
//! header, a body and its padding:
//!
//! | bytes | content |
//! |---|---|
//! | 0..4 | magic `ZRB3` |
//! | 4..8 | number of records, at least 1 |
//! | 8..16 | position of the first record |
//! | 16..24 | the view the batch was written in, 0 in a log on its own |
//! | 24..32 | chain hash of the batch before, or 0 |
//! | 32..36 | length of the body in bytes |
//! | 36..40 | CRC-32C of the body |
//! | 40..42 | flags, none defined: zero |
//! | 42..44 | length of the padding in bytes |
//! | 44..48 | the seal: the low 32 bits of the SipHash-2-4 of bytes 0..44 |
//!
//! The key of the seal is 16 bytes: the log's secret, as it is in the
//! segment header, then the eight bytes `ZRB3seal`. In a reused format-5
//! segment (segment kind 1, opt-in via [`WalConfig::reuse_segments`]), bytes
//! 0..4 hold the low 32 bits of SipHash-2-4 under `secret || ZRB5seal` over
//! the segment sequence number (little-endian `u64`) followed by bytes 4..48,
//! and bytes 44..48 hold a non-zero per-segment batch magic derived from the
//! low 32 bits of SipHash-2-4 under `secret || ZRB5magc` over the segment
//! sequence number (replaced by 1 if zero); bytes after the last batch may
//! belong to an earlier life of the segment rather than zeros. Every segment
//! of a log carries the same secret, and segments that carry different ones
//! are damage. The secret is given when the log is created
//! ([`Wal::open_with_secret`]); a log created without one ([`Wal::open`])
//! has secret 0, which is no secret (DX11310, DX11312, DX11313).
//!
//! The body is the records in order, each a 4-byte length and the payload.
//! The padding is zero bytes after the body, as many as its header says, and
//! the next batch starts after them. Every batch is padded so that the
//! next one starts on the write unit of the log's files, on every path:
//! then no write goes into a unit that holds a batch written before it
//! (D401, D501, D502). Padding that is not zero is damage, except in the
//! last batch of the log: a batch whose header and body pass their
//! checksums is whole, and an open writes the padding of the last one as
//! zeros (D512). In zero-filled segments (kind 0 and earlier formats), the
//! first 48 zero bytes where a batch header would be mark the end of the data
//! in a segment; in reused segments (kind 1), the data end at the first hole
//! not followed by a valid batch header of this segment's life.
//!
//! A reader that predates padding reads its length as flags it does not
//! know and refuses the batch as damage, so a log with padded batches opens
//! only in a version that knows them. A batch with no padding is as it was
//! before (D401).
//!
//! Positions start at 1, and no record takes the last there is, 2^64 - 1: a
//! batch's first position and its number of records add up to at most
//! that, so that the position after its last record is one there is. A
//! batch header whose checksum passes and that says otherwise is damage,
//! and an append that would need such a batch is refused (D475).
//!
//! # The chain
//!
//! A batch's chain hash is [`zr_base::batch_chain_hash`] of the chain hash
//! of the batch before it, its view, the position of its first record, its
//! number of records and the CRC-32C of its body. Each batch names the chain
//! hash of the batch before it, and the first batch of a segment names what
//! the segment's header does: the chain hash of the last batch of the
//! segment before, or 0 when there is none or it is of format 1. So the
//! chain runs through the log, and once older segments are released the
//! header of the oldest one left anchors it.
//!
//! A batch whose checksums pass and that does not continue the chain is
//! damage, and is reported like any other. Opening the log checks the chain
//! through the last segment, and that the last segment starts where the
//! segment before it ends and continues its chain, whose batch headers it
//! reads for that; segments of format 1 carry no chain, but where they end is
//! checked the same way. A reader checks the chain of every batch it reads,
//! and across every boundary between segments that it reads through, where
//! the segment it leaves must end where the next starts (D296, D481).
//!
//! The chain shows that each batch is the one that belongs in its place,
//! not only that its bytes are whole. The body enters it only through its
//! CRC-32C, and the key of the hash is public, so it is no defence against
//! someone who sets out to forge a log (D291).
//!
//! A log on its own writes every batch in view 0.
//! [`Wal::begin_append_in`] writes a batch in another view, and
//! [`WalReader::read_batches`] tells each record's batch, with its view and
//! chain hash, for the replicated cluster that keeps its views (D298).
//!
//! # Logs of earlier formats
//!
//! Format 3 is format 5 kind 0 with format version 3 and zeros in bytes 56..60
//! of the segment header. It is still read and no longer written.
//!
//! Format 2 is format 3 without the secret: format version 2 and zeros in
//! bytes 48..60 of the segment header, magic `ZRB2` and the CRC-32C of
//! bytes 0..44 in bytes 44..48 of the batch header. Anyone can compute that
//! checksum, so in
//! such a segment a record whose bytes form a batch header can be taken for
//! a batch when a torn tail is searched, and the log then reports damage
//! where there is none. The batches a replica of the cluster keeps and
//! sends, one to a file ([`batch`]), are of format 2 still.
//!
//! zero-rs 0.2 wrote format 1: the same segment header with format version
//! 1 and zeros in bytes 32..60, and 32-byte batch headers:
//!
//! | bytes | content |
//! |---|---|
//! | 0..4 | magic `ZRB1` |
//! | 4..8 | number of records |
//! | 8..16 | position of the first record |
//! | 16..20 | length of the body in bytes |
//! | 20..24 | CRC-32C of the body |
//! | 24..28 | zero |
//! | 28..32 | CRC-32C of bytes 0..28 |
//!
//! A log of an earlier format opens and is read as it is, by the rules of its
//! format. The batches of format 1 carry no view and no chain, and the
//! chain starts again from 0 after them (D293). No segment is ever written
//! in two formats, and the formats of a log's segments never go back: the
//! first append to a log whose last segment is of an earlier format starts
//! a new segment, of format 5, whose header is written and synced on its
//! own first if the log has no secret yet, and the log gets its secret with
//! it. From then on a version that does not know format 5 cannot open the
//! log (D294, DX11316).
//!
//! A close in order ([`zr_core::Log::close`]) leaves a file named `closed`,
//! synced with its directory, that says where the log ended (D201):
//!
//! | bytes | content |
//! |---|---|
//! | 0..8 | magic `ZRWALC\0` and format version 1 |
//! | 8..16 | sequence number of the last segment |
//! | 16..24 | offset where the next batch would have gone in it |
//! | 24..32 | position of the last record, or zero |
//! | 32..40 | size of the next segment, prepared and synced, or zero |
//! | 40..44 | CRC-32C of bytes 0..40 |
//!
//! An open that finds the log ending exactly there takes the end of the last
//! segment, and the segment prepared after it, as they are, instead of
//! wiping the tail and preparing again. An open that finds the log ending
//! short of the position the file names fails, naming both positions. The
//! file is emptied and synced, then removed and the removal synced, before
//! anything is written to the log, so that a removal lost by a failed
//! directory sync brings back an empty file (no record) and it can describe
//! only a log that nothing was appended to since: by the open, if the open
//! writes, and otherwise by the first append, before its batch. An open that
//! writes nothing leaves the file, so an open that is followed by no append,
//! or that a later check refuses, changes nothing; a close then finds the
//! file saying what it would write, and keeps it. A dropped log that was not
//! closed is opened as after a crash. The file is the same whatever the format of the
//! segments (D295).
//!
//! # The superblock
//!
//! [`Superblock`] keeps, in two files of its own, what a replica of the
//! replicated cluster has to remember besides its log: its view, the view
//! it last voted in, and how far it knows the log to be committed. Each
//! file holds one copy of 12,288 bytes, format version 4, rounded up with
//! zeros to the write unit of its directory, and the copies are written in
//! turn. A log on its own does not write it, so its appends write nothing
//! more than the batches (D299).
//!
//! # A replica's log in segments
//!
//! [`segments`] holds a fourth format, for the log of a replica of the
//! replicated cluster. [`Wal`] neither writes nor opens it, and it changes
//! nothing of the formats above (DX15201). A replica's log differs from a
//! log on its own in what it must keep: a batch that fails its checks may
//! not be cut off at the end, since the replica may have answered for it,
//! and a batch may be written again in place when a peer repairs it.
//!
//! A segment is cut into units of `A` bytes, a power of two from 4096 to
//! 65536 that is the same for every segment of the log. The header owns
//! the first unit: the 64 bytes of the header of format 3, with format
//! number 4 and `A` in bytes 56..60, and zeros after them. Each batch
//! starts on a boundary with the header of format 3 and is padded with
//! zeros to the next, so a write of one batch touches the units of no
//! other.
//!
//! Between batches lie marks, one unit each (DX15204):
//!
//! | bytes | content |
//! |---|---|
//! | 0..4 | magic `ZRM4` |
//! | 4..6 | number of header copies |
//! | 6..8 | flags: bit 0, the mark is open; the rest zero |
//! | 8..16 | `through`: the last position the mark vouches for |
//! | 16..24 | chain hash at `through`; zero in an open mark |
//! | 24..32 | sequence number of the segment the mark lies in |
//! | 32..40 | offset of the mark in its segment |
//! | 40..48 | `end`: offset where the next mark would lie |
//! | 48.. | the copies, 52 bytes each: the unit a batch starts at, then its header |
//! | last 8 | SipHash-2-4 of all bytes before, keyed with the secret and `ZRM4seal` |
//!
//! A mark says that every batch before it, up to `through`, had been
//! written and synced when the mark was issued. A store answers for a
//! batch only once a mark that covers it is durable, and writes a mark at
//! the head of every write of batches, which names where that write ends.
//! [`segments::class_log`] is the rule that decides from the marks, at a
//! start, what of the end of the log is kept; its documentation states it.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod archive_hook;
pub mod batch;
pub mod delta_stream;
pub mod envelope;
mod format;
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing;
mod reader;
mod scrub;
mod superblock;
mod verify;
mod wal;
pub mod watermark;

/// The format of a replica's log in segments, and the rule for the end of
/// such a log at a start, as functions over bytes. See the crate's
/// documentation, "A replica's log in segments".
pub mod segments {
    pub use crate::batch::BatchMark;
    #[doc(hidden)]
    pub use crate::format::scan_segment_lossy;
    pub use crate::format::{
        Anchor, Classed, HeaderCopy, Item, ItemKind, Kept, Layout, MAX_UNIT, MIN_SEGMENT_UNITS,
        MIN_UNIT, Mark, ReplicaSegment, Scanned, Step, Unsound, check_replica_frame,
        check_replica_frame_marked, check_replica_frame_with_mark, class_log, class_log_with,
        encode_replica_frame, encode_replica_frame_marked, encode_replica_frame_with_mark,
        frame_fits, replica_frame_batch, scan_segment,
    };
}

pub use archive_hook::{
    ArchiveHookError, ArchiveReplayError, ArchiveReplaySpec, ArchiveStreamError, ArchivedRecord,
    DirWormArchive, MemWormArchive, SEALED_ENVELOPE_HEADER_LEN, SEALED_ENVELOPE_TRAILER_LEN,
    SealedWalSegment, WalArchiveCallback, WormArchiveSink, replay_archived_segments,
    replay_archived_segments_up_to, replay_archived_segments_with_spec,
    restore_wal_dir_from_archive, stream_archived_segments,
};
pub use batch::{BatchError, BatchHeader, BatchMark, check_batch, encode_batch};
pub use delta_stream::{
    CoalescedDelta, CompactedDeltas, DELTA_BATCH_HEADER_LEN, DELTA_BATCH_MAGIC,
    DELTA_WAL_RECORD_MAGIC, DELTA_WIRE_VER_CURRENT, DELTA_WIRE_VER_MAX, DELTA_WIRE_VER_MIN,
    DELTA_WIRE_VER_PREV, DeltaBatch, DeltaCompactor, DeltaCursor, DeltaRecord, DeltaScopeFilter,
    DeltaWireError, LastWriteWinsCompactor, MAX_DELTA_BATCH_BYTES, MAX_DELTA_BATCH_COALESCED,
    MAX_DELTA_BATCH_CURSORS, MAX_DELTA_BATCH_RECORDS, NoopDeltaCompactor,
    compute_high_water_cursors, decode_delta_batch, decode_delta_batch_with_bounds,
    decode_wal_delta_record, encode_delta_batch, encode_wal_delta_record, merge_delta_cursor,
};
pub use envelope::{
    CausalEnvelope, ENVELOPE_HEADER_LEN, ENVELOPE_MAGIC, ENVELOPE_MAX_LEN, ENVELOPE_MIN_LEN,
    ENVELOPE_SCHEMA_VER, EnvelopeDecodeError, MAX_ENVELOPE_SCHEMA_VER, decode_enveloped_record,
    encode_enveloped_record, has_envelope_magic, parse_enveloped_record_view,
    unwrap_enveloped_record,
};
pub use format::LogSecret;
pub use reader::{BatchInfo, WalReader};
pub use superblock::{
    CopyStatus, GROUP_AREA_MAX, SUPERBLOCK_MARK_NAME, SUPERBLOCK_NAME, SUPERBLOCK_TWIN_NAME,
    StoreKind, Superblock, SuperblockReadOnlyFence, SuperblockReport, SuperblockState,
    SuperblockWireVersions, mark_superblock_recovering, read_superblock_segment_secret,
    read_superblock_wire_versions, verify_superblock,
};
pub use verify::{
    CopiedSegment, SegmentSummary, WalFinding, WalReport, drop_prepared_above_gap,
    list_headed_segments, list_segments, read_segment_header, scan_copied_segment, verify_wal,
};
pub use wal::{Wal, WalConfig};
pub use watermark::{
    CallbackWatermarkListener, DEFAULT_HYSTERESIS_PCT, DEFAULT_PATH_SAMPLE_CACHE_TTL,
    DEFAULT_SHED_WATERMARK_PCT, DEFAULT_WARN_WATERMARK_PCT, DEFAULT_WATERMARK_RETRY_AFTER_MS,
    DiskSpaceSample, DiskUsageSource, ManualDiskUsage, PathDiskUsage, SimDiskUsage,
    StorageWatermarkConfig, StorageWatermarkEvent, StorageWatermarkLevel, StorageWatermarkListener,
    StorageWatermarkMonitor, StorageWatermarkStats, WatermarkConfigError, WatermarkDecision,
    WatermarkShedError, WatermarkedWal, WatermarkedWalError, WritePriority, usage_percent,
};
