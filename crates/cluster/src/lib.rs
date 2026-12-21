//! The replicated cluster's core: Viewstamped Replication with
//! protocol-aware recovery, as a state machine that does no I/O.
//!
//! A partition's log is kept by a group of `n` replicas. One of them, the
//! primary of the current view, orders appends; the group commits a batch
//! once a quorum (`n / 2 + 1`) of replicas hold it durably, and keeps every
//! committed batch while fewer than a quorum are lost or damaged.
//!
//! # Driving a replica
//!
//! A [`Replica`] opens no socket, reads no clock and touches no disk. The
//! caller gives it the time, the messages that arrive and the reports of its
//! disk operations, and carries out the [`Output`]s it returns, in order:
//! messages to send, operations for the store that keeps its log and
//! superblock, and the moves of its commit point. The same replica runs under
//! a simulated network and disk in tests and under the real ones in a
//! server.
//!
//! # What it promises
//!
//! * A batch is reported committed only once a quorum (`n / 2 + 1`) of
//!   replicas hold it durably in one view, and a committed batch is in the
//!   log of every later primary.
//! * A replica writes each view it takes part in to its superblock, and
//!   syncs it, before it says anything in that view. A replica that cannot
//!   trust its superblock takes no part until the group has told it the
//!   view, and no part in a view change until its log has followed that
//!   view's primary (D311).
//! * A primary held up by a damaged batch that no peer supplies steps
//!   down, so that the group goes on without the batch, which cannot have
//!   been committed (D322).
//! * A damaged batch is faulty, never taken for absent. A replica truncates
//!   its log only on one of four grounds: at a batch shown to differ from the
//!   primary's log (never at or below its commit point), past the matched head
//!   before writing a view-anchoring superblock, past an uncommitted boundary
//!   when adopting a higher-incarnation decision or dropping a trailing
//!   uncommitted incarnation entry written above the trusted superblock's log
//!   view at start, or past a snapshot base that does not follow (including an
//!   unanchored start where no batch names the log's base). A faulty batch is
//!   repaired with a copy from a peer whose chain hash matches the one known
//!   for it (D315, D316).
//! * A read is answered only from committed state that includes every write
//!   committed before the read arrived (D318). By default the primary
//!   makes sure it still leads with a round of heartbeats, which needs no
//!   clock; under [`QueryMode::Lease`] it relies on its backups' leases
//!   instead, which holds only while the clocks keep within the drift
//!   allowed for (D381, D382).
//! * A replica releases only committed batches, behind a durable snapshot
//!   of its standby, and its superblock says where its log starts before
//!   any file of what it released is removed (D366). A replica that needs
//!   what its peers released, having lost its disk or been away, takes a
//!   snapshot from one of them, sent in chunks that are each checked, and
//!   checked whole before it is installed (D367, D368).
//!
//! # Blob replication
//!
//! [`BlobMessage`], [`BlobBody`] and [`BlobName`] define the sans-IO wire
//! format (tags 64 to 72) that replicas use to copy blob bodies across peer
//! links with the 35-byte group header carrying the partition number, epoch,
//! sender stint, and view, without copying chunk payloads or allocating ahead
//! of checked counts. [`BlobConfig`] holds the validated size, table and timing
//! bounds, and [`BlobCopier`] implements the bounded peer replication state
//! machine (quorum upload acknowledgment across membership changes, missing-blob
//! fetch and whole-replica absence counting, paginated name-list sync for
//! not-whole replicas, and wholeness verification before membership handoff).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod blob;
mod config;
pub mod delta_sync;
mod disk;
mod erasure;
mod log;
mod members;
mod message;
pub mod ns_fence;
mod replica;
mod replicated;
mod rolling_upgrade;

pub use blob::{
    BlobBody, BlobConfig, BlobCopier, BlobCounters, BlobDone, BlobMembers, BlobMessage, BlobName,
    BlobOp, BlobOpId, BlobOutput, BlobRead, BlobStart, BlobStat, BlobWholeQuestion,
    retired_blob_notice,
};
pub use config::{
    Config, DEFAULT_ERASE_DEADLINE, DEFAULT_INCARNATION_AUTO_WINDOW_MS, DEFAULT_MAX_UNSYNCED_AGE,
    DEFAULT_MAX_UNSYNCED_BYTES, DEFAULT_MEMORY_CLEAN_AFTER, MAX_REPLICAS,
    MIN_ELECTION_HEARTBEAT_RATIO, MemoryAcks, MemoryQuorum, OnLoss, QueryMode,
};
pub use delta_sync::{
    DEFAULT_DELTA_BATCH_RECORDS, DEFAULT_DELTA_DEDUP_CAPACITY, DEFAULT_DELTA_MAX_CLOCK_DRIFT_US,
    DEFAULT_DELTA_MAX_IN_FLIGHT, DEFAULT_DELTA_MAX_ORIGINS, DEFAULT_DELTA_MAX_PEER_CURSORS,
    DEFAULT_DELTA_MAX_PEER_CURSORS_TOTAL, DEFAULT_DELTA_MAX_PEERS, DEFAULT_DELTA_MAX_REORDER,
    DEFAULT_DELTA_RETRY_INTERVAL_US, DELTA_SYNC_MSG_MAGIC, DeltaSyncCodecError, DeltaSyncConfig,
    DeltaSyncMsg, DeltaSyncOutput, DeltaSyncPeer, DeltaSyncSession, DeltaSyncStats,
    negotiate_delta_wire_version,
};
pub use disk::{
    Boot, BootError, DiskDone, DiskOp, Found, FoundIncarnation, SnapDone, SnapId,
    SnapInstallOutcome, SnapOp, SnapWriteOutcome,
};
pub use erasure::{
    DestroyReason, ErasureAction, ErasureEntry, ErasureGate, ErasureGateError, ErasurePhase,
};
pub use members::{
    AREA_FLAG_HEALING, AREA_FLAG_MARK, AddressUse, AreaMark, BATCH_FLAG_GROUP,
    BATCH_FLAG_INCARNATION, BATCH_FLAG_INCARNATION_RESERVED, BatchMark, ChangeAccepted,
    ChangeError, ChangeKind, DEFAULT_CHANGE_HOLD, ENTRY_BODY_MAX, EntryBody,
    GROUP_AREA_ENCODED_MAX, GROUP_AREA_HEADER_BYTES, GROUP_AREA_VERSION, GROUP_RECORD_WIRE_MAX,
    GroupArea, GroupRecord, HealingMark, JoinDecision, JoinError, MAX_ADDRESS_LEN,
    MAX_AREA_ADDRESSES, MAX_BODY_ADDRESSES, MAX_CHANGE_HOLD, Member, MemberAddress, MemberChange,
    MemberRole, Members, MembersInfo, NO_NODE, NotConverging, OpenEntryInfo, PendingChangeInfo,
    batch_header_hash_for, check_join, check_replica_batch, check_replica_batch_mark,
    compute_first_view, decode_replica_batch_header, decode_replica_batch_header_mark, draw_stint,
    encode_group_entry_batch, encode_incarnation_batch, encode_incarnation_entry_batch,
    encode_marked_batch, header_hash, parse_incarnation_batch_body, parse_marked_batch_body,
    quorum, recovery_quorum, retired_notice, valid_address,
};
pub use message::{Body, DecodeError, EncodeError, MarkedHeader, Message, StorePosition, Versions};
pub use ns_fence::{
    ClusterWriteFence, DEFAULT_FROZEN_RETRY_AFTER_MS, FenceEpochError, FencedReadOnly,
    MovedOrFrozen, NamespaceFenceError, NamespaceFenceTable, NamespaceLifecycleState,
    ReadOnlyFence, ReadOnlyFenceStats, WriteFenceRefusal, WritePath,
};
pub use replica::{
    BatchState, Counters, IncarnationCause, IncarnationChange, LAST_VIEW, MemoryStats, Output,
    Replica, ReplicaEvent, Role, TransferError, TransferStatus,
};
pub use replicated::{Bounded, Feed, OpenReader, ReadPoint, ReplicatedLog, replicated};
pub use rolling_upgrade::{
    PEER_WIRE_CAPS_LEN, PeerWireCaps, RollingUpgradeState, SuperblockUpgradeAction, UpgradePhase,
    WireVersionRefusal,
};

pub use zr_core::placement::DrainPlanError;

/// Plans leadership transfers to spread partition primaries evenly across
/// eligible nodes using [`zr_core::placement::preferred_leaders`].
///
/// Seeds a copy of `lists` with `current_primaries` (ignoring any leader not
/// present in that partition's member list), computes the preferred leader for
/// each partition under `marks`, and returns every `(partition, target_node)`
/// pair in ascending partition order whose current primary differs from the
/// preferred leader.
///
/// Partitions without a known current primary or without an eligible preferred
/// leader are omitted because leadership transfer must be initiated on the
/// partition's active primary.
pub fn plan_leader_transfers(
    cluster_id: u64,
    lists: &zr_core::placement::Lists,
    marks: &zr_core::placement::Marks,
    current_primaries: &[Option<u16>],
) -> Vec<(u32, u16)> {
    zr_core::placement::plan_leader_transfers(cluster_id, lists, marks, current_primaries)
}

/// Plans leadership transfers to drain `drain_node` so it leads zero
/// partitions, preferring [`zr_core::placement::preferred_leaders`] and
/// falling back to the least-loaded other member when every remaining member
/// is excluded by marks.
///
/// Returns [`DrainPlanError::InvalidNode`] if `drain_node` is `u16::MAX`, or
/// [`DrainPlanError::UndrainablePartitions`] if any partition currently led by
/// `drain_node` has no other member.
pub fn plan_drain_transfers(
    cluster_id: u64,
    lists: &zr_core::placement::Lists,
    marks: &zr_core::placement::Marks,
    drain_node: u16,
    current_primaries: &[Option<u16>],
) -> Result<Vec<(u32, u16)>, DrainPlanError> {
    zr_core::placement::plan_drain_transfers(
        cluster_id,
        lists,
        marks,
        drain_node,
        current_primaries,
    )
}
