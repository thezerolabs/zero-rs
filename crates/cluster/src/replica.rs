//! One replica of a replication group, as a state machine.
//!
//! The replica is driven by calls that pass the time in: [`Replica::tick`],
//! [`Replica::receive`], [`Replica::disk_done`], and for clients
//! [`Replica::submit`] and [`Replica::read`]. Each appends what it decided
//! to an output list, for the caller to carry out in order (D307).
//!
//! How it works, in short:
//!
//! * Normal operation (D312). The primary appends a batch, sends it to the
//!   backups in a Prepare, and commits it once f + 1 replicas, itself among
//!   them, hold it durably and intact in the view. Backups acknowledge with
//!   a cumulative PrepareOk; the primary sends its commit point in every
//!   Prepare and in a Commit every heartbeat.
//! * View change (D313, D314, D315). A backup that hears nothing from
//!   its primary starts a view change. Each replica writes the view to its
//!   superblock before it says anything in it (D309); the new primary
//!   chooses a log from f + 1 DoViewChange messages, never one its sender
//!   says is not whole, fetches it, and starts the view.
//! * Following a log (D316). A backup brings its log into line with the
//!   primary's by its headers, keeping what matches, truncating only at a
//!   batch shown to differ, never at or below its commit point, and
//!   fetching the rest by chain hash.
//! * Protocol-aware recovery (D315, D316, D319). A damaged batch is
//!   faulty, never absent: it is repaired in place with a copy from a peer
//!   whose chain hash matches the known one.
//! * Recovery (D311). A replica that cannot trust its superblock asks the
//!   others for the view with a nonce, and takes no part until it knows.
//!   Until it has brought its log into line with a primary's, it takes no
//!   part in view changes and writes no superblock.
//! * Stepping down (D322). A primary held up by a damaged batch above its
//!   commit point that no peer supplies starts a view change.
//! * Reads (D318). A read waits until the commit point reaches the
//!   primary's head as it was when the read came, and f backups have
//!   answered a heartbeat sent after that.
//! * Leases (D381 to D383). Under [`QueryMode::Lease`], a backup
//!   promises in every PrepareOk to take no part in a view change for a
//!   while, keeps the promise across a restart, and is freed of it only by
//!   its primary leaving the view; while f backups' promises last, by the
//!   primary's clock less a margin for drift, a read needs no round of
//!   heartbeats.
//! * Releasing the log (D366). The replica's driver says how far a
//!   durable snapshot of its standby lets the log go; the replica releases
//!   committed batches up to there in bounded steps, writing where its log
//!   now starts to its superblock before it removes their files.
//! * Snapshot transfer (D367, D368). A replica that needs what a peer
//!   has released, to follow its primary, to take the log a view change
//!   chose, or to replace a damaged batch, asks that peer for its newest
//!   snapshot, a window of chunks at a time, writes it as it comes, has the
//!   store check it whole, and installs it: its log then starts where the
//!   peer named, and the batches after come from the peer as usual.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::sync::Arc;

use bytes::Bytes;
use zr_base::{Rng, crc32c};
use zr_core::record::{
    IncarnationBody, RECORD_FLAG_INCARNATION, RECORD_FLAG_SYSTEM, RecordView,
    SYSTEM_KIND_READ_ONLY_FENCE, decode_read_only_fence_key, encode_read_only_fence_key,
    put_system_record,
};
use zr_core::{Lsn, Nanos, PartitionId, Promise, Records, Refusal, RefusalCode, Timestamp};
use zr_wal::batch::{
    BATCH_HEADER, BatchHeader, BatchMark, batch_header_hash_for, batch_len, batch_records,
    decode_batch_header, encode_batch,
};
use zr_wal::{SuperblockReadOnlyFence, SuperblockState, SuperblockWireVersions};

use crate::blob::BlobWholeQuestion;

use crate::config::{Config, MAX_REPLICAS, MemoryAcks, OnLoss, QueryMode};
use crate::disk::{
    Boot, BootError, DiskDone, DiskOp, Found, FoundIncarnation, SnapDone, SnapId,
    SnapInstallOutcome, SnapOp, SnapWriteOutcome,
};
use crate::log::{Entry, Log};
use crate::members::{
    AddressUse, AreaMark, ChangeAccepted, ChangeError, ENTRY_BODY_MAX, EntryBody, GroupArea,
    GroupRecord, HealingMark, JoinDecision, JoinError, MAX_CHANGE_HOLD, MemberChange, MemberRole,
    Members, MembersInfo, NO_NODE, NotConverging, OpenEntryInfo, PendingChangeInfo, check_join,
    check_replica_batch_mark, compute_first_view, decode_replica_batch_header_mark,
    encode_incarnation_entry_batch, encode_marked_batch, header_hash, parse_incarnation_batch_body,
    parse_marked_batch_body, plan_member_change,
};
use crate::message::{Body, MarkedHeader, Message, StorePosition, Versions};
use crate::ns_fence::{FenceEpochError, ReadOnlyFence};
use crate::rolling_upgrade::{
    PeerWireCaps, RollingUpgradeState, SuperblockUpgradeAction, WireVersionRefusal,
};

/// What a replica is doing.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Role {
    /// The primary of its view, in normal status: it takes appends and
    /// reads.
    Primary,
    /// A backup in normal status, following the primary of its view.
    Backup,
    /// In a view change, or waiting to hear from the primary of its view.
    ViewChange,
    /// Recovering after its superblock could not be trusted. It takes part
    /// in nothing until it knows the group's view.
    Recovering,
    /// Stopped after a write or a sync failed. Only a start from its disk
    /// brings it back.
    Stopped,
}

/// One effect of a call, for the caller to carry out in order.
#[derive(Clone, Debug)]
pub enum Output {
    /// Send a message to replica `to`. It may be lost: the protocol sends
    /// again whatever matters.
    Send {
        /// The replica to send it to.
        to: u16,
        /// The message.
        message: Message,
    },
    /// Give an operation to the store.
    Disk(DiskOp),
    /// The commit point moved to `lsn`: every record up to it is committed.
    Committed {
        /// The new commit point.
        lsn: Lsn,
    },
    /// The read `id` may be answered from the state at `lsn`, which is
    /// committed.
    ReadReady {
        /// The read.
        id: u64,
        /// The position the read sees.
        lsn: Lsn,
    },
    /// The read `id` was refused after it was taken.
    ReadFailed {
        /// The read.
        id: u64,
        /// Why.
        refusal: Refusal,
    },
    /// The replica's epoch, view, or role changed. Ordering compares `epoch`
    /// first and then `view`. When a primary changes any of them, what it was
    /// given and has not reported committed may or may not commit.
    Role {
        /// The membership epoch.
        epoch: u32,
        /// The view within `epoch`.
        view: u64,
        /// The role.
        role: Role,
    },
    /// The active epoch record and local membership role, emitted at start,
    /// after each durable adoption, and when entering an epoch by recovery.
    Members {
        /// The membership epoch.
        epoch: u32,
        /// This node's role with respect to `record`.
        role: MemberRole,
        /// Canonical little-endian encoded [`GroupRecord`] bytes.
        record: Bytes,
    },
    /// The proposed next-epoch member list emitted by the primary when a change
    /// is registered or an open entry is inherited (`Some`), and cleared
    /// (`None`) when the change ends, is dropped, or the view is left.
    Proposed {
        /// Active epoch of the primary emitting this proposal.
        epoch: u32,
        /// Canonical encoded [`Members`] bytes (via [`Members::decode`]), or
        /// `None` when no change is active.
        members: Option<Bytes>,
    },
    /// Canonical [`EntryBody`] bytes handed out by the primary once catch-up
    /// and reachability pass, for the primary's engine to write as a standalone
    /// group record via `Engine::change`.
    HandOut {
        /// Active epoch in which the body was prepared (`body.epoch == epoch + 1`).
        epoch: u32,
        /// Canonical encoded [`EntryBody`] bytes.
        body: Bytes,
    },
    /// Emitted once this node is durably retired at `epoch` (either after the
    /// adopting superblock pair finishes or on restart from a retired
    /// superblock area). The runtime may stop and drop the [`Replica`] and
    /// answer older-epoch messages statelessly via [`crate::retired_notice`].
    Retired {
        /// Retiring epoch number.
        epoch: u32,
        /// Canonical encoded [`GroupRecord`] bytes of the retiring epoch.
        record: Bytes,
    },
    /// A snapshot taken at `lsn` was received from a peer and installed in
    /// the store, and the log now starts at or before the position after
    /// it. Whatever applies this replica's log, its standby, must start
    /// again from that snapshot: the log no longer holds what came before.
    Installed {
        /// The position the snapshot was taken at.
        lsn: Lsn,
    },
}

/// Cold-path operational event recorded by [`Replica`] when enabled via
/// [`Replica::set_record_events`].
///
/// Recording is disabled by default so callers that do not attach an event
/// sink pay zero allocations and zero writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReplicaEvent {
    /// A consensus log batch was found damaged locally.
    BatchDamaged {
        /// First LSN in the damaged batch.
        first_lsn: u64,
        /// Last LSN in the damaged batch.
        last_lsn: u64,
        /// Concise damage reason.
        reason: &'static str,
    },
    /// A damaged consensus log batch was repaired from a peer.
    BatchRepaired {
        /// First LSN in the repaired batch.
        first_lsn: u64,
        /// Last LSN in the repaired batch.
        last_lsn: u64,
        /// Batch view number.
        view: u64,
        /// Peer node ID that supplied the intact batch, when known.
        from_peer: Option<u16>,
    },
    /// The primary stepped down from leadership.
    PrimarySteppedDown {
        /// View number in which the step-down occurred.
        view: u64,
        /// Concise step-down reason.
        reason: &'static str,
    },
    /// The log beside the superblock was distrusted at open.
    DistrustedLogAtOpen,
    /// An unexpected replication protocol anomaly occurred.
    ProtocolAnomaly {
        /// Static call-site label.
        site: &'static str,
    },
}

/// Counts of what a replica has done since it started.
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct Counters {
    /// Reads answered under the backups' leases, without waiting for a
    /// round of heartbeats.
    pub leased_reads: u64,
    /// View changes it started or joined.
    pub view_changes: u64,
    /// Rounds in which it asked its peers, its wait for the primary run
    /// out, whether they had stopped hearing from it too.
    pub pre_votes: u64,
    /// Views it gave up as their primary because it had stopped hearing
    /// from a quorum.
    pub step_downs: u64,
    /// Views it started as their primary.
    pub views_started: u64,
    /// Recoveries with a nonce.
    pub recoveries: u64,
    /// Batches removed from its log by truncation.
    pub truncated: u64,
    /// Faulty batches replaced with a copy from a peer.
    pub repaired: u64,
    /// Faulty batches without a header that it split, because a header of
    /// the log it followed showed that a batch ends inside, or a peer's
    /// headers did while no sync could, or a peer's log starts inside and
    /// its headers from there proved it.
    pub splits: u64,
    /// Runs of batches without headers whose batches' ends it learned from
    /// a peer's headers, proved by the chain, while no sync could show
    /// them.
    pub probed: u64,
    /// Batches found damaged while it ran.
    pub found_faulty: u64,
    /// Times the reading back of the log wrapped around.
    pub scrub_passes: u64,
    /// Events the protocol rules out, such as a peer's log that differs at
    /// a committed position. Always 0 unless something is wrong.
    pub anomalies: u64,
    /// Starts that did not trust the log beside the superblock: batches
    /// that do not follow each other, or a log that does not reach the
    /// commit point the superblock records. A crash leaves no such log, so
    /// this is 0 unless the disk lost or misplaced a write it reported
    /// durable, or failed a directory sync.
    pub distrusted_logs: u64,
    /// Batches released from the front of its log.
    pub released: u64,
    /// Chunks of its snapshots sent to peers.
    pub chunks_sent: u64,
    /// Chunks received that failed their CRC-32C or did not fit the
    /// window, and were dropped.
    pub chunks_dropped: u64,
    /// Snapshots received from peers and installed.
    pub installed: u64,
    /// Transfers started again, or given up, because the snapshot changed,
    /// went missing, failed its checks, would be refused once installed, or
    /// its sender stopped answering.
    pub transfers_restarted: u64,
    /// Holds on its log for a peer catching up from it that gave way at
    /// their bound.
    pub holds_yielded: u64,
    /// Times its log gave back room it no longer needed, after holding at
    /// most a quarter of it for [`Config::trim_after`].
    pub trims: u64,
    /// Steps taken while the log's base was above 0 without a covering
    /// [`Replica::note_time`] call.
    pub unnoted_base: u64,
    /// Frames refused because a member node number carried a stint other than
    /// the one recorded in the current epoch's member list.
    pub stint_mismatches: u64,
    /// Marked group-entry batches or post-entry batches refused as invalid or
    /// disallowed before adoption.
    pub marked_refused: u64,
    /// Membership notices dropped as malformed, inconsistent with their header
    /// epoch, or unprovable against the log chain.
    pub bad_notices: u64,
    /// Times the primary held client appends (`Overloaded`) so a registered
    /// learner could close the remaining gap to the log head.
    pub head_holds: u64,
    /// Total nanoseconds spent holding client appends for a learner.
    pub head_hold_ns: u64,
    /// `PrepareOk` messages sent carrying a memory point strictly above the
    /// durable head (`memory > head`).
    pub memory_acks_sent: u64,
    /// Distinct times a memory head or memory commit point was capped by
    /// `max_unsynced_bytes` or `max_unsynced_age`.
    pub memory_fallback_bound: u64,
    /// Times a wanted batch fell back to durable commit on the primary because
    /// a required voting member's memory head was behind (for example down or
    /// lagging under [`crate::MemoryQuorum::All`]).
    pub memory_fallback_member_behind: u64,
    /// Times a replica fell back to durable-only behaviour because at least one
    /// peer link negotiated protocol version 1.
    pub memory_fallback_peer_version: u64,
    /// Times the primary refused `submit_with_promise` with `Overloaded`
    /// because the memory-vs-durable backlog reached `max_unsynced_bytes` or
    /// `max_unsynced_age`.
    pub memory_backlog_refused: u64,
    /// Distinct times an early memory acknowledgement or primary own-head count
    /// waited because the superblock exposure (`exposed` with `q_rec <= want`)
    /// was not held across every durable, in-flight, and queued state.
    pub memory_fallback_not_exposed: u64,
    /// Views in which this replica, as view-change collector, held at least
    /// `f + 1` `DoViewChange` messages but waited because fewer than
    /// `k = n - q_min + 1` senders kept their memory.
    pub memory_view_change_waits: u64,
    /// Incarnation changes decided by this replica as view-change collector.
    pub incarnation_changes: u64,
    /// Incarnation changes decided automatically (all `n` members anchored,
    /// allowing automatic recovery, and past `incarnation_auto_window_ms`).
    pub incarnation_changes_auto: u64,
    /// Incarnation changes decided under the operator's `accept_loss` quorum.
    pub incarnation_changes_operator: u64,
    /// Leadership transfers initiated by [`Replica::transfer_leadership`].
    pub leadership_transfers_started: u64,
    /// Leadership transfers that drained the target and entered the target's view.
    pub leadership_transfers_handed_off: u64,
    /// Leadership transfers aborted because the target did not catch up in time.
    pub leadership_transfers_timed_out: u64,
}

/// Outcome of an accepted [`Replica::transfer_leadership`] call.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TransferStatus {
    /// This primary stopped accepting new writes, is draining pending batches
    /// to `target`, and will step down into `view` once `target` holds every
    /// committed batch.
    Started {
        /// The voting member that will lead `view`.
        target: u16,
        /// The smallest view strictly above the current view mapped to `target`.
        view: u64,
    },
    /// The requested target is already the active primary of this partition.
    AlreadyLeader,
}

/// Why [`Replica::transfer_leadership`] refused to start a leadership transfer.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TransferError {
    /// This replica is not currently an active normal-status primary.
    NotPrimary,
    /// The requested target is not a voting member of the active epoch.
    UnknownTarget,
    /// Another leadership transfer is already draining on this primary.
    Busy,
    /// A membership change or open marked group entry is currently in flight.
    ChangeInProgress,
    /// No view number up to [`LAST_VIEW`] remains after the current view for
    /// the target member.
    ViewExhausted,
}

impl fmt::Display for TransferError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TransferError::NotPrimary => {
                f.write_str("this replica is not the active primary of the partition")
            }
            TransferError::UnknownTarget => {
                f.write_str("the leadership transfer target is not a voting member")
            }
            TransferError::Busy => f.write_str("a leadership transfer is already in progress"),
            TransferError::ChangeInProgress => {
                f.write_str("cannot transfer leadership while a membership change is in progress")
            }
            TransferError::ViewExhausted => {
                f.write_str("no higher view number remains for the target member")
            }
        }
    }
}

impl std::error::Error for TransferError {}

/// How an incarnation-change waiver was authorised by the view-change collector.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IncarnationCause {
    /// All `n` voting members were present, anchored, allowed automatic
    /// recovery, and the automatic window had elapsed since the latest prior
    /// incarnation decision time.
    Automatic,
    /// At least `restart_quorum` voting members carried the volatile operator
    /// `accept_loss` flag in one view.
    Operator,
}

/// Record of one incarnation change decided by this replica as view-change
/// collector, for structured logging, metrics, and administrative inspection.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IncarnationChange {
    /// The partition whose incarnation advanced.
    pub partition: u32,
    /// The view in which the collector decided the change.
    pub view: u64,
    /// The newly opened incarnation number (`i + 1`).
    pub incarnation: u32,
    /// The last kept position `H_i` of the closed incarnation (`i`).
    pub boundary: Lsn,
    /// The chain hash of the log at `boundary`.
    pub boundary_hash: u64,
    /// Wall-clock decision time `T` in milliseconds since the Unix epoch.
    pub decided_at: u64,
    /// Whether the waiver was automatic or operator-authorised.
    pub cause: IncarnationCause,
}

/// Live snapshot of a replica's unsynced replicated-memory state.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct MemoryStats {
    /// Volatile replicated-memory commit point (`>= commit`).
    pub commit_mem: Lsn,
    /// Durable commit point.
    pub commit: Lsn,
    /// Whether replicated-memory acknowledgements are currently active
    /// ([`MemoryAcks::On`], voting member, at least two voting members, no
    /// peer link below protocol version 2, and not shutting down).
    pub active: bool,
    /// Number of batches above `held` whose disk writes have not yet completed.
    pub unsynced_batches: usize,
    /// Total encoded bytes of batches in the log above `held`.
    pub unsynced_bytes: u64,
    /// Age in nanoseconds of the oldest unsynced batch above `held`, or `0`
    /// when `unsynced_batches == 0`.
    pub oldest_unsynced_age: Nanos,
    /// On a primary whose `commit_mem` lags its latest wanted batch, the node
    /// number of a voting member with the lowest memory head below the target,
    /// if any.
    pub slowest_member: Option<u16>,
    /// Whether the durable superblock currently holds `exposed == true`.
    pub exposed: bool,
    /// Recorded minimum memory quorum `q_rec` in the durable superblock (`0`
    /// when not exposed).
    pub q_rec: u8,
    /// Whether this replica started with `exposed` set or on the distrusting
    /// path and has not yet caught up durably to clear `lost_memory`.
    pub lost_memory: bool,
    /// Whether this replica is currently waiting as view-change collector for
    /// `k = n - q_min + 1` senders that kept their memory.
    pub view_waiting_for_kept: bool,
    /// Current incarnation of this replica's log at its head (`0` initially).
    pub incarnation: u32,
    /// Decision time in milliseconds since the Unix epoch of `incarnation`
    /// (`0` when `incarnation == 0`).
    pub incarnation_at: u64,
    /// Incarnation changes decided by this replica as view-change collector.
    pub incarnation_changes: u64,
    /// Incarnation changes decided automatically on this replica.
    pub incarnation_changes_auto: u64,
    /// Incarnation changes decided under the operator's `accept_loss` quorum on this replica.
    pub incarnation_changes_operator: u64,
}

/// One batch of a replica's log, as the replica sees it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BatchState {
    /// Its first position.
    pub first: Lsn,
    /// Its last position.
    pub last: Lsn,
    /// Its chain hash, when known.
    pub hash: Option<u64>,
    /// Whether it is whole on disk, as far as the replica knows.
    pub intact: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Status {
    Normal,
    ViewChange,
    Recovering,
    /// Stopped acting in the old epoch while fetching up to a higher epoch's
    /// entry or waiting for its adopting cut and superblock pair to finish.
    Crossing,
    Stopped,
}

/// A disk operation given to the store and not yet reported.
#[derive(Clone, Debug)]
enum Pending {
    /// An append or a replace.
    Write,
    /// A batch to be written over a batch that cannot be read, asked for
    /// in `view`. Until the store has answered, the log's batch there is
    /// what the disk held: without a header, and faulty.
    Overwrite {
        header: BatchHeader,
        mark: BatchMark,
        inc_body: Option<IncarnationBody>,
        frame: Bytes,
        view: u64,
        from_peer: u16,
    },
    /// A batch to be written over a headerless batch held past the log's
    /// head on an unanchored replica, asked for in `view`.
    OverwritePast {
        header: BatchHeader,
        mark: BatchMark,
        frame: Bytes,
        view: u64,
        from_peer: u16,
    },
    /// A read issued by a view-change collector deciding an incarnation change
    /// to extract the last record's timestamp from the boundary batch at `H_i`
    /// on cache miss.
    ReadBoundaryTime {
        first: u64,
        hash: u64,
        view: u64,
    },
    Truncate,
    /// A range removal of batches starting inside `first..=last`.
    Remove,
    /// A read, to look for damage or to serve the batch to a peer.
    /// `serve` holds `(to, hash, non_member)`.
    Read {
        first: u64,
        serve: Option<(u16, u64, bool)>,
    },
    /// A read to verify a locally stored marked entry batch against a higher-epoch
    /// notice on cache miss or after restart before adopting.
    VerifyNotice {
        record: GroupRecord,
        record_bytes: Bytes,
        from: u16,
        stint: u64,
        from_crossing: bool,
    },
    /// A read on a newly promoted primary to load an inherited open marked
    /// entry batch from disk on cache miss before driving dual-quorum commit.
    LoadOpenEntry {
        epoch: u32,
        first: u64,
        hash: u64,
        view: u64,
    },
    Superblock(SuperblockState, Option<SuperblockWireVersions>),
    /// A two-copy superblock write carrying an updated group area.
    SuperblockWithArea {
        state: SuperblockState,
        role: MemberRole,
        record: GroupRecord,
        record_bytes: Bytes,
        wire_versions: Option<SuperblockWireVersions>,
    },
    /// The removal of released batches.
    Release,
    /// A chunk of a snapshot read for a peer.
    SnapRead {
        to: u16,
        lsn: u64,
        offset: u64,
        non_member: bool,
    },
    /// A chunk of a snapshot received, written.
    SnapWrite,
    /// A snapshot received, checked and installed by the store.
    SnapInstall(SnapId),
}

/// How many requests for a snapshot may go unanswered in a row before the
/// transfer is given up.
const TRANSFER_TRIES: u32 = 4;

/// The longest an asker's back-off lets it wait between two requests to a
/// silent peer, in request timeouts.
const BACK_OFF_CAP: u64 = 16;

/// Maximum distinct peer nodes tracked per notice/probe rate-limit map.
const MAX_RATE_TRACKED: usize = 64;

/// Maximum distinct non-member nodes with an in-flight disk read at once.
const MAX_NON_MEMBER_SERVING: usize = 16;

/// Maximum learner progress samples kept for the head-hold rate window.
const MAX_HOLD_SAMPLES: usize = 256;

/// Progress tracked in memory by a primary for a registered incoming learner.
#[derive(Clone, Debug)]
struct LearnerTrack {
    node: u16,
    stint: u64,
    held: u64,
    heard: Option<Nanos>,
    recovered_round: u64,
    absorbed_batches: u64,
    samples: VecDeque<(Nanos, u64, u64)>,
    not_converging: Option<NotConverging>,
}

/// Entry body handed out to the primary's engine and not yet received via
/// `Replica::submit_change`.
#[derive(Clone, Debug)]
struct HandedOut {
    body: EntryBody,
    bytes: Bytes,
    view: u64,
}

/// Per-registration blob-wholeness tracking for clause 3 before hand-out.
#[derive(Clone, Debug)]
struct BlobWholeTrack {
    nonce: u64,
    pin_lsn: u64,
    reported: BTreeSet<(u16, u64)>,
}

/// In-memory membership change registered at the primary before its marked
/// entry enters the log.
#[derive(Clone, Debug)]
struct PendingChange {
    change: MemberChange,
    proposed: Members,
    hold: Nanos,
    learner: Option<LearnerTrack>,
    blob_whole: Option<BlobWholeTrack>,
    holding_since: Option<Nanos>,
    hold_cooldown_until: Nanos,
    handed_out: Option<HandedOut>,
    retry_at_heartbeat: bool,
    blocked_reason: Option<String>,
}

/// Non-member `(node, stint)` listed in an open marked entry (`Add`/`Replace`).
#[derive(Copy, Clone, Debug)]
struct OpenExtra {
    node: u16,
    stint: u64,
    held: u64,
    recovered_round: u64,
}

/// Open marked entry above `commit` currently driven by the primary for R3.
#[derive(Clone, Debug)]
struct OpenEntry {
    q: u64,
    hash: u64,
    batch_view: u64,
    body: EntryBody,
    extra: Option<OpenExtra>,
}

/// Whether a body is a read-only log/snapshot request allowed across epochs
/// and from non-members without mutating view, timer, ack, or hold state.
fn is_read_only(body: &Body) -> bool {
    matches!(
        body,
        Body::HeadersRequest { .. } | Body::RepairRequest { .. } | Body::SnapRequest { .. }
    )
}

/// What a replica keeps of its log for one peer that catches up from it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Slot {
    /// Nothing is kept for the peer.
    Empty,
    /// The log is kept after `need`, at or below every position the peer
    /// has yet to fetch, until the hold timeout after `heard`, when the
    /// peer's last request that kept it came, or after `moved`, when the
    /// last of those that went past `marks` came. `snapshot` is when the
    /// peer last asked for a snapshot, if it has while the slot was live.
    Live {
        need: u64,
        heard: Nanos,
        moved: Nanos,
        snapshot: Option<Nanos>,
        marks: Marks,
    },
    /// What was kept reached the bound the configuration gives it, or its
    /// peer went a hold timeout without going past `marks`, and the log was
    /// released past it. Only a request past `marks` makes the slot live
    /// again; until the hold timeout after `heard`, when the peer last
    /// asked, a request that is not leaves the log as it is.
    GaveWay { heard: Nanos, marks: Marks },
}

/// The kinds of request that keep the log for a peer catching up.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Ask {
    /// Headers after a position.
    Headers,
    /// A batch, the peer fetching its batches in order.
    Batch,
    /// Chunks of a snapshot.
    Snapshot,
}

/// What a release does with a live hold.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Keep {
    /// It releases nothing past the hold.
    Hold,
    /// It releases as it would without the hold, which stays live: where
    /// the room for a peer is 0, and its peer has not asked for a snapshot
    /// within an election timeout or the log has no room for a pipeline
    /// beside what it holds.
    Pass,
    /// The hold gives way.
    Yield,
}

/// How far a peer's requests of each kind have come, by [`Ask`]: the
/// position after which it asked for headers, the one before a batch it
/// asked for, and the snapshot and the offset in it it asked from, each the
/// furthest it asked for. A request past its kind's mark is progress; one
/// that is not, as a peer asks that cannot use what it is sent, is not.
type Marks = [Option<(u64, u64)>; 3];

/// A snapshot read running outside the log disk FIFO in streaming snapshot mode.
#[derive(Copy, Clone, Debug)]
struct PendingSnapRead {
    to: u16,
    lsn: u64,
    offset: u64,
    non_member: bool,
}

/// A snapshot being received from a peer (D367).
#[derive(Clone, Debug)]
struct Transfer {
    /// The peer it comes from.
    source: u16,
    /// How far the log must start for the snapshot to be of use: the
    /// source's base, or the end of a damaged batch the source released.
    need: u64,
    /// The snapshot, once a chunk of it named it.
    id: Option<SnapId>,
    /// The bytes given to the store, from the start of the file.
    written: u64,
    /// Chunks that came ahead of `written`, at most a window of them.
    ahead: BTreeMap<u64, Bytes>,
    /// The last request: the offset it asked from, and when it was sent.
    asked: Option<(u64, Nanos)>,
    /// Requests that timed out with nothing written since.
    idle: u32,
    /// The store has been asked to install it.
    installing: bool,
    /// Not before then is the source asked again, after it had no snapshot.
    wait_until: Nanos,
    /// Higher-epoch notice under which this cross-epoch snapshot is fetched.
    notice: Option<(GroupRecord, Bytes)>,
    /// True when fetching a replacement snapshot because local snapshots no
    /// longer cover [`Replica::base`] (D376), allowing installation at
    /// `id.base == self.log.base()` when the base chain hash matches.
    local_repair: bool,
    /// In-flight streaming `SnapOp::Write` request id and its sequential end offset.
    pending_write: Option<(u64, u64)>,
    /// In-flight streaming `SnapOp::Install` request id.
    pending_install: Option<u64>,
    /// True when at least one already-held run file was skipped during this round.
    skipped_held: bool,
    /// Optional `(lsn, offset)` sent by the initial hinted request on boot resume.
    hint_start: Option<(u64, u64)>,
}

/// In-flight graceful leadership transfer on an active primary.
#[derive(Copy, Clone, Debug)]
struct LeadershipTransfer {
    target: u16,
    target_pos: usize,
    next_view: u64,
    /// Heartbeat round emitted when the transfer started; `target` must answer
    /// at least this round so a dead target with stale acks never triggers a
    /// blind step-down.
    probe_round: u64,
    started_at: Nanos,
}

/// Strict two-phase durable state of an R4 epoch adoption.
#[derive(Clone, Debug)]
enum AdoptPhase {
    /// Truncating every batch past `commit_at`; the adopting superblock pair
    /// is issued only after `cut_seq` completes durably.
    Cutting { cut_seq: u64 },
    /// Waiting for the two-copy adopting superblock write `sb_seq` to finish
    /// before sending or reporting anything in the new epoch.
    Writing { sb_seq: u64 },
}

/// In-flight R4 adoption to a higher epoch.
#[derive(Clone, Debug)]
struct Adopting {
    record: GroupRecord,
    record_bytes: Bytes,
    new_role: MemberRole,
    commit_at: u64,
    commit_hash: u64,
    base_at: u64,
    base_hash: u64,
    clear_mark: bool,
    phase: AdoptPhase,
    install_lsn: Option<u64>,
    /// True when the adopting replica was primary with no suffix truncated and
    /// also leads the new epoch's first view, so its engine stays mounted.
    stay_primary: bool,
}

/// Read-only cross-epoch fetch toward `(record.q, record.hash)` under a notice.
#[derive(Clone, Debug)]
struct Crossing {
    record: GroupRecord,
    record_bytes: Bytes,
    /// Current target member `(node, stint)` in `record.members`.
    source: (u16, u64),
    /// Known matching position and hash in `self.log` where `headers` begin.
    anchor_pos: u64,
    anchor_hash: u64,
    /// Highest header position collected so far (at most `record.q`).
    shown: u64,
    shown_hash: u64,
    /// Headers buffered until verified to end at `(record.q, record.hash)`.
    headers: Vec<MarkedHeader>,
    /// True once `headers` linked all the way to `(record.q, record.hash)`.
    verified: bool,
    /// True once the marked batch body at `record.q` was parsed and matched `record`.
    body_verified: bool,
    /// Outstanding `HeadersRequest` `(after, sent_at)`.
    asked: Option<(u64, Nanos)>,
    /// Missing batches `<= record.q` still to fetch or append in order.
    want: VecDeque<MarkedHeader>,
    /// In-flight `RepairRequest`s keyed by `first`: `(header, sent_at)`.
    fetching: BTreeMap<u64, (MarkedHeader, Nanos)>,
    /// When set, `headers` were requested solely to learn `E`'s batch view
    /// against an active healing mark (`q <= mark.position`).
    check_view_only: bool,
}

/// Bringing the log into line with a source's (D316).
#[derive(Clone, Debug)]
struct Sync {
    /// The replica whose log is followed.
    source: u16,
    /// For a new primary: the source's log must be the one it offered.
    exact: bool,
    /// How far the source's log goes, once the source has reported a head.
    goal: Option<u64>,
    /// This log equals the source's up to here.
    matched: u64,
    /// The source's headers have been seen up to here.
    shown: u64,
    /// The chain hash at `shown`.
    shown_hash: u64,
    /// The headers request outstanding: its `after`, and when it was sent.
    asked: Option<(u64, Nanos)>,
    /// Batches of the source to fetch and append, in order, after the end
    /// of this log.
    want: VecDeque<MarkedHeader>,
    /// When the source last answered a request for headers, a batch or a
    /// chunk of a snapshot.
    answered: Option<Nanos>,
    /// Since when, while this log is full or its disk behind, the source
    /// was last asked for the headers after this log's head, which keeps
    /// the source's log for it until it can fetch again.
    renewed: Option<Nanos>,
}

impl Sync {
    fn raise_goal(&mut self, head: u64) {
        self.goal = Some(self.goal.map_or(head, |g| g.max(head)));
    }
}

/// Learning, while no sync shows it, where the batches of a run without
/// headers end (DX15134): a peer is asked for the headers that follow the
/// end below the run, and they are used only once they link from the chain
/// hash known there to the one known at the run's end.
#[derive(Clone, Debug)]
struct Probe {
    /// The peer asked last.
    peer: u16,
    /// The end below the run, and the chain hash there.
    from: u64,
    from_hash: u64,
    /// The first end at or after the run's whose chain hash is known, at or
    /// below the commit point, and that chain hash.
    to: u64,
    to_hash: u64,
    /// Where the peer asked says its log starts, inside this run or a
    /// higher one, and its chain hash there; then the first end at or after
    /// it whose chain hash is known, in the run that holds it, and that
    /// chain hash. The headers are taken from the start on, up to that end
    /// in place of `to`, and the start's chain hash is used only with them
    /// (DX15137).
    start: Option<(u64, u64, u64, u64)>,
    /// The headers taken so far, in order, linking from `start`, or from
    /// `from` without it.
    headers: Vec<MarkedHeader>,
    /// When the request outstanding was sent.
    asked: Nanos,
    /// Whether this probe was started directly from a peer's refused base
    /// while the lowest run has no probeable span.
    base_only: bool,
    /// Whether a peer's answer failed proof on a `base_only` probe, holding
    /// off another attempt until the request timeout passes.
    rejected: bool,
}

impl Probe {
    /// Where the headers taken so far end, and the chain hash there: the
    /// position the next answer must start from.
    fn shown(&self) -> (u64, u64) {
        let start = self
            .start
            .map_or((self.from, self.from_hash), |(at, hash, ..)| (at, hash));
        self.headers
            .last()
            .map_or(start, |mh| (mh.header.last().0, mh.hash()))
    }

    /// Where the headers must end, and the chain hash they must end with.
    fn end(&self) -> (u64, u64) {
        self.start
            .map_or((self.to, self.to_hash), |(.., to, hash)| (to, hash))
    }
}

/// What a DoViewChange said.
#[derive(Copy, Clone, Debug)]
struct Dvc {
    log_view: u64,
    commit: u64,
    head: u64,
    head_hash: u64,
    /// Whether the log may be chosen; where it may not, `head` is at least
    /// the first position of its last batch: exact unless that batch lost
    /// its header (D315).
    whole: bool,
    /// View-change flags (`DVC_FLAG_LOST`, `DVC_FLAG_ACCEPT_LOSS`,
    /// `DVC_FLAG_AUTO_ALLOWED`).
    flags: u8,
    /// Least recorded memory quorum on the sender's durable superblock, or `0`
    /// when not exposed.
    q_rec: u8,
    /// Incarnation of the sender's log at `head`. Carried, never ranked.
    incarnation: u32,
    /// Decision time in milliseconds since the Unix epoch of `incarnation`.
    incarnation_at: u64,
}

/// Two-member recovery copy in flight while unanchored: fetches the peer's
/// answered log up to `(head, head_hash)` using read-only requests, then
/// anchors via a single superblock write either as backup of `view` (when the
/// peer answered as primary of `view` in normal status) or into `view + 1` in
/// view-change status without a pre-vote.
#[derive(Copy, Clone, Debug)]
struct PairRecovery {
    peer: u16,
    view: u64,
    from_normal_primary: bool,
    log_view: u64,
    commit: u64,
    head: u64,
    head_hash: u64,
    anchored_written: bool,
    last_progress: Nanos,
}

const PAIR_BOTH_UNANCHORED_REASON: &str =
    "both members of the two-member group are without an anchor";
const PAIR_LAST_VIEW_REASON: &str = "two-member recovery cannot raise past the last view";

/// Whether the followed log's chain hash at the recorded commit point has
/// been checked during this unanchored recovery run.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum CommitCheck {
    Pending,
    Passed,
    Failed,
}

/// Values recorded by the distrusted non-recovering superblock that this
/// start replaced with a recovering one. Kept only in memory so the
/// recovering superblock on disk holds zeros for views.
#[derive(Copy, Clone, Debug)]
struct Recorded {
    log_view: u64,
    commit: u64,
    commit_hash: u64,
    check: CommitCheck,
    low_view_noted: bool,
}

/// A batch kept on disk past the log's head while an unanchored replica
/// judges each batch against its primary's log.
#[derive(Clone, Debug)]
struct PastEntry {
    found: Found,
    mark: BatchMark,
    inc_body: Option<IncarnationBody>,
    written: u64,
}

/// A replica asking its peers whether they have stopped hearing from the
/// primary too, before it raises its view.
#[derive(Copy, Clone, Debug)]
struct Asking {
    /// The number the answers of this round must repeat.
    nonce: u64,
    /// The peers that said yes in this round, one bit each.
    yes: u32,
    /// When the round began. A round lasts an election timeout, so that a
    /// yes is never counted long after it was given.
    since: Nanos,
    /// When the question was last sent.
    sent: Nanos,
}

/// Pending incarnation waiver chosen by the view-change collector when `k`
/// was not met.
#[derive(Clone, Debug)]
struct IncarnationWaiver {
    cause: IncarnationCause,
    expected_base_inc: u32,
    expected_base_at: u64,
    boundary_time: Option<Timestamp>,
    reading_time: bool,
    decided: Option<IncarnationChange>,
}

/// A new primary making the chosen log its own.
#[derive(Clone, Debug)]
struct Install {
    from: u16,
    log_view: u64,
    head: u64,
    head_hash: u64,
    commit: u64,
    /// Present when this view waives `k` and must place an incarnation entry
    /// at `head + 1` before writing its log-view superblock pair.
    waiver: Option<IncarnationWaiver>,
    /// The superblock that starts the view has been given to the store.
    written: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Kind {
    /// A batch to append, for a sync.
    Append,
    /// A faulty batch to replace.
    Replace,
    /// A batch of the log followed in `view`, to write over the batch of
    /// this log at its position, which cannot be read and so is not shown
    /// to differ from it (D316). While the view lasts, the log followed
    /// holds that batch there.
    Overwrite { view: u64 },
}

/// A batch asked of a peer by chain hash.
#[derive(Clone, Debug)]
struct Fetch {
    hash: u64,
    kind: Kind,
    peer: u16,
    at: Nanos,
}

#[derive(Clone, Copy, Debug)]
struct ReadWait {
    id: u64,
    lsn: u64,
    /// The heartbeat round that f backups must answer for the read to pass
    /// without a lease: one sent after the read came. A read that came
    /// under a lease names the round after the last one sent, which goes
    /// out only if the lease lapses first.
    round: u64,
    /// Commit barrier this read waits for: durable (`commit`) or
    /// replicated-memory (`commit_mem`).
    promise: Promise,
}

/// How many of the times its heartbeat rounds were sent a primary keeps,
/// under [`QueryMode::Lease`].
const SENT_KEPT: usize = 64;
/// It keeps one for every this much of `lease_duration`: a round's time is
/// taken as that of the last round kept at or before it, which is never
/// later, and the lease it gives is at most this much shorter. The rounds
/// kept then reach back about two lease durations, beyond which a round's
/// lease has lapsed anyway.
const SENT_GRAIN: Nanos = 32;

/// The last view a replica can be in. The number after it is the highest a
/// view's field holds, and a replica in that one could never raise its view
/// again: so no replica takes it up, none writes it, and a frame or a
/// superblock that carries it is refused.
/// The highest view a replica can enter.
pub const LAST_VIEW: u64 = u64::MAX - 1;

/// Where the log starts beside a superblock it cannot trust: the number of
/// the batches the store found that it leaves out, the position before the
/// first it keeps, and the chain hash there, if it is known.
///
/// The files of released batches are removed after the superblock that
/// releases them is durable, and a crash can keep any of those removals and
/// forget others. A log whose release was cut short may then start past
/// position 1, hold gaps, or start with batches that the log a snapshot
/// from a peer started does not chain onto; but no file of a batch after
/// the base is ever removed but by a truncation, which takes the end of the
/// log. The log is what follows the last gap or break in the chain: every
/// batch the replica acknowledged after its base is among those. A first
/// batch there whose header was lost is kept, faulty, like any other: left
/// out, the log would start past the snapshot its standby restores from.
/// The chain hash before it is then learned from the primary, or from the
/// batch once it is repaired (D369). A log that starts at position 1 with
/// no gap is kept whole, and one in which no batch says what it follows
/// goes whole.
fn found_mark(b: &Found, inc_map: &BTreeMap<u64, Option<IncarnationBody>>) -> BatchMark {
    if inc_map.contains_key(&b.first) {
        BatchMark::Incarnation
    } else if b.marked {
        BatchMark::Group
    } else {
        BatchMark::Plain
    }
}

fn anchor(
    batches: &[Found],
    inc_map: &BTreeMap<u64, Option<IncarnationBody>>,
) -> (usize, u64, Option<u64>) {
    let gap = |w: &[Found]| w[0].header.is_some_and(|h| w[1].first > h.last().0 + 1);
    if batches.first().is_none_or(|b| b.first == 1) && !batches.windows(2).any(gap) {
        return (0, 0, Some(0));
    }
    let mut start = 0;
    for (i, w) in batches.windows(2).enumerate() {
        let Some(h) = w[0].header else {
            continue;
        };
        let m0 = found_mark(&w[0], inc_map);
        let chained = w[1]
            .header
            .is_none_or(|next| next.parent == batch_header_hash_for(&h, m0));
        if w[1].first != h.last().0 + 1 || !chained {
            start = i + 1;
        }
    }
    let run = &batches[start..];
    if !run.iter().any(|b| b.header.is_some()) {
        return (batches.len(), 0, Some(0));
    }
    (start, run[0].first - 1, run[0].header.map(|h| h.parent))
}

/// How many of the batches found, from the first, make a log after `base`,
/// whose chain hash is `base_hash` if it is known; and, if any is left
/// over, what is wrong with the first of those: it does not start where
/// the one before ends, its header names another position, or it does not
/// chain onto the one before. Beside a superblock, which says where the log
/// starts, a crash leaves none of these: the disk lost a write it reported
/// durable, or put it in another place. A batch without a header
/// just before such a batch is left over with it, since where it ends is
/// known only from the batch after it, and so the log taken ends where a
/// batch with a header ends.
fn whole(
    batches: &[Found],
    base: u64,
    base_hash: Option<u64>,
    inc_map: &BTreeMap<u64, Option<IncarnationBody>>,
) -> (usize, Option<&'static str>) {
    let mut head = base;
    let mut hash = base_hash;
    for (i, b) in batches.iter().enumerate() {
        let mark = found_mark(b, inc_map);
        let wrong = if b.first != head + 1 {
            Some("the log's batches do not follow each other")
        } else {
            match b.header {
                Some(h) if h.first.0 != b.first => Some("a batch's header names another position"),
                Some(h) if hash.is_some_and(|p| p != h.parent) => {
                    Some("the log's chain hashes do not follow each other")
                }
                Some(h) => {
                    head = h.last().0;
                    hash = Some(batch_header_hash_for(&h, mark));
                    None
                }
                None => match batches.get(i + 1) {
                    Some(next) if next.first > b.first => {
                        head = next.first - 1;
                        hash = None;
                        None
                    }
                    Some(_) => Some("the log's batches do not follow each other"),
                    None => None,
                },
            }
        };
        if wrong.is_some() {
            let mut kept = i;
            while kept > 0
                && (batches[kept - 1].header.is_none()
                    || batches[kept - 1]
                        .header
                        .is_some_and(|h| h.last().0 >= b.first))
            {
                kept -= 1;
            }
            return (kept, wrong);
        }
    }
    (batches.len(), None)
}

/// The log the store found: its batches in order from the position after
/// `base`, whose chain hash is `base_hash` if it is known. Also whether the
/// end of the last batch is unknown: it is faulty and its header lost. A
/// batch without a header counts as `headerless` bytes.
fn load(
    batches: &[Found],
    base: u64,
    base_hash: Option<u64>,
    headerless: u64,
    inc_map: &BTreeMap<u64, Option<IncarnationBody>>,
) -> Result<(Log, bool), BootError> {
    let mut log = match base_hash {
        Some(hash) => Log::after(base, hash),
        None => Log::after_unknown(base),
    };
    log.count_headerless_as(headerless);
    let mut open_end = false;
    for (i, b) in batches.iter().enumerate() {
        if b.first != log.head() + 1 || open_end {
            return Err(BootError("the log's batches do not follow each other"));
        }
        let mark = found_mark(b, inc_map);
        let (last, hash) = match b.header {
            Some(h) if h.first.0 != b.first => {
                return Err(BootError("a batch's header names another position"));
            }
            Some(h) if mark.is_control() && h.count != 1 => {
                return Err(BootError("a marked batch must hold one record"));
            }
            Some(h) => (h.last().0, Some(batch_header_hash_for(&h, mark))),
            None if mark.is_control() => return Err(BootError("a marked batch has no header")),
            None if b.intact => return Err(BootError("an intact batch has no header")),
            None => match batches.get(i + 1) {
                Some(next) if next.first > b.first => (next.first - 1, None),
                Some(_) => return Err(BootError("the log's batches do not follow each other")),
                None => {
                    open_end = true;
                    (b.first, None)
                }
            },
        };
        log.push(Entry {
            first: b.first,
            last,
            hash,
            header: b.header,
            mark,
            intact: b.intact,
            written: 0,
            total: 0,
        });
    }
    log.derive_hashes();
    // The batches whose chain hashes are known must chain into each other,
    // the first into the base.
    for i in 0..log.len() {
        let Some(h) = log.get(i).header else {
            continue;
        };
        let parent = if i == 0 {
            log.base_hash()
        } else {
            log.get(i - 1).hash
        };
        if parent.is_some_and(|p| p != h.parent) {
            return Err(BootError("the log's chain hashes do not follow each other"));
        }
    }
    Ok((log, open_end))
}

type IncarnationStamp = (u32, u64);
type PendingInstallIncCheck = (u64, IncarnationStamp, IncarnationStamp);
type RecoveryAnswer = (u64, u64, u64, u32, u64, bool);

/// One replica of a replication group.
#[derive(Debug)]
pub struct Replica {
    cfg: Config,
    record: GroupRecord,
    /// Last group record reported durable by the store.
    durable_record: GroupRecord,
    /// Canonical wire encoding of `record`.
    notice_bytes: Bytes,
    /// Canonical wire encoding of `durable_record`, used in outgoing `Body::Epoch` notices.
    durable_notice_bytes: Bytes,
    /// This node's membership stint in this partition.
    stint: u64,
    /// This node's role with respect to `record` (`Member`, `Learner`, `Retired`).
    member_role: MemberRole,
    /// Last role reported durable by the store (paired with `durable_record`).
    durable_role: MemberRole,
    /// Recovery mark or healing flag carried in the superblock group area.
    mark: AreaMark,
    /// Epoch of an in-flight disk read verifying a local marked entry against a notice.
    verifying_notice: Option<u32>,
    /// Mark `(view, position)` produced by the completed recovery round, held
    /// across any later view changes until the anchoring superblock write
    /// persists it (never cleared by `clear_view_state`).
    pending_mark: Option<HealingMark>,
    /// Whether the next superblock write must include the encoded group area.
    area_dirty: bool,
    /// Whether `record` is a whole record safe to send in `Body::Epoch` notices.
    has_whole_record: bool,
    /// Monotonic flag: whether the store durably holds at least one group area
    /// (`durable_record`, `durable_role`). Unlike `has_whole_record`, never
    /// cleared back to `false` during R10 or cross-epoch snapshot install.
    has_durable_area: bool,
    /// Whether `record` came only from the formation configuration hint beside
    /// no whole superblock copy (`stint` fixed at `0`, never taken from a notice).
    hint_only: bool,
    /// Whether this replica is stopped idle without writing or sending (e.g.,
    /// single member with no whole copy, or formation hint rejected by notice).
    idle: bool,
    /// Human-readable reason when idle or waiting on a recovery round in a new
    /// epoch after a mark check fails.
    wait_reason: Option<&'static str>,
    members: Members,
    /// Position of this replica's node in `members`, if it is a member.
    me_pos: Option<usize>,
    /// Active cross-epoch read-only fetch under a higher-epoch notice.
    crossing: Option<Crossing>,
    /// Active strict two-phase R4 adoption (`Truncate` first, then `SuperblockWithArea`).
    adopting: Option<Adopting>,
    /// Last time a real `PrepareOk` arrived from each member in this view
    /// (`None` until heard; unlike `heard`, never seeded at view start).
    peer_heard: Vec<Option<Nanos>>,
    /// Oldest log position this replica could still need to replay from its
    /// own retained checkpoints, reported to the primary in `PrepareOk`.
    local_replay_floor: Lsn,
    /// Highest replay low-water mark reported by each voting member to this
    /// primary in the current view (`0` until the member reports to this
    /// primary).
    peer_low_water: Vec<u64>,
    /// Highest replay low-water mark reported by active incoming learners to
    /// this primary in the current view, keyed by learner node number.
    learner_low_water: BTreeMap<u16, u64>,
    /// Last aggregated group replay low-water mark received from the current
    /// view's primary via [`Body::LowWater`] (`0` until reported in this view).
    leader_low_water: u64,
    /// Last aggregated group replay low-water mark broadcast by this primary in
    /// the current view via [`Body::LowWater`].
    sent_low_water: u64,
    /// Whether an erasure driver on this partition currently tracks scheduled
    /// cryptographic erasures and wants [`Body::LowWater`] broadcasts.
    want_low_water: bool,
    /// Total ordinary batches appended as primary (for learner catch-up rate).
    batches_appended: u64,
    /// In-memory registered membership change prior to entry append.
    pending_change: Option<PendingChange>,
    /// Strictly monotonic non-zero nonce generator for blob-wholeness checks.
    next_blob_nonce: u64,
    /// Open marked membership entry above `commit` driven by the primary.
    open_entry: Option<OpenEntry>,
    /// Position of an inherited open marked entry currently being read from disk.
    loading_open_entry: Option<u64>,
    /// Minimum heartbeat round required from an inherited entry's incoming
    /// learner when a non-member `Recovery` arrived before `open_entry` loaded.
    loading_learner_recovered: u64,
    /// Whether `Output::Proposed { members: Some(..) }` is currently active.
    proposed_emitted: bool,
    /// `(old_epoch, old_view)` when a primary stayed primary continuously across
    /// an epoch adoption without leaving normal status or truncating batches.
    continued_from: Option<(u32, u64)>,
    /// Latest monotonic clock value observed from the caller.
    last_now: Nanos,
    /// For a [`MemberRole::Learner`], whether each validated marked batch
    /// position `first` currently in the log names `(self.node, self.stint)`.
    /// Absent entries fail closed in [`Replica::can_drop_partition`].
    learner_named_marks: BTreeMap<u64, bool>,
    rng: Rng,
    status: Status,
    view: u64,
    log_view: u64,
    /// Whether the replica can vouch for its log view. One that started
    /// without a superblock it trusts cannot: its log may hold batches it
    /// acknowledged in a view it no longer knows, and offered under a log
    /// view lower than that one, the log could lose them to a shorter one
    /// in a view change. Until it is a backup that has brought its log into
    /// line with its primary's and taken the view as its log view, it takes
    /// no part in view changes, recovers again when it loses its primary,
    /// and writes only superblocks marked as recovering, which say where its
    /// log starts and nothing more, so that a restart finds it unanchored
    /// still (D311, D369).
    anchored: bool,
    /// The superblock last given to the store, and the last it wrote.
    sb: SuperblockState,
    sb_durable: SuperblockState,
    ops: VecDeque<(u64, Pending)>,
    next_seq: u64,
    done_seq: u64,
    /// Appends, replaces and truncations given to the store and not yet
    /// reported.
    writes: usize,
    log: Log,
    commit: u64,
    /// Volatile replicated-memory commit point (`>= commit`). Never written to
    /// the superblock and never moves backward within an incarnation.
    commit_mem: u64,
    /// How far the log may be read from the store (D339).
    readable: u64,
    /// How far the store is known to hold the log: the end of the longest
    /// run of batches from the start of the log that are whole, whose chain
    /// hash is known, and whose last write the store has answered. A backup
    /// acknowledges no further, and a primary counts its own copy no
    /// further, wherever the commit point stands.
    held: u64,
    /// The last store operation given when the log's start last moved: once
    /// the store has answered it, no write of a batch at or below the start
    /// is still in its hands, and the held point may stand there.
    base_after: u64,
    // As primary.
    acks: Vec<u64>,
    /// Per-voting-member highest memory head acknowledged in the current view
    /// (always at least `acks[j]`). Learners are excluded by construction.
    acks_mem: Vec<u64>,
    /// For each backup heard recovering in this view, the heartbeat round
    /// after the one this replica had reached then: an acknowledgement that
    /// carries an earlier round was sent before the backup started again,
    /// and counts for nothing. 0 for one not heard recovering.
    recovered: Vec<u64>,
    rounds: Vec<u64>,
    round: u64,
    reads: VecDeque<ReadWait>,
    /// Until when, by this replica's clock, each backup's lease lasts:
    /// the time the round it answered was sent, plus what it promised, at
    /// most `lease_duration`, less `max_clock_drift` (D381).
    leases: Vec<Nanos>,
    /// When the last acknowledgement of each backup in this view arrived,
    /// or when the view started.
    heard: Vec<Nanos>,
    /// Heartbeat rounds of this view and when they were sent, oldest first,
    /// one every `lease_duration / SENT_GRAIN` at most.
    sent: VecDeque<(u64, Nanos)>,
    next_heartbeat: Nanos,
    /// Since when a faulty batch above the commit point has stood with the
    /// commit point not moving (D322).
    blocked_since: Option<Nanos>,
    // As backup.
    /// Until when, by this replica's clock, it has promised in this run to
    /// take no part in a view change (D381). The primary of its view frees
    /// it by leaving that view (D383).
    promised_until: Nanos,
    /// Until when it keeps the promises it may have made before it last
    /// stopped, to primaries it may not know of: a start promises anew, and
    /// nothing frees it of that (D382).
    kept_until: Nanos,
    primary_commit: u64,
    /// Highest `commit_mem` heard from the primary of the current view.
    primary_commit_mem: u64,
    /// Highest position in the current view for which an early memory
    /// acknowledgement was requested (as primary or as backup).
    wanted_mem: u64,
    /// Least positive `want` quorum received in the current view for unsynced
    /// wanted batches, or `0` when none is pending.
    wanted_q: u8,
    /// No later than the head of the log its view started with, as far as
    /// it knows: the head a primary started its view with, and for a
    /// backup the least head the primary of its view has shown it, which
    /// the start of the view gives exactly. Every batch any view before
    /// this one committed is at or before it. `u64::MAX` until known.
    view_head: u64,
    seen_round: u64,
    sent_ack: u64,
    /// Highest `memory` head sent in a `PrepareOk` during the current view.
    sent_mem_ack: u64,
    echo: bool,
    /// When it last heard from the primary of its view, or, in a view
    /// change, when it took the view up.
    last_heard: Nanos,
    patience: Nanos,
    /// The pre-vote under way, while a wait has run out.
    asking: Option<Asking>,
    sync: Option<Sync>,
    probe: Option<Probe>,
    early: BTreeMap<u64, (MarkedHeader, Bytes, u8)>,
    /// Enqueue timestamps `(first, last, at, seq)` for batches appended or
    /// replaced while [`MemoryAcks::On`] is configured, ordered by `first`
    /// and pruned once `last <= min(held, commit)`.
    queued_at: VecDeque<(u64, u64, Nanos, u64)>,
    /// Peer nodes whose negotiated link version is below 2. While non-empty,
    /// memory acknowledgements behave as [`MemoryAcks::Off`].
    v1_peers: BTreeSet<u16>,
    /// Deduplication token `(target, held, age_capped)` for
    /// `Counters::memory_fallback_bound`.
    bound_noted: Option<(u64, u64, bool)>,
    /// Deduplication token `(target, held)` for
    /// `Counters::memory_fallback_not_exposed`.
    not_exposed_noted: Option<(u64, u64)>,
    /// Target `exposed` bit carried by subsequent anchored superblock writes.
    desired_exposed: bool,
    /// Target `q_rec` carried by subsequent anchored superblock writes (`0`
    /// iff `!desired_exposed`).
    desired_q_rec: u8,
    /// Highest batch position acknowledged from memory (or counted from memory
    /// as primary) since `exposed` was last durably clear.
    max_sent_mem_ack: u64,
    /// Monotonic time of the last memory acknowledgement sent (or exposure
    /// becoming durable), used to gate clearing after `memory_clean_after`.
    last_mem_ack_at: Option<Nanos>,
    /// Voted view present on the superblock at startup (or highest recovered
    /// view on a distrusting start); a `StartView` clears `lost_memory` only
    /// when its view is strictly greater.
    start_voted_view: u64,
    /// Whether this replica may have lost un-synced memory-acknowledged state
    /// at start and therefore does not count toward `k` in view changes until
    /// `held >= g && matched >= g`.
    lost_memory: bool,
    /// Nonce of this start's `Recovery` announcement while `lost_memory` is
    /// set.
    lost_nonce: u64,
    /// Last monotonic time `Recovery { nonce: lost_nonce }` was sent outside
    /// `Status::Recovering`.
    lost_recovery_sent: Nanos,
    /// `(view, goal_head)` learned from rule (a), (b), or (c) that must be
    /// matched and durably held to clear `lost_memory`.
    lost_goal: Option<(u64, u64)>,
    /// Set by [`Replica::begin_shutdown`]: stops memory acknowledgements and
    /// clears `exposed` once all queued writes finish (if `!lost_memory`).
    shutting_down: bool,
    /// Whether `choose` already counted waiting on the k-rule in this view.
    k_wait_noted: bool,
    /// Volatile operator waiver set by [`Replica::accept_loss`]; cleared on
    /// restart and on the next entry into [`Status::Normal`].
    accept_loss: bool,
    /// Monotonic time when this replica last left [`Status::Normal`] (or
    /// started outside it), used to gate [`Replica::accept_loss`] on
    /// `4 * election_timeout`.
    left_normal_at: Option<Nanos>,
    /// Incarnation entries currently held in `self.log` strictly above
    /// `self.log.base()`, keyed by their batch position (`H_i + 1`).
    log_incarnations: BTreeMap<u64, IncarnationBody>,
    /// Positions of incarnation entries taken into `self.log` since the last
    /// log-view superblock write (or since startup scan). Non-empty causes the
    /// next log-view write to clear `exposed` and `q_rec` in the same pair.
    incarnations_taken_since_log_view: BTreeSet<u64>,
    /// Last incarnation pair persisted (or queued) with a log-view superblock
    /// write.
    sb_incarnation: u32,
    sb_incarnation_at: u64,
    /// Whether `(sb_incarnation, sb_incarnation_at)` is guaranteed to match the
    /// current log prefix (true after an anchored boot with no subsequent
    /// truncation/rebase or after persisting from a fully resolved log; cleared
    /// on any truncation, non-following snapshot rebase, or unanchoring).
    sb_incarnation_trusted: bool,
    /// Copy of the snapshot boundary list most recently handed to
    /// [`Replica::note_time`], retained so snapshot installs can derive the
    /// base incarnation cleanly.
    noted_list: Vec<(u32, Lsn, u64)>,
    /// Pending incarnation cross-check from `StartView` or `RecoveryResponse`:
    /// `(view, head, incarnation, incarnation_at)`.
    view_inc_check: Option<(u64, u64, u32, u64)>,
    /// Incarnation `(incarnation, decided_at_ms)` named by the current view's
    /// `StartView` or `RecoveryResponse` over a v2 link (`None` when following
    /// via heartbeat or `Prepare` without having seen either message).
    followed_view_incarnation: Option<(u32, u64)>,
    /// Unnoted divergent snapshot install `(base, prev_at_base, prev_head)`
    /// waiting for [`Replica::note_time`] to determine whether the snapshot
    /// crossed an incarnation boundary (missed `StartView` path).
    pending_install_inc_check: Option<PendingInstallIncCheck>,
    /// Structured history of incarnation changes decided by this replica as
    /// view-change collector.
    incarnation_changes: Vec<IncarnationChange>,
    // In a view change.
    /// It started, in a group of more than one, from a superblock that
    /// says it voted in the last view, whose primary it is: it may have led
    /// that view already, and the view cannot be handed on, so it never
    /// leads it (DX15128).
    barred: bool,
    deadline: Nanos,
    svc: u32,
    svc_sent: Option<Nanos>,
    dvc_sent: Option<(Nanos, Dvc)>,
    dvcs: Vec<Option<Dvc>>,
    install: Option<Install>,
    // Recovering.
    nonce: u64,
    answers: Vec<Option<RecoveryAnswer>>,
    recovery_sent: Nanos,
    /// Active two-member recovery copy (only populated when `members.len() == 2`).
    pair_recovery: Option<PairRecovery>,
    // Fetching, repairing, serving and reading back.
    fetch: BTreeMap<u64, Fetch>,
    arrived: BTreeMap<u64, Bytes>,
    /// Verified repair frames for later parts of a split or cut run, held
    /// until the preceding part has been given to the store.
    repairs: BTreeMap<u64, (MarkedHeader, Bytes)>,
    serving: usize,
    /// In-flight disk reads currently serving non-member peers, at most one per node.
    non_member_serving: BTreeMap<u16, usize>,
    /// Last time a membership notice was sent to each peer node (at most once per heartbeat).
    last_notice_sent: BTreeMap<u16, Nanos>,
    /// Last time a higher-epoch probe was sent to each peer node (at most once per heartbeat).
    last_notice_asked: BTreeMap<u16, Nanos>,
    cache: BTreeMap<u64, (u64, Bytes)>,
    cache_order: VecDeque<u64>,
    next_scrub: Nanos,
    scrub_after: u64,
    /// The batch read back because a reader of the store found it damaged.
    checking: Option<u64>,
    // Releasing the log and snapshots.
    /// The newest durable snapshot of the replica's standby that it knows
    /// of: its position, 0 for none.
    snapshot: u64,
    /// A release given to the store and not yet reported.
    releasing: bool,
    /// For each peer, what the log is kept for while it catches up from
    /// this replica: the log is not released past a live slot's `need`, so
    /// that the peer finds here the batches it has yet to fetch, the ones
    /// after a snapshot it is sent included.
    slots: Vec<Slot>,
    /// For each peer, the snapshot last read for it and that snapshot's
    /// length, which the first chunk read tells: a request at that length
    /// asks for nothing more, as a peer that installs it asks.
    snap_sent: Vec<Option<(u64, u64)>>,
    /// The snapshot being received.
    transfer: Option<Transfer>,
    /// Active graceful leadership transfer draining writes toward a target.
    leadership_transfer: Option<LeadershipTransfer>,
    /// Set by [`Replica::need_snapshot`] or [`Replica::need_snapshot_at`] when
    /// a replacement peer snapshot is required; cleared once a peer snapshot
    /// covering `max(log.base(), snapshot_needed_at)` installs or a local
    /// snapshot at or past that position is saved.
    snapshot_needed: bool,
    /// Minimum snapshot LSN required by [`Replica::need_snapshot_at`] (for
    /// example, to jump past a cryptographically erased position `q` without
    /// replaying across it); `Lsn::ZERO` when only `self.log.base()` is needed.
    snapshot_needed_at: Lsn,
    /// Round-robin peer cursor used by local snapshot repair retries.
    snap_repair_peer: usize,
    /// Earliest monotonic time the next local snapshot repair attempt may start
    /// after a peer fails to supply a usable snapshot.
    snap_repair_wait_until: Nanos,
    /// Batches kept on disk past `log.head()` on an unanchored replica until
    /// judged against the primary's headers.
    past: BTreeMap<u64, PastEntry>,
    /// In-memory record of the distrusted non-recovering superblock replaced
    /// at start, cleared once anchored.
    recorded: Option<Recorded>,
    /// Wall-clock milliseconds since the Unix epoch supplied by the driver.
    wall_ms: u64,
    /// Position and partition record clock (`Core.at`) noted from the newest
    /// durable snapshot at open, save, or install.
    noted: Option<(Lsn, Timestamp)>,
    /// Incarnation and decision time (wall-clock milliseconds) of the log's
    /// base, derived from the snapshot list passed to [`Replica::note_time`].
    base_incarnation: (u32, u64),
    /// Two-phase rolling upgrade state tracking peer wire capabilities and
    /// superblock wire version activation.
    rolling_upgrade: RollingUpgradeState,
    /// Pending `SuperblockWireVersions` attached to the most recently emitted
    /// `DiskOp::Superblock` / `DiskOp::SuperblockWithArea`, consumed by the
    /// storage driver via [`Replica::take_staged_wire_versions`].
    staged_wire_versions: Option<SuperblockWireVersions>,
    /// Committed cluster-wide monotonic epoch-gated read-only write fence.
    read_only_fence: ReadOnlyFence,
    /// Uncommitted `(fenced, epoch)` transitions present in this replica's log
    /// strictly above `self.commit`, keyed by LSN.
    pending_fences: BTreeMap<u64, (bool, u64)>,
    /// Whether the runtime watchdog currently marks this replica's log device
    /// stalled past `stall_after`.
    disk_stalled: bool,
    /// Whether a superblock write was deferred while `disk_stalled` or `!room()`.
    sb_deferred: bool,
    /// Whether snapshot read, write, and install operations bypass the log
    /// disk FIFO and are emitted through [`Replica::take_snap_ops`].
    streaming_snapshots: bool,
    /// Next request identifier assigned to a streaming [`SnapOp`].
    next_snap_req_id: u64,
    /// Buffered non-FIFO streaming snapshot operations awaiting [`Replica::take_snap_ops`].
    snap_ops: Vec<SnapOp>,
    /// Outstanding streaming snapshot reads awaiting [`SnapDone::Read`].
    snap_reads: BTreeMap<u64, PendingSnapRead>,
    /// Optional `(lsn, next_offset)` resume hint seeded from durable staging state.
    resumed_transfer_hint: Option<(u64, u64)>,
    record_events: bool,
    events: Vec<ReplicaEvent>,
    counters: Counters,
}

impl Replica {
    /// Starts a replica from what its store found. `now` is mixed into the
    /// seed, so that each start draws other recovery nonces.
    ///
    /// With a superblock it trusts, the replica takes the view it last
    /// voted in and waits to hear from that view's primary; if it was that
    /// primary, it starts a view change instead (D313). Without one, or
    /// with one marked as recovering, it recovers first (D311). So does one
    /// whose log shows that its disk lost writes it reported durable, or put
    /// them in another place: batches that do not follow each other, or a
    /// log that does not reach the commit point its superblock records with
    /// the chain hash recorded there. It may have acknowledged what it lost,
    /// and cannot vouch for its log. A group of one has no peer to
    /// recover from, and does not start then.
    pub fn new(
        config: Config,
        boot: Boot,
        now: Nanos,
        out: &mut Vec<Output>,
    ) -> Result<Replica, BootError> {
        Self::new_with_incarnations(config, boot, &[], now, out)
    }

    /// Like [`Replica::new`], also passing the parsed bodies of any batches in
    /// `boot.batches` whose WAL header carries [`crate::BATCH_FLAG_INCARNATION`].
    ///
    /// Drivers call this at open after scanning the log above the base. A
    /// batch listed here must match an existing entry of `boot.batches` with
    /// `marked == false` (a batch cannot carry both group and incarnation
    /// marks), `header.is_some()`, and `header.count == 1`. Intact entries
    /// whose body failed validation (`body == None`), disagree with their
    /// position or parent chain hash, or break dense `+1` incarnation
    /// numbering are treated as damaged logs (distrusted when peers exist,
    /// refused for a sole member).
    ///
    /// Beside a trusted superblock, any trailing incarnation entry strictly
    /// above `commit_lsn` whose batch view exceeds `superblock.view` (cut
    /// before the log-view superblock write completed) is truncated before the
    /// replica offers a `DoViewChange`.
    pub fn new_with_incarnations(
        config: Config,
        boot: Boot,
        incarnation_entries: &[FoundIncarnation],
        now: Nanos,
        out: &mut Vec<Output>,
    ) -> Result<Replica, BootError> {
        let has_durable_area = boot.area.is_some();
        let (record, stint, member_role, mark, area_dirty) = match boot.area.as_deref() {
            Some(bytes) => {
                config.check_common().map_err(BootError)?;
                let area = GroupArea::decode(bytes).map_err(BootError)?;
                if area.node != config.replica {
                    return Err(BootError("the superblock group area is for another node"));
                }
                (area.record, area.stint, area.role, area.mark, false)
            }
            None => {
                config.check().map_err(BootError)?;
                let members = config.formation_members().map_err(BootError)?;
                let untrusted = boot.superblock.is_none();
                let initial_mark = if untrusted {
                    AreaMark::Healing
                } else {
                    AreaMark::None
                };
                (
                    GroupRecord::formation(members),
                    0,
                    MemberRole::Member,
                    initial_mark,
                    untrusted,
                )
            }
        };
        let members = record.members.clone();
        let me_pos = match member_role {
            MemberRole::Member => {
                if !(has_durable_area && record.epoch > 0) {
                    if config.memory_acks.is_on() && members.len() < 2 {
                        return Err(BootError(
                            "memory acknowledgements require at least two voting members",
                        ));
                    }
                    if let Some(rq) = config.restart_quorum
                        && (rq < members.quorum() || rq > members.len())
                    {
                        return Err(BootError(
                            "restart_quorum must be between a majority and the group size",
                        ));
                    }
                }
                let pos = members.position_of(config.replica, stint);
                if pos.is_none() {
                    return Err(BootError("this node and stint are not in the member list"));
                }
                pos
            }
            MemberRole::Learner | MemberRole::Retired => {
                if members.position_of(config.replica, stint).is_some() {
                    return Err(BootError(
                        "a learner or retired node cannot appear in the member list with its stint",
                    ));
                }
                None
            }
        };
        let notice_bytes = record.to_bytes();
        if !boot.repairs {
            return Err(BootError("the store cannot repair a log in the middle"));
        }
        if boot.batches.first().is_some_and(|b| b.first == 0)
            || boot.batches.windows(2).any(|w| w[0].first >= w[1].first)
        {
            return Err(BootError("the log's batches do not follow each other"));
        }
        if boot.batches.iter().any(|b| b.header.is_none() && b.intact) {
            return Err(BootError("an intact batch has no header"));
        }
        if boot.batches.iter().any(|b| b.marked && b.header.is_none()) {
            return Err(BootError("a marked batch has no header"));
        }
        if boot
            .batches
            .iter()
            .any(|b| b.marked && b.header.is_some_and(|h| h.count != 1))
        {
            return Err(BootError("a marked batch must hold one record"));
        }
        let mut inc_map: BTreeMap<u64, Option<IncarnationBody>> = BTreeMap::new();
        for entry in incarnation_entries {
            if inc_map.insert(entry.first, entry.body).is_some() {
                return Err(BootError("duplicate incarnation entry in boot"));
            }
            let Ok(idx) = boot.batches.binary_search_by_key(&entry.first, |b| b.first) else {
                return Err(BootError("incarnation entry does not match a log batch"));
            };
            let b = &boot.batches[idx];
            if b.marked {
                return Err(BootError(
                    "a batch cannot carry both group and incarnation marks",
                ));
            }
            let Some(h) = b.header else {
                return Err(BootError("an incarnation batch has no header"));
            };
            if h.count != 1 {
                return Err(BootError("an incarnation batch must hold one record"));
            }
        }
        let n = members.len();
        // Beside a superblock it cannot trust, a log whose release a crash
        // cut short starts where what it kept of its files follows on; one
        // marked as recovering still says where the log starts (D369).
        let (skip, base, base_hash) = match boot.superblock {
            Some(sb) => (0, sb.base.0, Some(sb.base_chain_hash)),
            None => anchor(&boot.batches, &inc_map),
        };
        let found = &boot.batches[skip..];
        // Beside a superblock, the log is what follows on from where it
        // starts, up to the first batch that a crash cannot have left there.
        let (kept, mut broken) = match boot.superblock {
            Some(_) => whole(found, base, base_hash, &inc_map),
            None => (found.len(), None),
        };
        // Identify any trailing uncommitted incarnation entry written in a view
        // above the trusted superblock's recorded log view so it is excluded
        // from damage checks before the start truncates it.
        let c12_cut_idx = match boot.superblock {
            Some(sb) if !sb.recovering && broken.is_none() => (0..kept).find(|&idx| {
                let b = &found[idx];
                b.first > sb.commit_lsn.0
                    && b.first > record.q
                    && inc_map.contains_key(&b.first)
                    && b.header.is_some_and(|h| h.view > sb.view)
                    && found[idx..kept]
                        .iter()
                        .all(|nb| !nb.marked && nb.header.is_none_or(|nh| nh.view > sb.view))
            }),
            _ => None,
        };
        let check_end = c12_cut_idx.unwrap_or(kept);
        let mut init_incarnations: BTreeMap<u64, IncarnationBody> = BTreeMap::new();
        let mut prev_inc: Option<u32> = (base == 0).then_some(0);
        for b in &found[..check_end] {
            if b.header.is_none() {
                // A headerless batch may have been an incarnation entry; suspend
                // dense `+1` comparison until a known intact entry resets it.
                prev_inc = None;
                continue;
            }
            let Some(&maybe_body) = inc_map.get(&b.first) else {
                continue;
            };
            let Some(h) = b.header else {
                broken = broken.or(Some("an incarnation batch has no header"));
                break;
            };
            let Some(body) = maybe_body else {
                if !b.intact {
                    // Faulty incarnation batch whose body is not yet intact:
                    // keep anchored and wait for repair instead of distrusting.
                    prev_inc = None;
                    continue;
                }
                broken = broken.or(Some("an incarnation batch in the log is malformed"));
                break;
            };
            if body.incarnation == 0
                || body.boundary.0 != b.first - 1
                || body.hash != h.parent
                || prev_inc.is_some_and(|p| p.checked_add(1) != Some(body.incarnation))
            {
                broken = broken.or(Some("an incarnation batch in the log failed validation"));
                break;
            }
            prev_inc = Some(body.incarnation);
            if b.intact {
                init_incarnations.insert(b.first, body);
            }
        }
        // A batch found without its header counts as the most a batch may
        // be: the bytes a hold keeps for a peer are never under-counted.
        let headerless = config.max_batch_bytes as u64;
        let (log, open_end) = load(&found[..kept], base, base_hash, headerless, &inc_map)?;
        let sb_untrusted = boot.superblock.is_none();
        let hint_only = sb_untrusted && !has_durable_area;
        let mut init_fence = match boot.superblock {
            Some(sb) => ReadOnlyFence::from_persisted(
                sb.read_only_fence.current_epoch,
                sb.read_only_fence.fenced,
            ),
            None => ReadOnlyFence::new(),
        };
        let _ = init_fence.advance_epoch(u64::from(record.epoch));
        let blank = SuperblockState {
            cluster_id: config.cluster_id,
            partition: config.partition,
            recovering: sb_untrusted,
            read_only_fence: SuperblockReadOnlyFence::new(
                init_fence.current_epoch(),
                init_fence.is_fenced(),
            ),
            ..SuperblockState::default()
        };
        let durable_record = record.clone();
        let durable_notice_bytes = notice_bytes.clone();
        let default_released_wv =
            SuperblockWireVersions::new(Versions::RELEASED.lowest(), Versions::RELEASED.highest())
                .unwrap_or(SuperblockWireVersions::DEFAULT);
        let rolling_upgrade = RollingUpgradeState::new(
            config.replica,
            Versions::KNOWN.highest(),
            default_released_wv,
            members.iter().map(|m| m.node),
        )
        .expect("released wire versions fit KNOWN");
        let mut r = Replica {
            record,
            durable_record,
            notice_bytes,
            durable_notice_bytes,
            stint,
            member_role,
            durable_role: member_role,
            mark,
            verifying_notice: None,
            pending_mark: None,
            area_dirty,
            has_whole_record: !hint_only,
            has_durable_area: !hint_only,
            hint_only,
            idle: false,
            wait_reason: None,
            members,
            me_pos,
            crossing: None,
            adopting: None,
            peer_heard: vec![None; n],
            local_replay_floor: Lsn::ZERO,
            peer_low_water: vec![0; n],
            learner_low_water: BTreeMap::new(),
            leader_low_water: 0,
            sent_low_water: 0,
            want_low_water: false,
            batches_appended: 0,
            pending_change: None,
            next_blob_nonce: 1,
            open_entry: None,
            loading_open_entry: None,
            loading_learner_recovered: 0,
            proposed_emitted: false,
            continued_from: None,
            last_now: now,
            learner_named_marks: BTreeMap::new(),
            rng: Rng::new(config.seed ^ now.wrapping_mul(0x9e37_79b9_7f4a_7c15)),
            status: Status::ViewChange,
            view: 0,
            log_view: 0,
            anchored: true,
            sb: blank,
            sb_durable: blank,
            ops: VecDeque::new(),
            next_seq: 1,
            done_seq: 0,
            writes: 0,
            log,
            commit: base,
            commit_mem: base,
            readable: base,
            held: base,
            base_after: 0,
            acks: vec![0; n],
            acks_mem: vec![0; n],
            recovered: vec![0; n],
            rounds: vec![0; n],
            round: 0,
            reads: VecDeque::new(),
            leases: vec![0; n],
            heard: vec![now; n],
            sent: VecDeque::new(),
            next_heartbeat: now,
            blocked_since: None,
            promised_until: 0,
            kept_until: 0,
            primary_commit: 0,
            primary_commit_mem: 0,
            wanted_mem: 0,
            wanted_q: 0,
            view_head: u64::MAX,
            seen_round: 0,
            sent_ack: 0,
            sent_mem_ack: 0,
            echo: false,
            last_heard: now,
            patience: config.election_timeout,
            asking: None,
            sync: None,
            probe: None,
            early: BTreeMap::new(),
            queued_at: VecDeque::new(),
            v1_peers: BTreeSet::new(),
            bound_noted: None,
            not_exposed_noted: None,
            desired_exposed: false,
            desired_q_rec: 0,
            max_sent_mem_ack: 0,
            last_mem_ack_at: None,
            start_voted_view: 0,
            lost_memory: false,
            lost_nonce: 0,
            lost_recovery_sent: now,
            lost_goal: None,
            shutting_down: false,
            k_wait_noted: false,
            accept_loss: false,
            left_normal_at: Some(now),
            log_incarnations: init_incarnations,
            incarnations_taken_since_log_view: BTreeSet::new(),
            sb_incarnation: 0,
            sb_incarnation_at: 0,
            sb_incarnation_trusted: false,
            noted_list: Vec::new(),
            view_inc_check: None,
            followed_view_incarnation: None,
            pending_install_inc_check: None,
            incarnation_changes: Vec::new(),
            barred: false,
            deadline: now,
            svc: 0,
            svc_sent: None,
            dvc_sent: None,
            dvcs: vec![None; n],
            install: None,
            nonce: 0,
            answers: vec![None; n],
            recovery_sent: now,
            pair_recovery: None,
            fetch: BTreeMap::new(),
            arrived: BTreeMap::new(),
            repairs: BTreeMap::new(),
            serving: 0,
            non_member_serving: BTreeMap::new(),
            last_notice_sent: BTreeMap::new(),
            last_notice_asked: BTreeMap::new(),
            cache: BTreeMap::new(),
            cache_order: VecDeque::new(),
            next_scrub: now + config.scrub_interval,
            scrub_after: 0,
            checking: None,
            snapshot: 0,
            releasing: false,
            slots: vec![Slot::Empty; n],
            snap_sent: vec![None; n],
            transfer: None,
            leadership_transfer: None,
            snapshot_needed: false,
            snapshot_needed_at: Lsn::ZERO,
            snap_repair_peer: 0,
            snap_repair_wait_until: 0,
            past: BTreeMap::new(),
            recorded: None,
            wall_ms: 0,
            noted: None,
            base_incarnation: (0, 0),
            rolling_upgrade,
            staged_wire_versions: None,
            read_only_fence: init_fence,
            pending_fences: BTreeMap::new(),
            disk_stalled: false,
            sb_deferred: false,
            streaming_snapshots: false,
            next_snap_req_id: 1,
            snap_ops: Vec::new(),
            snap_reads: BTreeMap::new(),
            resumed_transfer_hint: None,
            record_events: false,
            events: Vec::new(),
            counters: Counters::default(),
            cfg: config,
        };
        if let Some(sb) = boot.superblock {
            if sb.cluster_id != r.cfg.cluster_id || sb.partition != r.cfg.partition {
                return Err(BootError(
                    "the superblock is for another cluster or partition",
                ));
            }
            if sb.exposed != (sb.q_rec != 0) {
                return Err(BootError(
                    "the superblock's exposed bit and recorded quorum disagree",
                ));
            }
            if sb.incarnation == 0 && sb.incarnation_at != 0 {
                return Err(BootError(
                    "the superblock sets incarnation_at with incarnation 0",
                ));
            }
        }
        let trusted = match boot.superblock {
            Some(sb) if !sb.recovering => {
                if sb.exposed
                    && r.member_role == MemberRole::Member
                    && (r.members.len() < 2
                        || usize::from(sb.q_rec) < r.members.quorum()
                        || usize::from(sb.q_rec) > r.members.len())
                {
                    return Err(BootError(
                        "the superblock's recorded memory quorum is outside the group bounds",
                    ));
                }
                if sb.view < r.record.first_view || sb.voted_view < r.record.first_view {
                    return Err(BootError(
                        "the superblock's view is before its epoch's first view",
                    ));
                }
                if sb.view > sb.voted_view {
                    return Err(BootError("the superblock's log view is after its view"));
                }
                if sb.voted_view > LAST_VIEW {
                    return Err(BootError(
                        "the superblock's view is one no replica can be in",
                    ));
                }
                let c = sb.commit_lsn.0;
                if c < base {
                    return Err(BootError(
                        "the superblock's commit point is before its log's start",
                    ));
                }
                if r.log.first_marked_after(r.record.q).is_some_and(|q| c >= q) {
                    return Err(BootError(
                        "the superblock's commit point passes an unadopted entry",
                    ));
                }
                if c == base && Some(sb.commit_chain_hash) != base_hash {
                    return Err(BootError(
                        "the chain hash at the commit point is not the superblock's",
                    ));
                }
                let reached = match broken {
                    Some(damage) => Err(damage),
                    None if r.member_role == MemberRole::Member
                        && found[..check_end]
                            .iter()
                            .filter(|b| b.first > r.record.q)
                            .any(|b| b.header.is_some_and(|h| h.view > sb.voted_view)) =>
                    {
                        Err("the log holds a batch from a view after the superblock's voted view")
                    }
                    None => r.reach(c, sb.commit_chain_hash, open_end),
                };
                match reached {
                    Ok(()) => Some(sb),
                    Err(damage) if !r.has_peers() => return Err(BootError(damage)),
                    Err(_) => None,
                }
            }
            // A sole member has no peer to recover from beside a
            // superblock marked as recovering either.
            _ => match broken {
                Some(damage) if !r.has_peers() => return Err(BootError(damage)),
                _ => None,
            },
        };
        match trusted {
            Some(sb) => {
                let c = sb.commit_lsn.0;
                r.view = sb.voted_view;
                r.log_view = sb.view;
                r.commit = c;
                r.commit_mem = c;
                r.sb = sb;
                r.sb_durable = sb;
                r.sb_incarnation = sb.incarnation;
                r.sb_incarnation_at = sb.incarnation_at;
                r.sb_incarnation_trusted = true;
                r.start_voted_view = sb.voted_view;
                r.desired_exposed = sb.exposed;
                r.desired_q_rec = sb.q_rec;
                if let Some(cut_idx) = c12_cut_idx {
                    let after = found[cut_idx].first - 1;
                    let removed = r.log.truncate_after(after);
                    r.truncate_incarnations(after);
                    r.held = r.held.min(r.log.head());
                    r.counters.truncated += removed as u64;
                    r.issue(DiskOp::Truncate { after }, Pending::Truncate, out);
                }
                if sb.exposed {
                    r.last_mem_ack_at = Some(now);
                    if r.member_role == MemberRole::Member {
                        r.lost_memory = true;
                        r.lost_nonce = r.rng.next_u64();
                        r.lost_recovery_sent = now;
                    }
                }
                // It may have followed a later view than its superblock
                // says, and promised that view's primary, before it stopped.
                r.promise_at_start(now);
                // As the primary of the view it voted in it made no promise in
                // that view: what it may have promised is to help no view
                // after a later one form, and the next view cannot form once
                // a later one has (D382). So it hands the view on at once,
                // unless that view is the last there is. Then it may have led
                // that view with a log some backup holds past what its own
                // log kept, and leading it again would start one view with
                // two logs: it stays in the view and never leads it
                // (DX15128). A group of one has no other log.
                out.push(Output::Members {
                    epoch: r.record.epoch,
                    role: r.member_role,
                    record: r.notice_bytes.clone(),
                });
                if r.member_role == MemberRole::Learner {
                    r.anchored = false;
                    r.become_backup(now, out);
                } else if r.member_role == MemberRole::Retired {
                    r.anchored = false;
                    r.status = Status::Normal;
                    r.left_normal_at = None;
                    r.accept_loss = false;
                    out.push(Output::Retired {
                        epoch: r.record.epoch,
                        record: r.notice_bytes.clone(),
                    });
                    out.push(Output::Role {
                        epoch: r.record.epoch,
                        view: r.view,
                        role: Role::Backup,
                    });
                } else {
                    let led = r.primary_of(r.view) == r.cfg.replica;
                    if !(led && r.raise(now, out)) {
                        r.barred = led && r.members.len() > 1;
                        r.deadline = now + r.spread();
                        out.push(Output::Role {
                            epoch: r.record.epoch,
                            view: r.view,
                            role: Role::ViewChange,
                        });
                    }
                }
            }
            None => {
                for b in &found[check_end..kept] {
                    if !inc_map.contains_key(&b.first) {
                        continue;
                    }
                    let valid = inc_map.get(&b.first).copied().flatten().filter(|ib| {
                        b.intact
                            && b.header.is_some_and(|h| {
                                h.first.0 == b.first
                                    && h.count == 1
                                    && ib.incarnation > 0
                                    && ib.boundary.0 == b.first - 1
                                    && ib.hash == h.parent
                            })
                    });
                    if let Some(body) = valid {
                        r.log_incarnations.insert(b.first, body);
                    } else if let Some(idx) = r.log.index_starting(b.first) {
                        r.log.mark_faulty(idx);
                    }
                }
                r.anchored = false;
                r.desired_exposed = false;
                r.desired_q_rec = 0;
                r.start_voted_view = boot
                    .superblock
                    .filter(|sb| !sb.recovering)
                    .map_or(0, |sb| sb.voted_view);
                if r.member_role == MemberRole::Member {
                    r.lost_memory = true;
                    r.lost_nonce = r.rng.next_u64();
                    r.lost_recovery_sent = now;
                }
                // Keep `r.sb.recovering` false on a damaged-log reboot so
                // `write_superblock` sees `state != self.sb` and persists
                // `recovering: true` even when `area` is clean and `base == 0`.
                r.sb_durable.recovering = true;
                if r.member_role == MemberRole::Member && r.members.len() == 1 {
                    // A single member anchors ONLY from a trusted whole copy
                    // listing it alone; without one it stays idle, writing and
                    // sending nothing.
                    r.idle = true;
                    r.wait_reason = Some(if boot.superblock.is_none() {
                        "single member has no whole superblock copy"
                    } else {
                        "single member cannot recover without a peer"
                    });
                    r.status = Status::Recovering;
                    out.push(Output::Members {
                        epoch: r.record.epoch,
                        role: r.member_role,
                        record: r.notice_bytes.clone(),
                    });
                    out.push(Output::Role {
                        epoch: r.record.epoch,
                        view: r.view,
                        role: Role::Recovering,
                    });
                    return Ok(r);
                }
                r.promise_at_start(now);
                if let Some(sb) = boot.superblock.filter(|sb| sb.recovering) {
                    r.sb = sb;
                    r.sb_durable = sb;
                }
                // A superblock it trusted, beside a log its disk damaged, is
                // replaced by one marked as recovering before anything in
                // the log changes: the store carries out what it is given in
                // order (D308), so no later start trusts that log.
                let damaged = boot.superblock.is_some_and(|sb| !sb.recovering);
                let cut = kept < found.len();
                if damaged || cut {
                    r.counters.distrusted_logs += 1;
                    r.push_event(ReplicaEvent::DistrustedLogAtOpen);
                }
                if let Some(sb) = boot.superblock.filter(|sb| !sb.recovering) {
                    let check = if sb.commit_lsn.0 == base {
                        CommitCheck::Passed
                    } else {
                        CommitCheck::Pending
                    };
                    r.recorded = Some(Recorded {
                        log_view: sb.view,
                        commit: sb.commit_lsn.0,
                        commit_hash: sb.commit_chain_hash,
                        check,
                        low_view_noted: false,
                    });
                }
                for b in &found[kept..] {
                    let mark = found_mark(b, &inc_map);
                    let inc_body = inc_map.get(&b.first).copied().flatten().filter(|ib| {
                        b.intact
                            && b.header.is_some_and(|h| {
                                h.first.0 == b.first
                                    && h.count == 1
                                    && ib.incarnation > 0
                                    && ib.boundary.0 == b.first - 1
                                    && ib.hash == h.parent
                            })
                    });
                    let (normalized, norm_mark, norm_body) = match b.header {
                        Some(h) if h.first.0 != b.first => (
                            Found {
                                first: b.first,
                                header: None,
                                intact: false,
                                marked: false,
                            },
                            BatchMark::Plain,
                            None,
                        ),
                        _ => (b.clone(), mark, inc_body),
                    };
                    r.past.insert(
                        b.first,
                        PastEntry {
                            found: normalized,
                            mark: norm_mark,
                            inc_body: norm_body,
                            written: 0,
                        },
                    );
                }
                if skip > 0 && skip == boot.batches.len() {
                    // No batch says where the log starts: every one goes.
                    r.issue(DiskOp::Truncate { after: 0 }, Pending::Truncate, out);
                } else if (skip > 0 || base > 0 || damaged || cut)
                    && r.write_superblock(out)
                    && skip > 0
                {
                    // Where the log starts is recorded before the files
                    // of the batches left out go, so that no start finds
                    // them again, and every start knows where it starts.
                    r.issue(DiskOp::Release { upto: base }, Pending::Release, out);
                    r.releasing = true;
                }
                out.push(Output::Members {
                    epoch: r.record.epoch,
                    role: r.member_role,
                    record: r.notice_bytes.clone(),
                });
                if r.member_role == MemberRole::Retired {
                    r.status = Status::Normal;
                    r.left_normal_at = None;
                    r.accept_loss = false;
                    out.push(Output::Retired {
                        epoch: r.record.epoch,
                        record: r.notice_bytes.clone(),
                    });
                    out.push(Output::Role {
                        epoch: r.record.epoch,
                        view: r.view,
                        role: Role::Backup,
                    });
                } else {
                    r.begin_recovery(now, out);
                }
            }
        }
        r.progress(now, out);
        if r.lost_memory && r.status != Status::Recovering && r.status != Status::Stopped {
            r.send_all(
                Body::Recovery {
                    nonce: r.lost_nonce,
                },
                out,
            );
            r.lost_recovery_sent = now;
        }
        Ok(r)
    }

    /// Brings the log a trusted superblock lies beside to the commit point
    /// `c` it records, with its chain hash `hash` there. Says what is wrong
    /// if the log does not reach it.
    fn reach(&mut self, c: u64, hash: u64, open_end: bool) -> Result<(), &'static str> {
        let base = self.log.base();
        if open_end && c >= self.log.head() {
            self.log.set_last_end(c);
        }
        if c > self.log.head() {
            return Err("the log ends before the superblock's commit point");
        }
        if !self.log.ends_at(c) {
            // A store that tells where a batch starts only by its header
            // reports neighbouring batches that lost theirs as one, and such
            // a run may go on past the commit point. A batch ends there: the
            // run is cut at it. The part up to it is committed, and learns
            // the superblock's chain hash below; the part after it is not
            // known to be, and is treated as any batch above the commit
            // point without a header: kept if the log followed shows that
            // very batch there, written over with the batch the log
            // followed shows there if it may be that batch, cut off with
            // what follows only where it is shown to differ (DX15124,
            // DX15133).
            match self.log.index_holding(c) {
                Some(i) if self.log.get(i).header.is_none() && !self.log.get(i).intact => {
                    self.log.cut(i, c);
                }
                _ => return Err("no batch ends at the superblock's commit point"),
            }
        }
        if c > base {
            let i = self.log.index_holding(c).unwrap_or(0);
            match self.log.get(i).hash {
                Some(known) if known != hash => {
                    return Err("the chain hash at the commit point is not the superblock's");
                }
                Some(_) => {}
                None => self.log.learn(i, hash, None),
            }
        }
        Ok(())
    }

    // ----- Calls -----

    /// Advances the replica's monotonic clock without running timers.
    ///
    /// Drivers that submit batches between ticks should refresh the clock with
    /// the current monotonic time before [`Replica::submit`] or
    /// [`Replica::submit_with_promise`] so newly queued batches record their
    /// actual submission time against `max_unsynced_age`.
    pub fn set_now(&mut self, now: Nanos) {
        self.last_now = self.last_now.max(now);
    }

    /// Lets time pass: heartbeats, timeouts, requests sent again, and
    /// reading back the log.
    pub fn tick(&mut self, now: Nanos, out: &mut Vec<Output>) {
        self.last_now = self.last_now.max(now);
        if self.idle || self.status == Status::Stopped {
            return;
        }
        if self.member_role == MemberRole::Retired {
            // A retired replica stays strictly passive: never run timers,
            // retries, scrubbing, recovery, repair requests, or sync.
            self.check_noted_base();
            self.advance_held();
            self.advance_readable();
            self.trim(now);
            return;
        }
        match self.status {
            Status::Stopped => return,
            Status::Crossing => {
                self.tick_crossing(now, out);
            }
            Status::Recovering => {
                if let Some(pr) = self.pair_recovery {
                    if !pr.anchored_written
                        && self.transfer.is_none()
                        && now >= pr.last_progress.saturating_add(self.cfg.election_timeout)
                    {
                        self.begin_recovery(now, out);
                    }
                } else if now >= self.recovery_sent + self.cfg.request_timeout {
                    self.send_all(Body::Recovery { nonce: self.nonce }, out);
                    self.recovery_sent = now;
                }
            }
            Status::ViewChange => {
                if self.member_role != MemberRole::Member || self.disk_stalled {
                    // Learners, retired nodes, and replicas whose log device is
                    // stalled never initiate or repeat view-change messages.
                } else {
                    if self.overdue(now) && !self.promised(now) {
                        self.ask(now, out);
                    }
                    // While it asks, the view it is in can still form: it goes
                    // on saying what it said.
                    if self.status == Status::ViewChange {
                        if self.svc_sent.is_some_and(|t| now >= t + self.cfg.heartbeat) {
                            self.send_all(Body::StartViewChange, out);
                            self.svc_sent = Some(now);
                        }
                        let primary = self.primary_of(self.view);
                        if let Some((t, d)) = self.dvc_sent
                            && now >= t + self.cfg.heartbeat
                            && primary != self.cfg.replica
                        {
                            self.send_dvc(primary, d, out);
                            self.dvc_sent = Some((now, d));
                        }
                    }
                }
            }
            Status::Normal => {
                if self.is_primary() {
                    if self.disk_stalled && self.has_peers() {
                        let old_view = self.view;
                        if self.raise(now, out) {
                            self.counters.step_downs += 1;
                            self.push_event(ReplicaEvent::PrimarySteppedDown {
                                view: old_view,
                                reason: "disk_stalled",
                            });
                        }
                    } else {
                        if self.snapshot_commit().is_some() {
                            self.try_commit(now, out);
                        }
                        let blocked = self.blocked(now);
                        let deserted = !blocked && self.deserted(now);
                        let old_view = self.view;
                        if (blocked || deserted) && self.raise(now, out) {
                            if deserted {
                                self.counters.step_downs += 1;
                                self.push_event(ReplicaEvent::PrimarySteppedDown {
                                    view: old_view,
                                    reason: "quorum_lost",
                                });
                            }
                        } else if now >= self.next_heartbeat {
                            self.heartbeat(now, out);
                        }
                    }
                } else if !self.disk_stalled
                    && now >= self.last_heard + self.patience
                    && !self.promised(now)
                {
                    if self.member_role == MemberRole::Member && self.anchored {
                        self.ask(now, out);
                    } else {
                        self.begin_recovery(now, out);
                    }
                }
            }
        }
        self.check_noted_base();
        let timeout = self.cfg.request_timeout;
        if let Some(s) = self.sync.as_mut()
            && s.asked.is_some_and(|(_, t)| now >= t + timeout)
        {
            s.asked = None;
        }
        self.retry_fetches(now, out);
        self.scrub(now, out);
        if self.lost_memory
            && self.lost_goal.is_none()
            && self.member_role == MemberRole::Member
            && !matches!(
                self.status,
                Status::Recovering | Status::Crossing | Status::Stopped
            )
            && now >= self.lost_recovery_sent.saturating_add(timeout)
        {
            self.send_all(
                Body::Recovery {
                    nonce: self.lost_nonce,
                },
                out,
            );
            self.lost_recovery_sent = now;
        }
        self.progress(now, out);
        self.maybe_broadcast_low_water(out);
        self.maybe_clear_exposure(now, out);
        self.trim(now);
    }

    /// Gives back the room of a log that has held at most a quarter of it
    /// for `trim_after`, at a tick when nothing waits on the log: every batch
    /// committed, no read waiting for its barrier, no write or release under
    /// way. The trim starts only while no command waits on the log; one that
    /// arrives meanwhile waits for it to end.
    fn trim(&mut self, now: Nanos) {
        let quiet = self.log.len() == self.log.index_after(self.commit)
            && self.reads.is_empty()
            && self.writes == 0
            && !self.releasing;
        let floor = self.cfg.release_step.max(self.cfg.pipeline);
        if self.log.trim(now, self.cfg.trim_after, floor, quiet) {
            self.counters.trims += 1;
        }
        let queued_floor = self.cfg.pipeline.next_power_of_two();
        if quiet && self.queued_at.is_empty() && self.queued_at.capacity() > queued_floor {
            self.queued_at.shrink_to(queued_floor);
        }
    }

    /// Takes a message from a peer.
    pub fn receive(&mut self, now: Nanos, message: Message, out: &mut Vec<Output>) {
        if matches!(
            message.body,
            Body::ArchiveSegRequest { .. }
                | Body::ArchiveSegReply { .. }
                | Body::GossipPush { .. }
                | Body::GossipDigest { .. }
                | Body::GossipDiff { .. }
        ) {
            return;
        }
        self.last_now = self.last_now.max(now);
        let Message {
            cluster_id,
            partition,
            from,
            epoch,
            stint,
            view,
            body,
        } = message;
        if self.status == Status::Stopped
            || self.idle
            || cluster_id != self.cfg.cluster_id
            || partition != self.cfg.partition
            || from == self.cfg.replica
            || from == NO_NODE
        {
            return;
        }
        self.check_noted_base();
        if epoch < self.record.epoch {
            self.send_notice(now, from, out);
            if is_read_only(&body) {
                if self.wrong_stint(from, stint) {
                    self.counters.stint_mismatches += 1;
                    return;
                }
                let disk_member = self.members.position_of(from, stint).is_some();
                self.serve_read_only(now, from, view, false, disk_member, body, out);
            }
            return;
        }
        if epoch > self.record.epoch {
            if self.member_role == MemberRole::Retired {
                if is_read_only(&body) {
                    if self.wrong_stint(from, stint) {
                        self.counters.stint_mismatches += 1;
                        return;
                    }
                    self.serve_read_only(now, from, view, false, false, body, out);
                }
                return;
            }
            if let Body::Epoch { record } = body {
                match GroupRecord::decode(&record) {
                    Ok(rec) if rec.epoch == epoch => {
                        self.on_epoch_notice(now, from, stint, rec, record, out);
                    }
                    _ => {
                        self.counters.bad_notices += 1;
                    }
                }
                self.progress(now, out);
                return;
            }
            if let Some((c_epoch, c_source)) =
                self.crossing.as_ref().map(|c| (c.record.epoch, c.source))
                && epoch == c_epoch
                && (from, stint) == c_source
            {
                match body {
                    Body::Headers { .. } => {
                        self.on_crossing_headers(now, body, out);
                        self.progress(now, out);
                        return;
                    }
                    Body::Repair {
                        first,
                        hash,
                        base,
                        frame,
                    } => {
                        self.on_crossing_repair(now, first, hash, base, frame, out);
                        self.progress(now, out);
                        return;
                    }
                    _ => {}
                }
            }
            if let Body::InstallSnap {
                snap_lsn,
                total_len,
                base,
                base_hash,
                offset,
                crc,
                chunk,
            } = body
            {
                let match_notice = self.transfer.as_ref().and_then(|t| {
                    let (rec, _) = t.notice.as_ref()?;
                    (t.source == from).then_some((
                        rec.epoch,
                        rec.members.position_of_node(from),
                        rec.members.position_of(from, stint),
                    ))
                });
                match match_notice {
                    Some((n_epoch, Some(_), None)) if n_epoch == epoch => {
                        self.counters.stint_mismatches += 1;
                    }
                    Some((n_epoch, _, _)) if n_epoch == epoch => {
                        let id = SnapId {
                            lsn: snap_lsn,
                            total: total_len,
                            base,
                            base_hash,
                        };
                        self.on_install_snap(now, from, id, offset, crc, chunk);
                        self.progress(now, out);
                    }
                    _ => {
                        if !self.holds_notice_for(epoch) {
                            self.probe_higher_epoch(now, from, out);
                        }
                    }
                }
                return;
            }
            if is_read_only(&body) {
                if !self.holds_notice_for(epoch) {
                    self.probe_higher_epoch(now, from, out);
                }
                if self.wrong_stint(from, stint) {
                    self.counters.stint_mismatches += 1;
                    return;
                }
                self.serve_read_only(now, from, view, false, false, body, out);
                return;
            }
            if !self.holds_notice_for(epoch) {
                self.probe_higher_epoch(now, from, out);
            }
            return;
        }
        // Same epoch.
        if matches!(body, Body::Epoch { .. }) {
            return;
        }
        if self.member_role == MemberRole::Retired {
            if is_read_only(&body) {
                if self.wrong_stint(from, stint) {
                    self.counters.stint_mismatches += 1;
                    self.send_notice(now, from, out);
                    return;
                }
                let disk_member = self.members.position_of(from, stint).is_some();
                self.serve_read_only(now, from, view, false, disk_member, body, out);
            }
            return;
        }
        if self.status == Status::Crossing || self.adopting.is_some() {
            if is_read_only(&body) {
                if self.wrong_stint(from, stint) {
                    self.counters.stint_mismatches += 1;
                    self.send_notice(now, from, out);
                    return;
                }
                self.serve_read_only(now, from, view, false, false, body, out);
            }
            return;
        }
        let from_pos = match self.members.position_of_node(from) {
            Some(pos) if self.members.as_slice()[pos].stint == stint => pos,
            Some(_) => {
                self.counters.stint_mismatches += 1;
                if is_read_only(&body) || matches!(body, Body::Recovery { .. }) {
                    self.send_notice(now, from, out);
                }
                return;
            }
            None => {
                if is_read_only(&body) {
                    self.serve_read_only(now, from, view, false, false, body, out);
                } else if let Body::Recovery { nonce } = body {
                    if self.on_learner_recovery(now, from, stint, out) {
                        self.on_recovery(from, false, nonce, out);
                    }
                } else if let Body::PrepareOk {
                    head,
                    hash,
                    round,
                    low_water,
                    ..
                } = body
                {
                    if view < self.record.first_view || view > LAST_VIEW {
                        self.record_anomaly("receive");
                        return;
                    }
                    self.on_learner_prepare_ok(
                        now, from, stint, view, head, hash, round, low_water,
                    );
                    self.progress(now, out);
                    self.maybe_broadcast_low_water(out);
                }
                return;
            }
        };
        // No replica acts below its epoch's first view, after the last view,
        // or with a log view outside `[first_view, view]`. `Recovery` and
        // read-only frames may carry `view == 0` (e.g., during recovery).
        let below_first = view < self.record.first_view
            && matches!(
                body,
                Body::Prepare { .. }
                    | Body::PrepareOk { .. }
                    | Body::Commit { .. }
                    | Body::LowWater { .. }
                    | Body::StartViewChange
                    | Body::DoViewChange { .. }
                    | Body::StartView { .. }
                    | Body::PreVote { .. }
                    | Body::PreVoteAnswer { .. }
                    | Body::RecoveryResponse { .. }
            );
        let beyond = view > LAST_VIEW
            || below_first
            || matches!(
                body,
                Body::DoViewChange { log_view, .. }
                    if log_view > view || log_view < self.record.first_view
            );
        if beyond {
            self.record_anomaly("receive");
            return;
        }
        match body {
            Body::Recovery { nonce } => self.on_recovery(from, true, nonce, out),
            Body::RecoveryResponse { .. } => self.on_recovery_response(now, from, view, body, out),
            Body::RepairRequest { first, hash } => {
                self.on_repair_request(now, from, view, true, true, first, hash, out)
            }
            Body::Repair {
                first,
                hash,
                base,
                frame,
            } => self.on_repair(now, from, first, hash, base, frame, out),
            Body::SnapRequest { snap_lsn, offset } => {
                self.on_snap_request(now, from, view, true, true, snap_lsn, offset, out)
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
                let id = SnapId {
                    lsn: snap_lsn,
                    total: total_len,
                    base,
                    base_hash,
                };
                self.on_install_snap(now, from, id, offset, crc, chunk)
            }
            Body::Epoch { .. }
            | Body::ArchiveSegRequest { .. }
            | Body::ArchiveSegReply { .. }
            | Body::GossipPush { .. }
            | Body::GossipDigest { .. }
            | Body::GossipDiff { .. } => {}
            Body::Headers { .. } if self.pair_recovery.is_some() => {
                self.on_headers(now, from, view, body, out)
            }
            _ if self.status == Status::Recovering => {}
            Body::PreVote { nonce } => self.on_pre_vote(now, from, nonce, out),
            Body::PreVoteAnswer { nonce, yes } => {
                self.on_pre_vote_answer(now, from, nonce, yes, out)
            }
            Body::HeadersRequest { after } => {
                self.on_headers_request(now, from, view, true, after, out)
            }
            Body::Headers { .. } => self.on_headers(now, from, view, body, out),
            Body::StartViewChange => self.on_svc(now, from, view, out),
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
                let bad_flags = flags & !Body::DVC_FLAGS_MASK != 0;
                let bad_q = q_rec > 0
                    && (usize::from(q_rec) < self.members.quorum()
                        || usize::from(q_rec) > self.members.len());
                let bad_inc = incarnation == 0 && incarnation_at != 0;
                if bad_flags || bad_q || bad_inc {
                    self.record_anomaly("receive");
                    return;
                }
                let d = Dvc {
                    log_view,
                    commit,
                    head,
                    head_hash,
                    whole,
                    flags,
                    q_rec,
                    incarnation,
                    incarnation_at,
                };
                self.on_dvc(now, from, view, d, out)
            }
            Body::StartView {
                commit,
                head,
                incarnation,
                incarnation_at,
            } => self.on_start_view(
                now,
                from,
                view,
                commit,
                head,
                incarnation,
                incarnation_at,
                out,
            ),
            Body::Prepare {
                commit,
                commit_mem,
                want,
                frame,
            } => self.on_prepare(now, from, view, commit, commit_mem, want, frame, out),
            Body::PrepareOk {
                head,
                hash,
                round,
                lease,
                memory,
                memory_hash,
                low_water,
                ..
            } => {
                if self.on_prepare_ok(
                    from_pos,
                    view,
                    head,
                    hash,
                    memory,
                    memory_hash,
                    low_water,
                    round,
                    lease,
                ) {
                    self.heard[from_pos] = now;
                    self.peer_heard[from_pos] = Some(now);
                    self.maybe_broadcast_low_water(out);
                }
            }
            Body::Commit { .. } => self.on_commit(now, from, view, body, out),
            Body::LowWater { low_water } => {
                if self.status == Status::Normal
                    && view == self.view
                    && !self.is_primary()
                    && from == self.members.primary_of(self.view)
                {
                    self.leader_low_water = self.leader_low_water.max(low_water);
                }
            }
        }
        if !self.disk_stalled && self.sb_deferred && self.room() {
            self.sb_deferred = false;
            self.write_superblock(out);
        }
        self.progress(now, out);
    }

    fn wrong_stint(&self, from: u16, stint: u64) -> bool {
        self.members
            .position_of_node(from)
            .is_some_and(|pos| self.members.as_slice()[pos].stint != stint)
    }

    fn allow_rate_limited(
        map: &mut BTreeMap<u16, Nanos>,
        node: u16,
        now: Nanos,
        window: Nanos,
    ) -> bool {
        if let Some(&last) = map.get(&node)
            && now < last.saturating_add(window)
        {
            return false;
        }
        if !map.contains_key(&node) && map.len() >= MAX_RATE_TRACKED {
            map.retain(|_, &mut t| now < t.saturating_add(window));
            if map.len() >= MAX_RATE_TRACKED {
                return false;
            }
        }
        map.insert(node, now);
        true
    }

    #[inline]
    fn epoch_durable(&self) -> bool {
        self.has_whole_record && self.durable_record.epoch == self.record.epoch
    }

    #[inline]
    fn has_peers(&self) -> bool {
        self.members.len() > usize::from(self.me_pos.is_some())
    }

    fn send_notice(&mut self, now: Nanos, to: u16, out: &mut Vec<Output>) {
        if !self.epoch_durable() {
            return;
        }
        if !Self::allow_rate_limited(&mut self.last_notice_sent, to, now, self.cfg.heartbeat) {
            return;
        }
        let record = self.durable_notice_bytes.clone();
        self.send(to, Body::Epoch { record }, out);
    }

    fn probe_higher_epoch(&mut self, now: Nanos, to: u16, out: &mut Vec<Output>) {
        if self.member_role == MemberRole::Retired {
            return;
        }
        if !Self::allow_rate_limited(&mut self.last_notice_asked, to, now, self.cfg.heartbeat) {
            return;
        }
        let after = self.log.head();
        self.send(to, Body::HeadersRequest { after }, out);
    }

    fn holds_notice_for(&self, epoch: u32) -> bool {
        self.crossing
            .as_ref()
            .is_some_and(|c| c.record.epoch >= epoch)
            || self
                .adopting
                .as_ref()
                .is_some_and(|a| a.record.epoch >= epoch)
            || self
                .transfer
                .as_ref()
                .and_then(|t| t.notice.as_ref())
                .is_some_and(|(rec, _)| rec.epoch >= epoch)
    }

    fn encode_area(&self) -> Arc<[u8]> {
        GroupArea {
            role: self.member_role,
            mark: self.mark,
            node: self.cfg.replica,
            stint: self.stint,
            record: self.record.clone(),
        }
        .to_arc()
    }

    fn write_superblock_with_area(
        &mut self,
        state: SuperblockState,
        record: GroupRecord,
        record_bytes: Bytes,
        mark: AreaMark,
        role: MemberRole,
        out: &mut Vec<Output>,
    ) -> u64 {
        let area = GroupArea {
            role,
            mark,
            node: self.cfg.replica,
            stint: self.stint,
            record: record.clone(),
        }
        .to_arc();
        let wire_versions = self.rolling_upgrade.pending_superblock();
        if wire_versions.is_some() {
            self.staged_wire_versions = wire_versions;
        }
        self.sb = state;
        self.area_dirty = false;
        self.issue(
            DiskOp::SuperblockWithArea(state, area),
            Pending::SuperblockWithArea {
                state,
                role,
                record,
                record_bytes,
                wire_versions,
            },
            out,
        )
    }

    fn r9_cap(&self, pos: u64) -> u64 {
        match self.log.first_marked_after(self.record.q) {
            Some(q) => pos.min(q.saturating_sub(1)),
            None => pos,
        }
    }

    fn r4_mark_cap(&self, pos: u64) -> u64 {
        let Some(q) = self.log.first_marked_after(self.record.q) else {
            return pos;
        };
        if pos < q {
            return pos;
        }
        let passes = match self.mark {
            AreaMark::None => true,
            AreaMark::Healing => false,
            AreaMark::Mark(m) => {
                self.member_role == MemberRole::Member
                    && self
                        .log
                        .starting(q)
                        .and_then(|e| e.header)
                        .is_some_and(|h| m.passes(h.view, q))
            }
        };
        if passes { pos } else { q.saturating_sub(1) }
    }

    fn validate_marked_frame(
        &self,
        h: &BatchHeader,
        frame: &[u8],
    ) -> Result<EntryBody, &'static str> {
        let (parsed_h, _at, body) = parse_marked_batch_body(frame)?;
        if parsed_h != *h {
            return Err("marked batch header mismatch");
        }
        if self.record.epoch > 0
            && h.first.0 == self.record.q
            && (header_hash(h, true) != self.record.hash
                || body.clone().into_record(h.first.0, self.record.hash) != self.record)
        {
            return Err("marked batch at active epoch entry disagrees with group record");
        }
        if h.first.0 > self.record.q {
            let next_epoch = self
                .record
                .epoch
                .checked_add(1)
                .ok_or("epoch number overflow")?;
            if body.epoch != next_epoch {
                return Err("marked batch epoch is not one above the active epoch");
            }
            body.check_one_step(&self.members, h.view)?;
        }
        Ok(body)
    }

    fn role_in_record(&self, rec: &GroupRecord) -> MemberRole {
        if rec
            .members
            .position_of(self.cfg.replica, self.stint)
            .is_some()
        {
            MemberRole::Member
        } else if self.member_role == MemberRole::Learner {
            MemberRole::Learner
        } else {
            MemberRole::Retired
        }
    }

    fn pick_crossing_source(
        &self,
        rec: &GroupRecord,
        prefer: Option<(u16, u64)>,
        after_node: Option<u16>,
    ) -> Option<(u16, u64)> {
        let me = self.cfg.replica;
        if let Some((node, stint)) = prefer
            && node != me
            && rec.members.position_of(node, stint).is_some()
        {
            return Some((node, stint));
        }
        if let Some(next) = match after_node {
            Some(prev) => rec.members.next_peer(prev, me),
            None => rec.members.next_peer(me, me),
        } && let Some(pos) = rec.members.position_of_node(next)
        {
            return Some((next, rec.members.as_slice()[pos].stint));
        }
        // Removal-to-1 leaving only `me`: fall back to the departing member(s)
        // from the current epoch's list (verified by their current `(node, stint)`).
        if let Some((node, stint)) = prefer
            && node != me
            && self.members.position_of(node, stint).is_some()
        {
            return Some((node, stint));
        }
        let next = match after_node {
            Some(prev) => self.members.next_peer(prev, me),
            None => self.members.next_peer(me, me),
        }?;
        let pos = self.members.position_of_node(next)?;
        Some((next, self.members.as_slice()[pos].stint))
    }

    fn stop_acting_in_old_epoch(&mut self, out: &mut Vec<Output>) {
        self.stop_acting_in_old_epoch_inner(false, out);
    }

    fn stop_acting_in_old_epoch_inner(&mut self, keep_proposed: bool, out: &mut Vec<Output>) {
        self.clear_view_state_inner(keep_proposed, out);
        self.promised_until = 0;
        self.fetch.clear();
        self.repairs.clear();
        self.arrived.clear();
    }

    /// Checks a cached batch at `rec.q` against `rec`.
    /// Returns `Some(true)` on exact match, `Some(false)` on parse error or
    /// mismatched `EntryBody`, and `None` on cache miss.
    fn cached_entry_matches(&self, rec: &GroupRecord) -> Option<bool> {
        let (_, cached) = self.cache.get(&rec.q)?;
        let Ok((_, _, entry)) = parse_marked_batch_body(cached) else {
            return Some(false);
        };
        Some(entry.into_record(rec.q, rec.hash) == *rec)
    }

    #[allow(clippy::too_many_arguments)]
    fn adopt_or_wait_marked(
        &mut self,
        now: Nanos,
        from: u16,
        stint: u64,
        rec: GroupRecord,
        raw: Bytes,
        new_role: MemberRole,
        out: &mut Vec<Output>,
    ) {
        if self.held >= rec.q {
            let (q, hash) = (rec.q, rec.hash);
            self.begin_adoption(now, rec, raw, new_role, q, hash, true, None, out);
            return;
        }
        // If a faulty batch at or below `rec.q` holds `self.held` back, enter
        // full crossing starting strictly before it so crossing repairs it.
        if self
            .log
            .faulty()
            .iter()
            .next()
            .is_some_and(|&first| first <= rec.q)
        {
            self.begin_crossing(now, from, stint, rec, raw, false, out);
            return;
        }
        // Only local in-flight disk writes are pending at or below `rec.q`;
        // enter Crossing verified and adopt once `advance_held()` reaches `rec.q`.
        let source = self
            .pick_crossing_source(&rec, Some((from, stint)), None)
            .unwrap_or((from, stint));
        self.stop_acting_in_old_epoch(out);
        if self.status != Status::Crossing {
            self.note_left_normal(now);
            self.status = Status::Crossing;
            out.push(Output::Role {
                epoch: self.record.epoch,
                view: self.view,
                role: Role::Recovering,
            });
        }
        self.crossing = Some(Crossing {
            shown: rec.q,
            shown_hash: rec.hash,
            anchor_pos: rec.q,
            anchor_hash: rec.hash,
            record: rec,
            record_bytes: raw,
            source,
            headers: Vec::new(),
            verified: true,
            body_verified: true,
            asked: None,
            want: VecDeque::new(),
            fetching: BTreeMap::new(),
            check_view_only: false,
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_notice_done(
        &mut self,
        now: Nanos,
        seq: u64,
        record: GroupRecord,
        record_bytes: Bytes,
        from: u16,
        stint: u64,
        from_crossing: bool,
        bytes: Option<Bytes>,
        out: &mut Vec<Output>,
    ) {
        if self.verifying_notice == Some(record.epoch) {
            self.verifying_notice = None;
        }
        if record.epoch <= self.record.epoch
            || self.adopting.is_some()
            || self.idle
            || self.member_role == MemberRole::Retired
        {
            return;
        }
        if from_crossing && !self.crossing.as_ref().is_some_and(|c| c.record == record) {
            return;
        }
        let valid_frame = bytes.and_then(|b| {
            check_replica_batch_mark(&b)
                .ok()
                .map(|(h, mark)| (h, mark, b))
        });
        let Some((h, _, frame)) = valid_frame.filter(|(h, mark, _)| {
            h.first.0 == record.q && mark.is_group() && header_hash(h, true) == record.hash
        }) else {
            if let Some(i) = self.log.index_starting(record.q) {
                let e = self.log.get(i);
                if e.written < seq && e.intact {
                    let (first_lsn, last_lsn) = (e.first, e.last);
                    self.log.mark_faulty(i);
                    self.held = self.held.min(record.q - 1);
                    self.counters.found_faulty += 1;
                    self.push_event(ReplicaEvent::BatchDamaged {
                        first_lsn,
                        last_lsn,
                        reason: "invalid_group_batch",
                    });
                }
            }
            if from_crossing {
                self.exit_crossing(now, out);
            } else if !self
                .crossing
                .as_ref()
                .is_some_and(|c| c.record.epoch > record.epoch)
                && self
                    .log
                    .starting(record.q)
                    .is_some_and(|e| !e.intact && e.hash == Some(record.hash))
            {
                self.begin_crossing(now, from, stint, record, record_bytes, false, out);
            }
            return;
        };
        let Ok((_, _, entry)) = parse_marked_batch_body(&frame) else {
            self.counters.bad_notices += 1;
            if from_crossing {
                self.exit_crossing(now, out);
            }
            return;
        };
        if entry.into_record(record.q, record.hash) != record {
            self.counters.bad_notices += 1;
            if from_crossing {
                self.exit_crossing(now, out);
            }
            return;
        }
        self.remember(record.q, record.hash, frame);
        if from_crossing {
            if let Some(c) = self.crossing.as_mut() {
                c.body_verified = true;
            }
            return;
        }
        let new_role = self.role_in_record(&record);
        let learner_promoting = self.can_learner_promote_r4(new_role);
        if !learner_promoting
            && (!self.anchored || self.sb_durable.recovering || self.mark == AreaMark::Healing)
        {
            return;
        }
        if let AreaMark::Mark(m) = self.mark
            && (record.epoch != self.record.epoch.saturating_add(1) || !m.passes(h.view, record.q))
        {
            return;
        }
        if !self
            .log
            .starting(record.q)
            .is_some_and(|e| e.mark.is_group() && e.hash == Some(record.hash))
        {
            return;
        }
        self.adopt_or_wait_marked(now, from, stint, record, record_bytes, new_role, out);
    }

    /// Whether a durable [`MemberRole::Learner`] with no lost-superblock mark
    /// and a known `base_hash` may enter a higher epoch by R4 once `(q, hash)`
    /// and its `EntryBody` are verified. Both superblock copies hold `Learner`
    /// in an earlier epoch, so the node never acted in the target epoch; unlike
    /// `install_cross_epoch` (where `id.base` may exceed `rec.q`), exact-`q`
    /// adoption starts strictly at `rec.q` and works across one or more epochs.
    fn can_learner_promote_r4(&self, new_role: MemberRole) -> bool {
        self.member_role == MemberRole::Learner
            && new_role == MemberRole::Member
            && self.epoch_durable()
            && self.mark == AreaMark::None
            && self.log.base_hash().is_some()
    }

    fn on_epoch_notice(
        &mut self,
        now: Nanos,
        from: u16,
        stint: u64,
        rec: GroupRecord,
        raw: Bytes,
        out: &mut Vec<Output>,
    ) {
        if rec.epoch <= self.record.epoch {
            return;
        }
        if rec.q <= self.record.q {
            self.counters.bad_notices += 1;
            return;
        }
        // Never start crossing or R10 mid-adoption, while stalled on disk, or
        // while a two-member recovery's anchoring superblock is in flight:
        // finish the durable write first; later peer frames re-deliver newer
        // notices.
        if self.disk_stalled
            || self.adopting.is_some()
            || self.pair_recovery.is_some_and(|pr| pr.anchored_written)
        {
            return;
        }
        if self
            .crossing
            .as_ref()
            .is_some_and(|c| c.record.epoch >= rec.epoch)
        {
            return;
        }
        if self.verifying_notice.is_some_and(|ep| ep >= rec.epoch) {
            return;
        }
        // Keep a live cross-epoch snapshot transfer attached to the source's
        // newest epoch notice so completion adopts or enters the newest epoch
        // matching the snapshot being streamed without crossing a stint change
        // or downgrading an installing anchored snapshot.
        let new_stint = rec
            .members
            .position_of_node(from)
            .map(|p| rec.members.as_slice()[p].stint);
        if let Some(t) = self.transfer.as_mut()
            && t.source == from
            && t.notice.as_ref().is_some_and(|(cur, _)| {
                let cur_stint = cur
                    .members
                    .position_of_node(from)
                    .map(|p| cur.members.as_slice()[p].stint);
                rec.epoch > cur.epoch && cur_stint.is_some() && cur_stint == new_stint
            })
            && (!t.installing || t.id.is_none_or(|id| id.base >= rec.q))
        {
            t.notice = Some((rec.clone(), raw.clone()));
        }
        // Retired nodes stay passive and keep their first retiring epoch record.
        if self.member_role == MemberRole::Retired {
            return;
        }
        // Formation hint beside no whole copy: stint is fixed at 0 and is NEVER
        // taken from a notice.
        if self.hint_only {
            if rec.members.position_of(self.cfg.replica, 0).is_some() {
                self.hint_only = false;
                self.begin_r10(now, rec, raw, MemberRole::Member, None, out);
            } else {
                self.enter_idle(
                    "node is not listed with formation stint 0 in epoch notice",
                    out,
                );
            }
            return;
        }
        let new_role = self.role_in_record(&rec);
        // Unregistered learners count for nothing and take newer records at once.
        if self.member_role == MemberRole::Learner && new_role == MemberRole::Learner {
            self.begin_r10(now, rec, raw, MemberRole::Learner, None, out);
            return;
        }
        // A trusted learner promoted to member with no lost-superblock mark
        // never acted in `rec.epoch` before (both superblock copies say Learner
        // in an earlier epoch) and may adopt by R4 once it holds `(q, hash)`.
        let learner_promoting = self.can_learner_promote_r4(new_role);
        // Unanchored, recovering, or still healing: enter the new epoch via R10
        // (or retire immediately if no longer listed under our own stint).
        if !learner_promoting
            && (!self.anchored || self.sb_durable.recovering || self.mark == AreaMark::Healing)
        {
            if new_role == MemberRole::Retired {
                self.retire_to(rec, raw, out);
            } else {
                self.begin_r10(now, rec, raw, new_role, None, out);
            }
            return;
        }
        let holds_marked = self
            .log
            .starting(rec.q)
            .is_some_and(|e| e.mark.is_group() && e.hash == Some(rec.hash));
        // An anchored replica whose committed log already covers `rec.q` with
        // anything other than that exact marked entry rejects the fake notice.
        if self.commit >= rec.q && !holds_marked {
            self.counters.bad_notices += 1;
            return;
        }
        // Carrying a recovery mark: only the next epoch whose entry passes the
        // mark may adopt by R4 (which clears the mark); every other entry uses R10.
        if let AreaMark::Mark(m) = self.mark {
            if rec.epoch != self.record.epoch.saturating_add(1) {
                if new_role == MemberRole::Retired {
                    self.retire_to(rec, raw, out);
                } else {
                    self.begin_r10(
                        now,
                        rec,
                        raw,
                        new_role,
                        Some("multi-epoch jump while carrying a recovery mark; waiting for recovery round"),
                        out,
                    );
                }
                return;
            }
            if rec.q <= m.position {
                if let Some(entry_meta) = self
                    .log
                    .starting(rec.q)
                    .filter(|e| e.mark.is_group() && e.hash == Some(rec.hash))
                {
                    if self.cached_entry_matches(&rec) == Some(false) {
                        self.counters.bad_notices += 1;
                        return;
                    }
                    let passes = entry_meta.header.is_some_and(|h| m.passes(h.view, rec.q));
                    if !passes {
                        if new_role == MemberRole::Retired {
                            self.retire_to(rec, raw, out);
                        } else {
                            self.begin_r10(
                                now,
                                rec,
                                raw,
                                new_role,
                                Some("entry did not pass recovery mark; waiting for recovery round in new epoch"),
                                out,
                            );
                        }
                        return;
                    }
                    // Entry passes mark by batch view -> fall through to R4 verification below.
                } else if self.log.base() >= rec.q {
                    if new_role == MemberRole::Retired {
                        self.retire_to(rec, raw, out);
                    } else {
                        self.begin_r10(
                            now,
                            rec,
                            raw,
                            new_role,
                            Some("entry did not pass recovery mark; waiting for recovery round in new epoch"),
                            out,
                        );
                    }
                    return;
                } else {
                    // Fetch headers up to q(K) without mutating the log until batch view is checked.
                    self.begin_crossing(now, from, stint, rec, raw, true, out);
                    return;
                }
            }
        }
        // If we already hold the marked entry with the exact chain hash of the notice,
        // verify its `EntryBody` (from cache, or via a disk read on cache miss/reboot)
        // before adopting.
        if holds_marked {
            match self.cached_entry_matches(&rec) {
                Some(true) => {
                    self.adopt_or_wait_marked(now, from, stint, rec, raw, new_role, out);
                }
                Some(false) => {
                    self.counters.bad_notices += 1;
                }
                None => {
                    if self
                        .log
                        .starting(rec.q)
                        .is_some_and(|e| e.intact && e.written <= self.done_seq)
                        && self.room()
                    {
                        let q = rec.q;
                        self.verifying_notice = Some(rec.epoch);
                        self.issue(
                            DiskOp::Read { first: q },
                            Pending::VerifyNotice {
                                record: rec,
                                record_bytes: raw,
                                from,
                                stint,
                                from_crossing: false,
                            },
                            out,
                        );
                    } else {
                        // In-flight write or faulty batch: cross/repair to verify body.
                        self.begin_crossing(now, from, stint, rec, raw, false, out);
                    }
                }
            }
            return;
        }
        self.begin_crossing(now, from, stint, rec, raw, false, out);
    }

    fn enter_idle(&mut self, reason: &'static str, out: &mut Vec<Output>) {
        self.stop_acting_in_old_epoch(out);
        self.crossing = None;
        self.adopting = None;
        self.drop_transfer();
        self.verifying_notice = None;
        self.pending_mark = None;
        self.anchored = false;
        self.sb_incarnation_trusted = false;
        self.idle = true;
        self.wait_reason = Some(reason);
        self.answers.fill(None);
        if self.status != Status::Recovering {
            self.note_left_normal(self.last_now);
            self.status = Status::Recovering;
            out.push(Output::Role {
                epoch: self.record.epoch,
                view: self.view,
                role: Role::Recovering,
            });
        }
    }

    fn begin_r10(
        &mut self,
        now: Nanos,
        rec: GroupRecord,
        raw: Bytes,
        new_role: MemberRole,
        reason: Option<&'static str>,
        out: &mut Vec<Output>,
    ) {
        self.stop_acting_in_old_epoch(out);
        self.crossing = None;
        self.adopting = None;
        self.drop_transfer();
        self.verifying_notice = None;
        self.pending_mark = None;
        self.hint_only = false;
        self.has_whole_record = false;
        self.record = rec.clone();
        let _ = self
            .read_only_fence
            .advance_epoch(u64::from(self.record.epoch));
        self.notice_bytes = raw.clone();
        self.members = self.record.members.clone();
        self.member_role = new_role;
        self.me_pos = (new_role == MemberRole::Member)
            .then(|| self.members.position_of(self.cfg.replica, self.stint))
            .flatten();
        self.anchored = false;
        self.sb_incarnation_trusted = false;
        self.desired_exposed = false;
        self.desired_q_rec = 0;
        self.max_sent_mem_ack = 0;
        self.last_mem_ack_at = None;
        self.not_exposed_noted = None;
        self.reset_tables_for_members(now);
        self.view = 0;
        self.log_view = 0;
        let base = self.log.base();
        if let Some(base_hash) = self.log.base_hash() {
            let state = SuperblockState {
                cluster_id: self.cfg.cluster_id,
                partition: self.cfg.partition,
                commit_lsn: Lsn(base),
                commit_chain_hash: base_hash,
                base: Lsn(base),
                base_chain_hash: base_hash,
                recovering: true,
                read_only_fence: self.superblock_read_only_fence(),
                ..SuperblockState::default()
            };
            let mark = self.mark;
            self.write_superblock_with_area(state, rec, raw.clone(), mark, new_role, out);
        } else {
            self.area_dirty = true;
        }
        out.push(Output::Members {
            epoch: self.record.epoch,
            role: self.member_role,
            record: raw,
        });
        if new_role == MemberRole::Member && self.members.len() == 1 {
            self.enter_idle(
                "single member cannot run recovery round to enter epoch",
                out,
            );
            return;
        }
        self.begin_recovery(now, out);
        self.wait_reason = reason;
    }

    #[allow(clippy::too_many_arguments)]
    fn begin_crossing(
        &mut self,
        now: Nanos,
        from: u16,
        stint: u64,
        rec: GroupRecord,
        raw: Bytes,
        check_view_only: bool,
        out: &mut Vec<Output>,
    ) {
        // A higher-epoch notice that re-lists our own node number under a
        // different stint cannot cross by fetching headers: every member of
        // that epoch drops our read-only requests as a stint mismatch (R6) and
        // replies with only the notice. No single-step entry changes a member's
        // stint, so `epoch + 1` is malformed; `epoch + 2` or higher retires us
        // straight to that record while keeping our old stint.
        if self.role_in_record(&rec) == MemberRole::Retired
            && rec.members.position_of_node(self.cfg.replica).is_some()
        {
            if rec.epoch <= self.record.epoch.saturating_add(1) {
                self.counters.bad_notices += 1;
            } else {
                self.retire_to(rec, raw, out);
            }
            return;
        }
        let Some(source) = self.pick_crossing_source(&rec, Some((from, stint)), None) else {
            return;
        };
        let (anchor_pos, anchor_hash) = self.crossing_anchor(rec.q);
        self.stop_acting_in_old_epoch(out);
        self.note_left_normal(now);
        self.status = Status::Crossing;
        out.push(Output::Role {
            epoch: self.record.epoch,
            view: self.view,
            role: Role::Recovering,
        });
        let to = source.0;
        self.crossing = Some(Crossing {
            record: rec,
            record_bytes: raw,
            source,
            anchor_pos,
            anchor_hash,
            shown: anchor_pos,
            shown_hash: anchor_hash,
            headers: Vec::new(),
            verified: false,
            body_verified: false,
            asked: Some((anchor_pos, now)),
            want: VecDeque::new(),
            fetching: BTreeMap::new(),
            check_view_only,
        });
        // Sent stamped in our own (lower) epoch: no frame is ever stamped K before
        // the second adopting superblock write completes.
        self.send(to, Body::HeadersRequest { after: anchor_pos }, out);
    }

    fn exit_crossing(&mut self, now: Nanos, out: &mut Vec<Output>) {
        self.crossing = None;
        self.arrived.clear();
        if self.adopting.is_some() || self.status == Status::Stopped {
            return;
        }
        match self.member_role {
            MemberRole::Learner => self.become_backup(now, out),
            MemberRole::Retired => {
                self.status = Status::Normal;
                self.left_normal_at = None;
                self.accept_loss = false;
                out.push(Output::Role {
                    epoch: self.record.epoch,
                    view: self.view,
                    role: Role::Backup,
                });
            }
            MemberRole::Member if !self.anchored => self.begin_recovery(now, out),
            MemberRole::Member => {
                self.note_left_normal(now);
                self.status = Status::ViewChange;
                self.deadline = now + self.spread();
                self.heard_at(now);
                out.push(Output::Role {
                    epoch: self.record.epoch,
                    view: self.view,
                    role: Role::ViewChange,
                });
            }
        }
    }

    fn crossing_anchor(&self, target_q: u64) -> (u64, u64) {
        let (mut floor_pos, _) = self.sync_floor();
        if let Some(&first_faulty) = self.log.faulty().iter().next()
            && first_faulty <= target_q
        {
            floor_pos = floor_pos.min(first_faulty - 1);
        }
        if floor_pos <= target_q {
            (floor_pos, self.log.hash_at(floor_pos).unwrap_or(0))
        } else {
            (self.log.base(), self.log.base_hash().unwrap_or(0))
        }
    }

    fn restart_crossing_headers(&mut self, now: Nanos, out: &mut Vec<Output>) {
        let Some((rec, prev)) = self
            .crossing
            .as_ref()
            .map(|c| (c.record.clone(), c.source.0))
        else {
            return;
        };
        let Some(next_src) = self.pick_crossing_source(&rec, None, Some(prev)) else {
            return;
        };
        let (anchor_pos, anchor_hash) = self.crossing_anchor(rec.q);
        self.arrived.clear();
        if let Some(c) = self.crossing.as_mut() {
            c.source = next_src;
            c.anchor_pos = anchor_pos;
            c.anchor_hash = anchor_hash;
            c.shown = anchor_pos;
            c.shown_hash = anchor_hash;
            c.headers.clear();
            c.verified = false;
            c.body_verified = false;
            c.want.clear();
            c.fetching.clear();
            c.asked = Some((anchor_pos, now));
        }
        self.send(next_src.0, Body::HeadersRequest { after: anchor_pos }, out);
    }

    fn tick_crossing(&mut self, now: Nanos, out: &mut Vec<Output>) {
        let cross_transfer = |r: &Self| r.transfer.as_ref().is_some_and(|t| t.notice.is_some());
        if self.adopting.is_some() || cross_transfer(self) || self.verifying_notice.is_some() {
            return;
        }
        self.crossing_progress(now, out);
        if self.adopting.is_some() || cross_transfer(self) || self.verifying_notice.is_some() {
            return;
        }
        let timeout = self.cfg.request_timeout;
        let Some(c) = self.crossing.as_ref() else {
            return;
        };
        if !c.verified {
            // Also re-ask if `c.asked` is `None` (for example after a cross-epoch
            // snapshot transfer gave up and cleared `self.transfer`).
            let due = c.asked.is_none_or(|(_, at)| now >= at + timeout);
            if due {
                self.restart_crossing_headers(now, out);
            }
            return;
        }
        let any_due = c.fetching.values().any(|&(_, at)| now >= at + timeout);
        if any_due {
            let rec = c.record.clone();
            let prev = c.source.0;
            if let Some(next_src) = self.pick_crossing_source(&rec, None, Some(prev))
                && let Some(c) = self.crossing.as_mut()
            {
                c.source = next_src;
                let mut resend = Vec::new();
                for (&first, (mh, at)) in c.fetching.iter_mut() {
                    if now >= *at + timeout {
                        *at = now;
                        resend.push((first, mh.hash()));
                    }
                }
                for (first, hash) in resend {
                    self.send(next_src.0, Body::RepairRequest { first, hash }, out);
                }
            }
            return;
        }
        if c.fetching.is_empty() && self.writes == 0 && self.room() {
            let q = c.record.q;
            let q_hash = c.record.hash;
            let missing_q = c.want.is_empty()
                && (self.held < q
                    || !self
                        .log
                        .starting(q)
                        .is_some_and(|e| e.mark.is_group() && e.hash == Some(q_hash)));
            let stuck_front = c
                .want
                .front()
                .copied()
                .filter(|mh| self.arrived.contains_key(&mh.header.first.0));
            if let Some(mh) = stuck_front
                && self.log.index_starting(mh.header.first.0).is_none()
                && self.log.len() >= self.cfg.max_batches
            {
                let rec = c.record.clone();
                let raw = c.record_bytes.clone();
                let prev = c.source;
                let next_src = self
                    .pick_crossing_source(&rec, None, Some(prev.0))
                    .unwrap_or(prev);
                if let Some(c) = self.crossing.as_mut() {
                    c.source = next_src;
                }
                self.want_cross_epoch_snapshot(now, next_src.0, q, rec, raw);
            } else if missing_q || stuck_front.is_some() {
                // Re-verify from below any newly-scrubbed or joined faulty batch.
                self.restart_crossing_headers(now, out);
            }
        }
    }

    fn on_crossing_headers(&mut self, now: Nanos, body: Body, out: &mut Vec<Output>) {
        let Body::Headers {
            after,
            after_hash,
            base,
            base_hash,
            headers,
            ..
        } = body
        else {
            return;
        };
        let Some(c) = self.crossing.as_mut() else {
            return;
        };
        if c.verified {
            return;
        }
        if c.asked.is_some_and(|(a, _)| a == after) {
            c.asked = None;
        }
        if after != c.shown {
            return;
        }
        if base > after {
            let rec = c.record.clone();
            let raw = c.record_bytes.clone();
            let src = c.source.0;
            if self.role_in_record(&rec) == MemberRole::Retired {
                self.crossing = None;
                self.retire_to(rec, raw, out);
                return;
            }
            let no_faulty_below = self.log.faulty().iter().next().is_none_or(|&f| f > base);
            let base_ok = no_faulty_below
                && ((base < rec.q && self.log.hash_at(base) == Some(base_hash))
                    || (base == rec.q
                        && base_hash == rec.hash
                        && self
                            .log
                            .starting(rec.q)
                            .is_some_and(|e| e.mark.is_group() && e.hash == Some(rec.hash))));
            if base_ok {
                if let Some(c) = self.crossing.as_mut() {
                    c.anchor_pos = base;
                    c.anchor_hash = base_hash;
                    c.shown = base;
                    c.shown_hash = base_hash;
                    c.headers.clear();
                    c.asked = Some((base, now));
                }
                self.send(src, Body::HeadersRequest { after: base }, out);
                return;
            }
            self.want_cross_epoch_snapshot(now, src, base, rec, raw);
            return;
        }
        if after == self.log.base() && self.log.base_hash().is_none() {
            self.log.learn_base(after_hash);
            c.anchor_hash = after_hash;
            c.shown_hash = after_hash;
        }
        if after_hash != c.shown_hash {
            self.counters.bad_notices += 1;
            self.exit_crossing(now, out);
            return;
        }
        let q = c.record.q;
        let target_hash = c.record.hash;
        let old_shown = c.shown;
        for mh in headers {
            // Discard anything the higher-epoch peer sent above q(K).
            if mh.header.first.0 > q {
                break;
            }
            let last = mh.header.last().0;
            if mh.header.first.0 != c.shown + 1
                || mh.header.parent != c.shown_hash
                || last > q
                || (mh.is_control() && mh.header.count != 1)
            {
                self.counters.bad_notices += 1;
                self.exit_crossing(now, out);
                return;
            }
            if c.headers.len() >= self.cfg.max_batches {
                self.counters.bad_notices += 1;
                self.exit_crossing(now, out);
                return;
            }
            c.shown = last;
            c.shown_hash = mh.hash();
            c.headers.push(mh);
            if c.shown == q {
                break;
            }
        }
        if c.shown == q {
            let end_is_marked = c.headers.last().map_or_else(
                || {
                    self.log
                        .starting(q)
                        .is_some_and(|e| e.mark.is_group() && e.hash == Some(target_hash))
                },
                MarkedHeader::is_group,
            );
            if c.shown_hash != target_hash || !end_is_marked {
                // Chain hash at q(K) contradicts notice or batch is unmarked:
                // drop both without mutating `self.log`.
                self.counters.bad_notices += 1;
                self.exit_crossing(now, out);
                return;
            }
            if c.check_view_only
                && let Some(m) = self.mark.mark()
            {
                let passes = c
                    .headers
                    .last()
                    .map(|mh| mh.header.view)
                    .or_else(|| self.log.starting(q).and_then(|e| e.header).map(|h| h.view))
                    .is_some_and(|v| m.passes(v, q));
                if !passes {
                    let rec = c.record.clone();
                    let raw = c.record_bytes.clone();
                    self.crossing = None;
                    let new_role = self.role_in_record(&rec);
                    if new_role == MemberRole::Retired {
                        self.retire_to(rec, raw, out);
                    } else {
                        self.begin_r10(
                            now,
                            rec,
                            raw,
                            new_role,
                            Some("entry did not pass recovery mark; waiting for recovery round in new epoch"),
                            out,
                        );
                    }
                    return;
                }
            }
            let proved = std::mem::take(&mut c.headers);
            c.verified = true;
            c.asked = None;
            // Compare proved chain against `self.log` and cut only uncommitted divergence.
            let mut diverge_at = None;
            let mut diverge_incarnation = false;
            let mut first_need = proved.len();
            for (idx, mh) in proved.iter().enumerate() {
                let first = mh.header.first.0;
                let last = mh.header.last().0;
                let h = mh.hash();
                if let Some(i) = self.log.index_starting(first) {
                    let e = self.log.get(i);
                    let (e_last, e_hash, e_intact, e_headerless) =
                        (e.last, e.hash, e.intact, e.header.is_none());
                    if e_last == last && e_hash == Some(h) {
                        if !e_intact {
                            first_need = first_need.min(idx);
                        }
                        continue;
                    }
                    if first <= self.commit {
                        if e_hash.is_none() && e_last == last {
                            self.log.learn(i, h, Some(mh.header));
                            self.log.set_mark(i, mh.mark);
                            if !e_intact {
                                first_need = first_need.min(idx);
                            }
                            continue;
                        }
                        if e_headerless && !e_intact && last < e_last {
                            self.log.split_mark(i, mh.header, mh.mark);
                            self.counters.splits += 1;
                            first_need = first_need.min(idx);
                            continue;
                        }
                        self.record_anomaly("on_crossing_headers");
                        self.exit_crossing(now, out);
                        return;
                    }
                    if first <= self.commit_mem && !mh.is_incarnation() {
                        self.record_anomaly("on_crossing_headers");
                        self.exit_crossing(now, out);
                        return;
                    }
                    diverge_at = Some(first - 1);
                    diverge_incarnation = mh.is_incarnation();
                    first_need = first_need.min(idx);
                    break;
                }
                if first <= self.log.head() {
                    if first <= self.commit || (first <= self.commit_mem && !mh.is_incarnation()) {
                        self.record_anomaly("on_crossing_headers");
                        self.exit_crossing(now, out);
                        return;
                    }
                    diverge_at = Some(first - 1);
                    diverge_incarnation = mh.is_incarnation();
                }
                first_need = first_need.min(idx);
                break;
            }
            if let Some(cut_pos) = diverge_at {
                let cut_ok = if diverge_incarnation {
                    self.truncate_for_incarnation(cut_pos, out)
                } else {
                    self.truncate(cut_pos, out)
                };
                if !cut_ok {
                    self.exit_crossing(now, out);
                    return;
                }
            }
            if let Some(c) = self.crossing.as_mut() {
                for mh in proved.into_iter().skip(first_need) {
                    let first = mh.header.first.0;
                    let already_intact = self.log.starting(first).is_some_and(|e| {
                        e.intact && e.last == mh.header.last().0 && e.hash == Some(mh.hash())
                    });
                    if !already_intact {
                        c.want.push_back(mh);
                    }
                }
            }
            return;
        }
        if c.shown > old_shown {
            let next_after = c.shown;
            let to = c.source.0;
            c.asked = Some((next_after, now));
            self.send(to, Body::HeadersRequest { after: next_after }, out);
        }
    }

    fn on_crossing_repair(
        &mut self,
        now: Nanos,
        first: u64,
        hash: u64,
        base: u64,
        frame: Option<Bytes>,
        out: &mut Vec<Output>,
    ) {
        let Some(c) = self.crossing.as_mut() else {
            return;
        };
        let Some(&(expected, _)) = c.fetching.get(&first) else {
            return;
        };
        if expected.hash() != hash {
            return;
        }
        let Some(frame) = frame else {
            if base >= first {
                let rec = c.record.clone();
                let raw = c.record_bytes.clone();
                let src = c.source.0;
                if self.role_in_record(&rec) == MemberRole::Retired {
                    self.crossing = None;
                    self.retire_to(rec, raw, out);
                } else {
                    self.want_cross_epoch_snapshot(now, src, base, rec, raw);
                }
            }
            return;
        };
        if frame.len() > self.cfg.max_batch_bytes {
            return;
        }
        let Ok((h, mark)) = check_replica_batch_mark(&frame) else {
            return;
        };
        if h != expected.header || mark != expected.mark || batch_header_hash_for(&h, mark) != hash
        {
            return;
        }
        match mark {
            BatchMark::Plain => {}
            BatchMark::Group => {
                let Ok((_, _, entry)) = parse_marked_batch_body(&frame) else {
                    self.counters.marked_refused += 1;
                    self.record_anomaly("on_crossing_repair");
                    return;
                };
                if first == c.record.q {
                    if entry.into_record(first, hash) != c.record {
                        self.counters.bad_notices += 1;
                        self.exit_crossing(now, out);
                        return;
                    }
                    c.body_verified = true;
                }
            }
            BatchMark::Incarnation => {
                if parse_incarnation_batch_body(&frame).is_err() {
                    self.halt_damaged("malformed incarnation batch while crossing", out);
                    return;
                }
            }
        }
        if let Some(c) = self.crossing.as_mut() {
            c.fetching.remove(&first);
        }
        self.arrived.insert(first, frame);
    }

    fn crossing_progress(&mut self, now: Nanos, out: &mut Vec<Output>) {
        if self.adopting.is_some() {
            return;
        }
        while let Some(mh) = self
            .crossing
            .as_ref()
            .filter(|c| c.verified)
            .and_then(|c| c.want.front().copied())
        {
            let first = mh.header.first.0;
            if !self.arrived.contains_key(&first) || !self.room() {
                break;
            }
            let Some(frame) = self.arrived.remove(&first) else {
                break;
            };
            if self.anchored && mh.header.view > self.view {
                if self.ops.len().saturating_add(2) > self.cfg.max_disk_ops() {
                    self.arrived.insert(first, frame);
                    break;
                }
                let prev_view = self.view;
                self.view = mh.header.view;
                if !self.write_superblock(out) {
                    self.view = prev_view;
                    self.arrived.insert(first, frame);
                    break;
                }
            }
            if let Some(i) = self.log.index_starting(first) {
                let e = self.log.get(i);
                if !e.intact && e.last == mh.header.last().0 && e.hash == Some(mh.hash()) {
                    if self.log.is_joined(first)
                        || (mh.is_incarnation() && self.has_unresolved_incarnation_before(first))
                    {
                        self.arrived.insert(first, frame);
                        break;
                    }
                    if mh.is_incarnation()
                        && !self.verify_and_record_incarnation(&mh.header, &frame, out)
                    {
                        return;
                    }
                    let from_peer = self.crossing.as_ref().map(|c| c.source.0);
                    self.replace_with_mark(i, mh.header, mh.mark, frame, from_peer, out);
                } else if !e.intact {
                    self.arrived.insert(first, frame);
                    break;
                }
            } else {
                if self.log.len() >= self.cfg.max_batches
                    || (mh.is_incarnation() && self.has_unresolved_incarnation_before(first))
                {
                    self.arrived.insert(first, frame);
                    break;
                }
                if first != self.log.head() + 1
                    || self.log.hash_at(first - 1) != Some(mh.header.parent)
                {
                    self.record_anomaly("crossing_progress");
                    self.exit_crossing(now, out);
                    return;
                }
                if mh.is_incarnation()
                    && !self.verify_and_record_incarnation(&mh.header, &frame, out)
                {
                    return;
                }
                self.append_with_mark(mh.header, mh.mark, frame, out);
            }
            if let Some(c) = self.crossing.as_mut() {
                c.want.pop_front();
            }
        }
        let mut asks = Vec::new();
        let source_node;
        if let Some(c) = self.crossing.as_mut()
            && c.verified
        {
            source_node = c.source.0;
            for mh in c.want.iter().take(self.cfg.fetch_window) {
                let first = mh.header.first.0;
                if !self.arrived.contains_key(&first) && !c.fetching.contains_key(&first) {
                    c.fetching.insert(first, (*mh, now));
                    asks.push((first, mh.hash()));
                }
            }
        } else {
            return;
        }
        for (first, hash) in asks {
            self.send(source_node, Body::RepairRequest { first, hash }, out);
        }
        let ready = self.crossing.as_ref().is_some_and(|c| {
            c.verified
                && c.want.is_empty()
                && self.held >= c.record.q
                && self
                    .log
                    .starting(c.record.q)
                    .is_some_and(|e| e.mark.is_group() && e.hash == Some(c.record.hash))
        });
        if ready {
            let needs_verify = self.crossing.as_ref().is_some_and(|c| !c.body_verified);
            if needs_verify {
                let (rec, raw, src) = match self.crossing.as_ref() {
                    Some(c) => (c.record.clone(), c.record_bytes.clone(), c.source),
                    None => return,
                };
                match self.cached_entry_matches(&rec) {
                    Some(true) => {
                        if let Some(c) = self.crossing.as_mut() {
                            c.body_verified = true;
                        }
                    }
                    Some(false) => {
                        self.counters.bad_notices += 1;
                        self.exit_crossing(now, out);
                        return;
                    }
                    None => {
                        if self.verifying_notice != Some(rec.epoch) && self.room() {
                            let q = rec.q;
                            self.verifying_notice = Some(rec.epoch);
                            self.issue(
                                DiskOp::Read { first: q },
                                Pending::VerifyNotice {
                                    record: rec,
                                    record_bytes: raw,
                                    from: src.0,
                                    stint: src.1,
                                    from_crossing: true,
                                },
                                out,
                            );
                        }
                        return;
                    }
                }
            }
            if self
                .crossing
                .as_ref()
                .is_some_and(|c| c.record.q < self.commit.max(self.commit_mem))
            {
                self.record_anomaly("crossing_progress");
                self.exit_crossing(now, out);
                return;
            }
            if let Some(c) = self.crossing.take() {
                let new_role = self.role_in_record(&c.record);
                let q = c.record.q;
                let hash = c.record.hash;
                self.begin_adoption(
                    now,
                    c.record,
                    c.record_bytes,
                    new_role,
                    q,
                    hash,
                    true,
                    None,
                    out,
                );
            }
        }
    }

    fn want_cross_epoch_snapshot(
        &mut self,
        now: Nanos,
        source: u16,
        need: u64,
        rec: GroupRecord,
        raw: Bytes,
    ) {
        if need <= self.log.base() || source == self.cfg.replica {
            return;
        }
        let new_stint = rec
            .members
            .position_of_node(source)
            .map(|p| rec.members.as_slice()[p].stint);
        if let Some(t) = self.transfer.as_mut()
            && t.source == source
            && let Some((cur_epoch, cur_stint)) = t.notice.as_ref().map(|(cur, _)| {
                (
                    cur.epoch,
                    cur.members
                        .position_of_node(source)
                        .map(|p| cur.members.as_slice()[p].stint),
                )
            })
            && (t.installing
                || (cur_stint.is_some()
                    && cur_stint == new_stint
                    && t.id.is_none_or(|id| id.base >= need)))
        {
            t.need = t.need.max(need);
            if rec.epoch > cur_epoch
                && cur_stint.is_some()
                && cur_stint == new_stint
                && (!t.installing || t.id.is_none_or(|id| id.base >= rec.q))
            {
                t.notice = Some((rec, raw));
            }
            return;
        }
        let prev = self.transfer.replace(Transfer {
            source,
            need,
            id: None,
            written: 0,
            ahead: BTreeMap::new(),
            asked: None,
            idle: 0,
            installing: false,
            wait_until: now,
            notice: Some((rec, raw)),
            local_repair: false,
            pending_write: None,
            pending_install: None,
            skipped_held: false,
            hint_start: None,
        });
        self.emit_cancel_for_dropped_transfer(prev);
    }

    fn retire_to(&mut self, record: GroupRecord, record_bytes: Bytes, out: &mut Vec<Output>) {
        let was_stay_primary = self.adopting.as_ref().is_some_and(|a| a.stay_primary);
        self.stop_acting_in_old_epoch(out);
        self.drop_transfer();
        self.crossing = None;
        self.verifying_notice = None;
        self.probe = None;
        self.sync = None;
        self.snapshot_needed = false;
        self.snapshot_needed_at = Lsn::ZERO;
        self.checking = None;
        if self.status != Status::Crossing {
            self.note_left_normal(self.last_now);
        }
        if self.status != Status::Crossing || was_stay_primary {
            self.status = Status::Crossing;
            out.push(Output::Role {
                epoch: self.record.epoch,
                view: self.view,
                role: Role::Recovering,
            });
        }
        self.desired_exposed = false;
        self.desired_q_rec = 0;
        self.max_sent_mem_ack = 0;
        self.last_mem_ack_at = None;
        self.not_exposed_noted = None;
        self.lost_memory = false;
        self.lost_goal = None;
        let resolved = !self.has_unresolved_incarnation_for_view(self.log.head().saturating_add(1))
            && !self.requires_noted_base();
        let (inc, inc_at) = self.log_incarnation();
        self.sb_incarnation = inc;
        self.sb_incarnation_at = inc_at;
        self.sb_incarnation_trusted = resolved || self.sb_incarnation_trusted;
        self.incarnations_taken_since_log_view.clear();
        self.pending_install_inc_check = None;
        let base_at = self.log.base();
        let (state, commit_at, commit_hash, base_hash) = match self.log.base_hash() {
            Some(bh) => {
                let cand = self.commit.max(base_at);
                let (ca, ch) = match self.log.hash_at(cand) {
                    Some(h) => (cand, h),
                    None => (base_at, bh),
                };
                (
                    SuperblockState {
                        cluster_id: self.cfg.cluster_id,
                        partition: self.cfg.partition,
                        view: record.first_view,
                        voted_view: record.first_view,
                        commit_lsn: Lsn(ca),
                        commit_chain_hash: ch,
                        base: Lsn(base_at),
                        base_chain_hash: bh,
                        recovering: false,
                        exposed: false,
                        q_rec: 0,
                        incarnation: inc,
                        incarnation_at: inc_at,
                        read_only_fence: self.superblock_read_only_fence(),
                    },
                    ca,
                    ch,
                    bh,
                )
            }
            None => (
                SuperblockState {
                    cluster_id: self.cfg.cluster_id,
                    partition: self.cfg.partition,
                    commit_lsn: Lsn(base_at),
                    commit_chain_hash: 0,
                    base: Lsn(base_at),
                    base_chain_hash: 0,
                    recovering: true,
                    read_only_fence: self.superblock_read_only_fence(),
                    ..SuperblockState::default()
                },
                base_at,
                0,
                0,
            ),
        };
        let sb_seq = self.write_superblock_with_area(
            state,
            record.clone(),
            record_bytes.clone(),
            AreaMark::None,
            MemberRole::Retired,
            out,
        );
        self.adopting = Some(Adopting {
            record,
            record_bytes,
            new_role: MemberRole::Retired,
            commit_at,
            commit_hash,
            base_at,
            base_hash,
            clear_mark: true,
            phase: AdoptPhase::Writing { sb_seq },
            install_lsn: None,
            stay_primary: false,
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn begin_adoption(
        &mut self,
        now: Nanos,
        record: GroupRecord,
        record_bytes: Bytes,
        new_role: MemberRole,
        commit_at: u64,
        commit_hash: u64,
        clear_mark: bool,
        install_lsn: Option<u64>,
        out: &mut Vec<Output>,
    ) {
        if self
            .adopting
            .as_ref()
            .is_some_and(|a| a.record.epoch >= record.epoch)
        {
            return;
        }
        if commit_at < self.commit.max(self.commit_mem) {
            self.record_anomaly("begin_adoption");
            return;
        }
        let has_above = self.log.head() > commit_at
            || self
                .past
                .range(commit_at.saturating_add(1)..)
                .next()
                .is_some();
        let was_stay_primary = self.adopting.as_ref().is_some_and(|a| a.stay_primary);
        let stay_primary = self.is_primary()
            && new_role == MemberRole::Member
            && record.epoch == self.record.epoch.saturating_add(1)
            && record.members.primary_of(record.first_view) == self.cfg.replica
            && install_lsn.is_none()
            && !has_above;
        self.crossing = None;
        self.drop_transfer();
        self.verifying_notice = None;
        // Keep `Output::Proposed` active across the adopting superblock write
        // while staying primary so blob uploads cannot fall back to the old
        // member list alone before `finish_adoption` emits `Output::Members`.
        self.stop_acting_in_old_epoch_inner(stay_primary, out);
        if stay_primary && !self.proposed_emitted {
            self.proposed_emitted = true;
            out.push(Output::Proposed {
                epoch: self.record.epoch,
                members: Some(record.members.to_bytes()),
            });
        }
        if self.status != Status::Crossing {
            self.note_left_normal(now);
        }
        if self.status != Status::Crossing || (was_stay_primary && !stay_primary) {
            self.status = Status::Crossing;
            if !stay_primary {
                out.push(Output::Role {
                    epoch: self.record.epoch,
                    view: self.view,
                    role: Role::Recovering,
                });
            }
        }
        let base_at = self.log.base();
        let base_hash = self.log.base_hash().unwrap_or(0);
        if has_above {
            // Strict R4 order: cut everything above `commit_at` FIRST and wait for
            // `DiskDone::Done` before issuing the adopting superblock pair.
            let _ = self.log.truncate_after(commit_at);
            self.truncate_incarnations(commit_at);
            self.truncate_queued_at(commit_at);
            let _ = self.past.split_off(&(commit_at.saturating_add(1)));
            self.held = self.held.min(commit_at);
            self.cache.retain(|&first, _| first <= commit_at);
            self.cache_order.retain(|&first| first <= commit_at);
            let cut_seq = self.issue(
                DiskOp::Truncate { after: commit_at },
                Pending::Truncate,
                out,
            );
            self.adopting = Some(Adopting {
                record,
                record_bytes,
                new_role,
                commit_at,
                commit_hash,
                base_at,
                base_hash,
                clear_mark,
                phase: AdoptPhase::Cutting { cut_seq },
                install_lsn,
                stay_primary: false,
            });
        } else {
            self.adopting = Some(Adopting {
                record,
                record_bytes,
                new_role,
                commit_at,
                commit_hash,
                base_at,
                base_hash,
                clear_mark,
                phase: AdoptPhase::Writing { sb_seq: 0 },
                install_lsn,
                stay_primary,
            });
            self.issue_adoption_superblock(out);
        }
    }

    fn issue_adoption_superblock(&mut self, out: &mut Vec<Output>) {
        let Some(ad) = self.adopting.as_ref() else {
            return;
        };
        let (inc, inc_at) = self.log_incarnation();
        let adopted_voted_view = self
            .log
            .entries()
            .iter()
            .filter(|e| e.first > ad.record.q)
            .filter_map(|e| e.header.map(|h| h.view))
            .fold(ad.record.first_view, u64::max);
        let state = SuperblockState {
            cluster_id: self.cfg.cluster_id,
            partition: self.cfg.partition,
            view: ad.record.first_view,
            voted_view: adopted_voted_view,
            commit_lsn: Lsn(ad.commit_at),
            commit_chain_hash: ad.commit_hash,
            base: Lsn(ad.base_at),
            base_chain_hash: ad.base_hash,
            recovering: false,
            exposed: false,
            q_rec: 0,
            incarnation: inc,
            incarnation_at: inc_at,
            read_only_fence: self.superblock_read_only_fence(),
        };
        let next_mark = if ad.clear_mark || ad.new_role == MemberRole::Retired {
            AreaMark::None
        } else {
            self.mark
        };
        let rec = ad.record.clone();
        let raw = ad.record_bytes.clone();
        let role = ad.new_role;
        let resolved = !self.has_unresolved_incarnation_for_view(self.log.head().saturating_add(1))
            && !self.requires_noted_base();
        self.sb_incarnation = inc;
        self.sb_incarnation_at = inc_at;
        self.sb_incarnation_trusted = resolved || self.sb_incarnation_trusted;
        self.incarnations_taken_since_log_view.clear();
        self.pending_install_inc_check = None;
        self.desired_exposed = false;
        self.desired_q_rec = 0;
        self.max_sent_mem_ack = 0;
        self.last_mem_ack_at = None;
        self.not_exposed_noted = None;
        let sb_seq = self.write_superblock_with_area(state, rec, raw, next_mark, role, out);
        if let Some(ad) = self.adopting.as_mut() {
            ad.phase = AdoptPhase::Writing { sb_seq };
        }
    }

    fn reset_tables_for_members(&mut self, now: Nanos) {
        if self
            .rolling_upgrade
            .set_active_members(self.members.iter().map(|m| m.node))
            .is_some()
        {
            self.sb_deferred = true;
        }
        let n = self.members.len();
        self.acks = vec![0; n];
        self.acks_mem = vec![0; n];
        self.recovered = vec![0; n];
        self.rounds = vec![0; n];
        self.round = 0;
        self.leases = vec![0; n];
        self.heard = vec![now; n];
        self.peer_heard = vec![None; n];
        self.peer_low_water = vec![0; n];
        self.learner_low_water.clear();
        self.leader_low_water = 0;
        self.sent_low_water = 0;
        self.pending_change = None;
        self.open_entry = None;
        self.loading_open_entry = None;
        self.loading_learner_recovered = 0;
        self.proposed_emitted = false;
        self.continued_from = None;
        self.learner_named_marks.clear();
        self.sent.clear();
        self.blocked_since = None;
        self.promised_until = 0;
        self.kept_until = 0;
        self.primary_commit_mem = 0;
        self.wanted_mem = 0;
        self.wanted_q = 0;
        self.seen_round = 0;
        self.sent_ack = 0;
        self.sent_mem_ack = 0;
        self.echo = false;
        self.bound_noted = None;
        self.not_exposed_noted = None;
        self.lost_goal = None;
        if self.k_wait_noted {
            self.k_wait_noted = false;
            self.wait_reason = None;
        }
        self.v1_peers
            .retain(|&node| self.members.position_of_node(node).is_some());
        self.asking = None;
        self.sync = None;
        self.pair_recovery = None;
        self.probe = None;
        self.early.clear();
        self.barred = false;
        self.svc = 0;
        self.svc_sent = None;
        self.dvc_sent = None;
        self.dvcs = vec![None; n];
        self.install = None;
        self.view_inc_check = None;
        self.followed_view_incarnation = None;
        self.answers = vec![None; n];
        self.fetch.clear();
        self.arrived.clear();
        self.repairs.clear();
        self.slots = vec![Slot::Empty; n];
        self.snap_sent = vec![None; n];
        self.recorded = None;
        self.last_notice_sent.clear();
        self.last_notice_asked.clear();
    }

    fn finish_adoption(&mut self, now: Nanos, ad: Adopting, out: &mut Vec<Output>) {
        let mut notify = BTreeSet::new();
        for m in self.record.members.iter() {
            if m.node != self.cfg.replica {
                notify.insert(m.node);
            }
        }
        for m in ad.record.members.iter() {
            if m.node != self.cfg.replica {
                notify.insert(m.node);
            }
        }
        let old_epoch = self.record.epoch;
        let old_view = self.view;
        let stay_primary = ad.stay_primary;
        let old_commit = self.commit;
        self.crossing = None;
        self.verifying_notice = None;
        self.record = ad.record.clone();
        let _ = self
            .read_only_fence
            .advance_epoch(u64::from(self.record.epoch));
        self.durable_record = ad.record;
        self.notice_bytes = ad.record_bytes.clone();
        self.durable_notice_bytes = ad.record_bytes;
        self.has_whole_record = true;
        self.has_durable_area = true;
        self.members = self.record.members.clone();
        self.member_role = ad.new_role;
        self.durable_role = ad.new_role;
        self.me_pos = (ad.new_role == MemberRole::Member)
            .then(|| self.members.position_of(self.cfg.replica, self.stint))
            .flatten();
        if ad.clear_mark || ad.new_role == MemberRole::Retired {
            self.mark = AreaMark::None;
        }
        self.area_dirty = false;
        self.pending_mark = None;
        self.hint_only = false;
        self.wait_reason = None;
        self.anchored = ad.new_role == MemberRole::Member;
        self.desired_exposed = false;
        self.desired_q_rec = 0;
        self.max_sent_mem_ack = 0;
        self.last_mem_ack_at = None;
        self.lost_memory = false;
        self.lost_goal = None;
        self.not_exposed_noted = None;
        self.leadership_transfer = None;
        self.reset_tables_for_members(now);
        let _ = self
            .rolling_upgrade
            .set_active_members(self.members.iter().map(|m| m.node));
        // R8: view belongs to the epoch and may be lower than the old epoch's view.
        let adopted_voted_view = self
            .log
            .entries()
            .iter()
            .filter(|e| e.first > self.record.q)
            .filter_map(|e| e.header.map(|h| h.view))
            .fold(self.record.first_view, u64::max);
        self.view = if ad.stay_primary {
            self.record.first_view
        } else {
            adopted_voted_view
        };
        self.log_view = self.record.first_view;
        self.commit = self.commit.max(ad.commit_at);
        self.commit_mem = self.commit_mem.max(self.commit);
        self.primary_commit = self.commit;
        self.primary_commit_mem = self.commit_mem;
        self.view_head = self.commit;
        self.advance_held();
        if let Some(lsn) = ad.install_lsn {
            if lsn >= self.log.base().max(self.snapshot_needed_at.0) {
                self.snapshot_needed = false;
                self.snapshot_needed_at = Lsn::ZERO;
            }
            self.readable = self.readable.max(ad.base_at);
            self.base_after = self.done_seq;
            self.issue(DiskOp::Release { upto: ad.base_at }, Pending::Release, out);
            self.releasing = true;
            out.push(Output::Installed { lsn: Lsn(lsn) });
        }
        self.advance_readable();
        if self.commit > old_commit {
            out.push(Output::Committed {
                lsn: Lsn(self.commit),
            });
        }
        out.push(Output::Members {
            epoch: self.record.epoch,
            role: self.member_role,
            record: self.notice_bytes.clone(),
        });
        match self.member_role {
            MemberRole::Retired => {
                self.status = Status::Normal;
                self.left_normal_at = None;
                self.accept_loss = false;
                self.drop_transfer();
                self.snapshot_needed = false;
                self.snapshot_needed_at = Lsn::ZERO;
                self.checking = None;
                out.push(Output::Retired {
                    epoch: self.record.epoch,
                    record: self.notice_bytes.clone(),
                });
                out.push(Output::Role {
                    epoch: self.record.epoch,
                    view: self.view,
                    role: Role::Backup,
                });
            }
            MemberRole::Learner => {
                self.become_backup(now, out);
            }
            MemberRole::Member
                if !self.disk_stalled && self.primary_of(self.view) == self.cfg.replica =>
            {
                self.become_primary(now, out);
                if stay_primary {
                    self.continued_from = Some((old_epoch, old_view));
                }
            }
            MemberRole::Member => {
                self.become_backup(now, out);
            }
        }
        // Send the new epoch notice once to every node of both the old and new lists.
        let notice = self.notice_bytes.clone();
        for node in notify {
            self.send(
                node,
                Body::Epoch {
                    record: notice.clone(),
                },
                out,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn serve_read_only(
        &mut self,
        now: Nanos,
        from: u16,
        view: u64,
        view_member: bool,
        disk_member: bool,
        body: Body,
        out: &mut Vec<Output>,
    ) {
        match body {
            Body::HeadersRequest { after } if self.status != Status::Recovering => {
                self.on_headers_request(now, from, view, view_member, after, out);
            }
            Body::RepairRequest { first, hash } => {
                self.on_repair_request(now, from, view, view_member, disk_member, first, hash, out);
            }
            Body::SnapRequest { snap_lsn, offset } => {
                self.on_snap_request(
                    now,
                    from,
                    view,
                    view_member,
                    disk_member,
                    snap_lsn,
                    offset,
                    out,
                );
            }
            _ => {}
        }
    }

    fn can_serve_disk(&self, from: u16, is_member: bool) -> bool {
        self.can_serve_disk_inner(from, is_member, true)
    }

    fn can_serve_snap_read(&self, from: u16, is_member: bool) -> bool {
        self.can_serve_disk_inner(from, is_member, !self.streaming_snapshots)
    }

    fn can_serve_disk_inner(&self, from: u16, is_member: bool, needs_log_room: bool) -> bool {
        let cap = self.cfg.fetch_window * self.members.len();
        if self.disk_stalled || self.serving >= cap || (needs_log_room && !self.room()) {
            return false;
        }
        if is_member {
            return true;
        }
        let non_member_cap = (cap / 2).max(1);
        if self.serving >= non_member_cap {
            return false;
        }
        if self.non_member_serving.get(&from).copied().unwrap_or(0) > 0 {
            return false;
        }
        self.non_member_serving.len() < MAX_NON_MEMBER_SERVING
    }

    /// Enables or disables non-FIFO streaming snapshot mode.
    ///
    /// When enabled, snapshot read, write, and install operations bypass the
    /// log [`DiskOp`] queue and are collected via [`Replica::take_snap_ops`],
    /// with completions reported through [`Replica::snap_done`].
    pub fn set_streaming_snapshots(&mut self, enabled: bool) {
        self.streaming_snapshots = enabled;
    }

    /// Seeds a one-shot `(lsn, next_offset)` hint from durable receiver staging
    /// metadata so the first streaming snapshot request skips already-staged
    /// bytes. Passing `lsn == 0` or `next_offset == 0` clears any hint.
    pub fn set_resumed_transfer_hint(&mut self, lsn: u64, next_offset: u64) {
        self.resumed_transfer_hint = (lsn > 0 && next_offset > 0).then_some((lsn, next_offset));
    }

    /// Drains pending non-FIFO streaming snapshot operations into `out`.
    pub fn take_snap_ops(&mut self, out: &mut Vec<SnapOp>) {
        out.append(&mut self.snap_ops);
    }

    fn alloc_snap_req_id(&mut self) -> u64 {
        let id = self.next_snap_req_id;
        self.next_snap_req_id = self.next_snap_req_id.wrapping_add(1).max(1);
        id
    }

    fn emit_cancel_for_dropped_transfer(&mut self, prev: Option<Transfer>) {
        if let Some(t) = prev
            && self.streaming_snapshots
            && (t.id.is_some() || t.pending_write.is_some() || t.installing)
        {
            self.snap_ops.push(SnapOp::CancelReceive);
        }
    }

    fn drop_transfer(&mut self) {
        let prev = self.transfer.take();
        self.emit_cancel_for_dropped_transfer(prev);
    }

    /// Reports completion of a non-FIFO [`SnapOp`] emitted by
    /// [`Replica::take_snap_ops`].
    pub fn snap_done(&mut self, now: Nanos, done: SnapDone, out: &mut Vec<Output>) {
        self.last_now = self.last_now.max(now);
        if self.status == Status::Stopped {
            return;
        }
        self.check_noted_base();
        match done {
            SnapDone::Read {
                req_id,
                total,
                bytes,
            } => {
                let Some(read) = self.snap_reads.remove(&req_id) else {
                    self.record_anomaly("snap_done");
                    return;
                };
                self.chunk_read(
                    read.to,
                    read.lsn,
                    read.offset,
                    read.non_member,
                    total,
                    bytes,
                    out,
                );
            }
            SnapDone::Written {
                req_id,
                id,
                outcome,
            } => {
                let matches = self
                    .transfer
                    .as_ref()
                    .and_then(|t| (t.id == Some(id)).then_some(t.pending_write).flatten())
                    .filter(|&(pending_id, _)| pending_id == req_id);
                let Some((_, expected_end)) = matches else {
                    return;
                };
                match outcome {
                    SnapWriteOutcome::NeedOffset {
                        next_offset,
                        skipped_bytes,
                    } => {
                        if let Some(t) = self.transfer.as_mut() {
                            t.pending_write = None;
                            t.skipped_held |= skipped_bytes > 0;
                            t.idle = 0;
                            if next_offset > expected_end {
                                t.written = next_offset;
                                t.ahead.retain(|&off, _| off >= next_offset);
                                t.asked = None;
                            } else if next_offset < expected_end {
                                t.written = next_offset;
                                t.ahead.clear();
                                t.asked = None;
                            } else {
                                t.written = next_offset;
                            }
                        }
                    }
                    SnapWriteOutcome::ReadyToInstall => {
                        let install_req_id = self.alloc_snap_req_id();
                        if let Some(t) = self.transfer.as_mut() {
                            t.pending_write = None;
                            t.written = id.total;
                            t.ahead.clear();
                            t.asked = None;
                            t.idle = 0;
                            t.installing = true;
                            t.pending_install = Some(install_req_id);
                            self.snap_ops.push(SnapOp::Install {
                                req_id: install_req_id,
                                id,
                            });
                        }
                    }
                    SnapWriteOutcome::Refused => {
                        // Keep staging metadata on disk for retry on transient room/full refusal.
                        let local_repair = self.transfer.as_ref().is_some_and(|t| t.local_repair);
                        self.counters.transfers_restarted += 1;
                        self.transfer = None;
                        if local_repair {
                            self.note_snap_repair_retry(now);
                        }
                    }
                    SnapWriteOutcome::Failed => {
                        self.stop(out);
                        return;
                    }
                }
            }
            SnapDone::Installed {
                req_id,
                id,
                outcome,
            } => {
                let matches = self
                    .transfer
                    .as_ref()
                    .is_some_and(|t| t.id == Some(id) && t.pending_install == Some(req_id));
                if !matches {
                    return;
                }
                match outcome {
                    SnapInstallOutcome::Done => {
                        self.resumed_transfer_hint = None;
                        self.installed(now, id, out);
                    }
                    SnapInstallOutcome::Rewind { next_offset } => {
                        if let Some(t) = self.transfer.as_mut() {
                            t.pending_install = None;
                            t.installing = false;
                            t.written = next_offset;
                            t.ahead.clear();
                            t.asked = None;
                            t.idle = 0;
                        }
                    }
                    SnapInstallOutcome::Refused => {
                        // Keep staging metadata on disk for retry on transient room/full refusal.
                        let local_repair = self.transfer.as_ref().is_some_and(|t| t.local_repair);
                        self.counters.transfers_restarted += 1;
                        self.transfer = None;
                        if local_repair {
                            self.note_snap_repair_retry(now);
                        }
                    }
                    SnapInstallOutcome::Failed => {
                        self.stop(out);
                        return;
                    }
                }
            }
        }
        if !self.disk_stalled && self.sb_deferred && self.room() {
            self.sb_deferred = false;
            self.write_superblock(out);
        }
        self.progress(now, out);
    }

    fn account_non_member_read(&mut self, from: u16, is_member: bool) {
        if !is_member {
            *self.non_member_serving.entry(from).or_insert(0) += 1;
        }
    }

    fn release_non_member_read(&mut self, to: u16, non_member: bool) {
        if !non_member {
            return;
        }
        if let Some(count) = self.non_member_serving.get_mut(&to) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.non_member_serving.remove(&to);
            }
        }
    }

    /// Takes the report of the oldest disk operation not yet reported.
    pub fn disk_done(&mut self, now: Nanos, done: DiskDone, out: &mut Vec<Output>) {
        self.last_now = self.last_now.max(now);
        if self.status == Status::Stopped {
            return;
        }
        self.check_noted_base();
        let Some((seq, op)) = self.ops.pop_front() else {
            self.record_anomaly("disk_done");
            return;
        };
        self.done_seq = seq;
        if done == DiskDone::Failed {
            self.stop(out);
            return;
        }
        match op {
            Pending::Write => self.writes -= 1,
            Pending::Truncate => {
                self.writes -= 1;
                if self.adopting.as_ref().is_some_and(
                    |a| matches!(a.phase, AdoptPhase::Cutting { cut_seq } if cut_seq == seq),
                ) {
                    self.issue_adoption_superblock(out);
                }
            }
            Pending::Remove => {
                self.writes -= 1;
                if done != DiskDone::Done {
                    self.record_anomaly("disk_done");
                }
            }
            Pending::Overwrite {
                header,
                mark,
                inc_body,
                frame,
                view,
                from_peer,
            } => {
                self.writes -= 1;
                // Only the store's word that the batch there is another
                // one cuts anything.
                match done {
                    DiskDone::Done => self.written_over(
                        now,
                        header,
                        mark,
                        inc_body,
                        frame,
                        view,
                        Some(from_peer),
                        true,
                        out,
                    ),
                    DiskDone::Refused => self.written_over(
                        now,
                        header,
                        mark,
                        inc_body,
                        frame,
                        view,
                        Some(from_peer),
                        false,
                        out,
                    ),
                    _ => self.record_anomaly("overwrite_unexpected_disk_done"),
                }
            }
            Pending::OverwritePast {
                header,
                mark,
                frame,
                view,
                from_peer,
            } => {
                self.writes -= 1;
                match done {
                    DiskDone::Done => self.written_over_past(
                        now,
                        header,
                        mark,
                        frame,
                        view,
                        Some(from_peer),
                        true,
                        out,
                    ),
                    DiskDone::Refused => self.written_over_past(
                        now,
                        header,
                        mark,
                        frame,
                        view,
                        Some(from_peer),
                        false,
                        out,
                    ),
                    _ => self.record_anomaly("overwrite_past_unexpected_disk_done"),
                }
            }
            Pending::ReadBoundaryTime { first, hash, view } => {
                let bytes = match done {
                    DiskDone::Read(b) => b,
                    _ => None,
                };
                self.read_boundary_time_done(seq, first, hash, view, bytes);
            }
            Pending::Superblock(state, wire_versions) => {
                if matches!(done, DiskDone::Done)
                    && let Some(wv) = wire_versions
                {
                    self.rolling_upgrade.confirm_superblock_persisted(wv);
                }
                let prev = self.sb_durable;
                self.sb_durable = state;
                self.on_superblock_durable(now, prev, state);
            }
            Pending::SuperblockWithArea {
                state,
                role,
                record,
                record_bytes,
                wire_versions,
            } => {
                if matches!(done, DiskDone::Done)
                    && let Some(wv) = wire_versions
                {
                    self.rolling_upgrade.confirm_superblock_persisted(wv);
                }
                let prev = self.sb_durable;
                self.sb_durable = state;
                self.on_superblock_durable(now, prev, state);
                self.durable_role = role;
                self.durable_record = record;
                self.durable_notice_bytes = record_bytes;
                self.has_durable_area = true;
                self.has_whole_record = self.durable_record.epoch == self.record.epoch;
                let done_adopt = self.adopting.as_ref().is_some_and(
                    |a| matches!(a.phase, AdoptPhase::Writing { sb_seq } if sb_seq == seq),
                );
                if done_adopt && let Some(ad) = self.adopting.take() {
                    self.finish_adoption(now, ad, out);
                }
            }
            Pending::VerifyNotice {
                record,
                record_bytes,
                from,
                stint,
                from_crossing,
            } => {
                let bytes = match done {
                    DiskDone::Read(b) => b,
                    _ => None,
                };
                self.verify_notice_done(
                    now,
                    seq,
                    record,
                    record_bytes,
                    from,
                    stint,
                    from_crossing,
                    bytes,
                    out,
                );
            }
            Pending::LoadOpenEntry {
                epoch,
                first,
                hash,
                view,
            } => {
                let bytes = match done {
                    DiskDone::Read(b) => b,
                    _ => None,
                };
                self.load_open_entry_done(seq, epoch, first, hash, view, bytes, out);
            }
            Pending::Read { first, serve } => {
                let bytes = match done {
                    DiskDone::Read(b) => b,
                    _ => None,
                };
                self.read_done(seq, first, serve, bytes, out);
            }
            Pending::Release => self.releasing = false,
            Pending::SnapRead {
                to,
                lsn,
                offset,
                non_member,
            } => {
                let (total, bytes) = match done {
                    DiskDone::Chunk { total, bytes } => (total, bytes),
                    _ => (0, Bytes::new()),
                };
                self.chunk_read(to, lsn, offset, non_member, total, bytes, out);
            }
            Pending::SnapWrite => {
                if done == DiskDone::Refused
                    && let Some(t) = &self.transfer
                    && !t.installing
                {
                    // The store has no room for it.
                    let local_repair = t.local_repair;
                    self.counters.transfers_restarted += 1;
                    self.drop_transfer();
                    if local_repair {
                        self.note_snap_repair_retry(now);
                    }
                }
            }
            Pending::SnapInstall(id) => {
                if self.transfer.as_ref().is_some_and(|t| t.id == Some(id)) {
                    if done == DiskDone::Done {
                        self.installed(now, id, out);
                    } else {
                        // The store found it damaged: it is asked for again.
                        let local_repair = self.transfer.as_ref().is_some_and(|t| t.local_repair);
                        self.counters.transfers_restarted += 1;
                        self.drop_transfer();
                        if local_repair {
                            self.note_snap_repair_retry(now);
                        }
                    }
                }
            }
        }
        if !self.disk_stalled && self.sb_deferred && self.room() {
            self.sb_deferred = false;
            self.write_superblock(out);
        }
        self.progress(now, out);
    }

    /// Releases the front of the log up to `upto` at most: as far as a
    /// durable snapshot of the replica's standby, and whatever else reads
    /// the log, no longer need it. Only committed batches that the log can
    /// be read up to go, at most `release_step` of them at a time, never
    /// past what the log keeps for a peer catching up from it, and never
    /// past a read waiting for its barrier, whose answer names the position
    /// it sees. The superblock that says where the log now starts is
    /// written before their files are removed (D366). A replica that is not
    /// anchored releases too, under a superblock marked as recovering: its
    /// log can fill before it has brought it into line with its primary's,
    /// which it could then never do (D369, D386).
    ///
    /// What is kept for a peer is looked at first, whether or not anything
    /// is then released. A hold ends once its peer has asked nothing that
    /// kept it for the hold timeout, or once the log no longer holds its
    /// position. It gives way once its peer has asked for nothing new for
    /// the hold timeout, whatever it asks for: a peer that cannot use what
    /// it is sent does not keep the log from being released. It gives way
    /// too once the batches after it reach
    /// [`Config::catch_up_room_in_force`] or their bytes reach
    /// [`Config::catch_up_bytes`]. Where that room is 0, a hold keeps the
    /// log only for a peer that asked for a snapshot within an election
    /// timeout, and only while the log has room for a pipeline beside what
    /// it holds: past that, the log would come to refuse what its primary
    /// takes, and the peer takes a newer snapshot. Otherwise a release
    /// passes the hold over, releasing as it would without it, and the hold
    /// stays, to keep the log again at a later release where both are so
    /// again, unless the release passed its position. A hold that gives way
    /// is counted where its position is below what the release was asked
    /// for; a release that passes a hold over does not count it.
    pub fn release(&mut self, now: Nanos, upto: Lsn, out: &mut Vec<Output>) {
        self.last_now = self.last_now.max(now);
        if self.status == Status::Stopped
            || self.status == Status::Crossing
            || self.adopting.is_some()
            || self.pair_recovery.is_some()
            || self.snapshot_needed
        {
            return;
        }
        self.maybe_broadcast_low_water(out);
        let mut limit = upto.0.min(self.commit).min(self.readable);
        if let Some(q) = self.log.first_marked_after(self.durable_record.q) {
            limit = limit.min(q.saturating_sub(1));
        }
        let wanted = limit;
        let timeout = self.hold_timeout();
        for j in 0..self.slots.len() {
            let (need, heard, moved, snapshot, marks) = match self.slots[j] {
                Slot::Empty => continue,
                Slot::GaveWay { heard, .. } => {
                    if now >= heard.saturating_add(timeout) {
                        self.slots[j] = Slot::Empty;
                    }
                    continue;
                }
                Slot::Live {
                    need,
                    heard,
                    moved,
                    snapshot,
                    marks,
                } => (need, heard, moved, snapshot, marks),
            };
            if now >= heard.saturating_add(timeout) || need < self.log.base() {
                self.slots[j] = Slot::Empty;
                continue;
            }
            let keep = if now >= moved.saturating_add(timeout) {
                Keep::Yield
            } else {
                self.keep(need, self.asked_for_snapshot(now, snapshot))
            };
            match keep {
                Keep::Hold => limit = limit.min(need),
                Keep::Pass => {}
                Keep::Yield => {
                    self.slots[j] = Slot::GaveWay { heard, marks };
                    if need < wanted {
                        self.counters.holds_yielded += 1;
                    }
                }
            }
        }
        if self.disk_stalled || self.releasing || !self.room() {
            return;
        }
        if let Some(r) = self.reads.front() {
            limit = limit.min(r.lsn);
        }
        if limit <= self.log.base() || self.log.hash_at(self.commit).is_none() {
            return;
        }
        let end = self.log.index_after(limit).min(self.cfg.release_step);
        let Some(upto) = (0..end)
            .rev()
            .map(|i| self.log.get(i))
            .find(|e| e.hash.is_some())
            .map(|e| e.last)
        else {
            return;
        };
        let Some(gone) = self.log.release_to(upto) else {
            return;
        };
        self.release_incarnations(upto);
        self.counters.released += gone as u64;
        self.forget_released();
        if let Some(hash) = self.log.base_hash() {
            self.advance_recorded(upto, hash);
        }
        // A catch-up that stands below the new start goes on from it, as it
        // does when a snapshot moves the start. What was released is
        // committed, so this log equals its source's up to there, and the
        // source's headers of positions this log no longer holds would show
        // nothing but that they were released. An answer to what was asked
        // from below arrives for a position the catch-up no longer stands
        // at, and is dropped.
        if let (Some(s), Some(hash)) = (self.sync.as_mut(), self.log.base_hash()) {
            s.matched = s.matched.max(upto);
            if s.shown < upto {
                s.shown = upto;
                s.shown_hash = hash;
                s.asked = None;
            }
        }
        if self.write_superblock(out) {
            self.issue(DiskOp::Release { upto }, Pending::Release, out);
            self.releasing = true;
        }
        self.base_after = self.next_seq - 1;
    }

    /// Tells the replica that its standby holds a durable snapshot taken at
    /// `lsn`, the newest it has. A peer that needs what this replica
    /// released is sent it.
    pub fn snapshot_saved(&mut self, lsn: Lsn) {
        self.snapshot = self.snapshot.max(lsn.0);
        let required = self.log.base().max(self.snapshot_needed_at.0);
        if required > 0 && lsn.0 >= required {
            self.snapshot_needed = false;
            self.snapshot_needed_at = Lsn::ZERO;
        }
    }

    /// Resets the advertised local snapshot position to `lsn` after a standby
    /// discards a stale snapshot ahead of a committed incarnation boundary.
    pub fn reset_snapshot(&mut self, lsn: Lsn) {
        self.snapshot = lsn.0;
        if self.noted.is_some_and(|(prev, _)| prev > lsn) {
            self.noted = None;
            self.noted_list.clear();
            self.base_incarnation = (0, 0);
        }
        if self.log.base() > 0 && lsn.0 < self.log.base() {
            self.snapshot_needed = true;
        }
    }

    /// The newest durable snapshot position known to this replica (`Lsn::ZERO`
    /// if none is advertised).
    pub fn snapshot(&self) -> Lsn {
        Lsn(self.snapshot)
    }

    /// Tells the replica that its standby or keeper found no intact local
    /// snapshot at or above [`Replica::base`], so it must fetch a replacement
    /// snapshot from a peer before local state can resume (D376).
    ///
    /// Clears any locally advertised snapshot position so damaged files are
    /// never offered to peers, and begins or continues a peer snapshot
    /// transfer through the existing `SnapRequest` / `InstallSnap` path.
    /// Returns `false` when no peer snapshot recovery is possible (for
    /// example, a single-node group, a stopped or retired replica, or a log
    /// whose base is still `0`).
    pub fn need_snapshot(&mut self, now: Nanos, out: &mut Vec<Output>) -> bool {
        self.last_now = self.last_now.max(now);
        if self.log.base() == 0
            || !self.has_peers()
            || self.member_role == MemberRole::Retired
            || self.status == Status::Stopped
            || self.idle
        {
            return false;
        }
        self.snapshot = 0;
        self.snapshot_needed = true;
        if self.transfer.is_none()
            && self.status != Status::Crossing
            && self.adopting.is_none()
            && now >= self.snap_repair_wait_until
        {
            self.start_local_snapshot_repair(now);
            self.transfer_progress(now, out);
        }
        true
    }

    /// Requests a peer snapshot at or past `min_lsn`, even when
    /// [`Replica::base`] is still `0` (for example, so a live group member
    /// behind a cryptographic erasure at `q` installs a peer snapshot past `q`
    /// instead of replaying across a destroyed key).
    ///
    /// Returns `false` if `min_lsn == Lsn::ZERO` or if no peer transfer can be
    /// started (single-node group, stopped, retired, or idle).
    pub fn need_snapshot_at(&mut self, min_lsn: Lsn, now: Nanos, out: &mut Vec<Output>) -> bool {
        self.last_now = self.last_now.max(now);
        if min_lsn == Lsn::ZERO
            || !self.has_peers()
            || self.member_role == MemberRole::Retired
            || self.status == Status::Stopped
            || self.idle
        {
            return false;
        }
        self.snapshot = 0;
        self.snapshot_needed = true;
        self.snapshot_needed_at = self.snapshot_needed_at.max(min_lsn);
        let required = self.log.base().max(self.snapshot_needed_at.0);
        if let Some(t) = self.transfer.as_mut()
            && t.local_repair
            && !t.installing
            && t.need < required
        {
            if t.id.is_some_and(|id| id.lsn < required) {
                self.drop_transfer();
            } else {
                t.need = required;
            }
        }
        if self.transfer.is_none()
            && self.status != Status::Crossing
            && self.adopting.is_none()
            && now >= self.snap_repair_wait_until
        {
            self.start_local_snapshot_repair(now);
            self.transfer_progress(now, out);
        }
        true
    }

    /// Whether the replica is currently waiting for a peer replacement
    /// snapshot requested via [`Replica::need_snapshot`] or
    /// [`Replica::need_snapshot_at`].
    pub fn needs_snapshot(&self) -> bool {
        self.snapshot_needed
    }

    /// Minimum snapshot LSN requested via [`Replica::need_snapshot_at`], or
    /// `Lsn::ZERO` when none is set.
    pub fn snapshot_needed_at(&self) -> Lsn {
        self.snapshot_needed_at
    }

    /// Sets the oldest log position this replica could still need to replay
    /// from its own retained checkpoints or snapshots.
    ///
    /// Backups report this floor to their primary in `PrepareOk` (peer
    /// protocol version 2+); the primary aggregates it across all group
    /// members in [`Replica::replay_low_water`].
    pub fn set_local_replay_floor(&mut self, floor: Lsn) {
        self.local_replay_floor = floor;
        if self.is_primary() {
            self.sent_low_water = self.sent_low_water.min(floor.0);
        }
    }

    /// The oldest log position this replica last reported via
    /// [`Replica::set_local_replay_floor`].
    pub fn local_replay_floor(&self) -> Lsn {
        self.local_replay_floor
    }

    /// The replay low-water mark last known to this replica for `node` in the
    /// current view (`self.local_replay_floor()` for itself, `Lsn::ZERO` for a
    /// peer that has not yet reported to this primary, or `None` if `node` is
    /// not a tracked member or learner).
    pub fn member_replay_low_water(&self, node: u16) -> Option<Lsn> {
        if node == self.cfg.replica {
            return Some(self.local_replay_floor);
        }
        if let Some(pos) = self.members.position_of_node(node) {
            return Some(Lsn(self.peer_low_water[pos]));
        }
        self.learner_low_water.get(&node).copied().map(Lsn)
    }

    /// The partition's aggregated replay low-water mark: the minimum replay
    /// floor across this replica and every voting member (plus any active
    /// incoming learner) in the current view.
    ///
    /// Returns `Lsn::ZERO` whenever any peer has not yet reported a mark to
    /// **this** primary (for example, right after a view change or primary
    /// failover), or on a non-primary that is idle, outside `Status::Normal`,
    /// or has not yet received a `LowWater` broadcast from the current view's
    /// primary. On a normal non-idle backup once the current view's primary has
    /// broadcast a `LowWater` mark, returns
    /// `min(leader_low_water, local_replay_floor)`. On a single-node group
    /// while leading, returns this replica's own
    /// [`Replica::local_replay_floor`].
    pub fn replay_low_water(&self) -> Lsn {
        if !self.is_primary() {
            if self.status == Status::Normal && !self.idle && self.leader_low_water > 0 {
                return Lsn(self.leader_low_water.min(self.local_replay_floor.0));
            }
            return Lsn::ZERO;
        }
        let mut min_lw = self.local_replay_floor.0;
        for j in 0..self.members.len() {
            if Some(j) == self.me_pos {
                continue;
            }
            min_lw = min_lw.min(self.peer_low_water[j]);
        }
        if let Some(learner) = self
            .pending_change
            .as_ref()
            .and_then(|p| p.learner.as_ref())
        {
            let lw = self
                .learner_low_water
                .get(&learner.node)
                .copied()
                .unwrap_or(0);
            min_lw = min_lw.min(lw);
        }
        if let Some(extra) = self.open_entry.as_ref().and_then(|o| o.extra.as_ref()) {
            let lw = self
                .learner_low_water
                .get(&extra.node)
                .copied()
                .unwrap_or(0);
            min_lw = min_lw.min(lw);
        }
        Lsn(min_lw)
    }

    /// Enables or disables [`Body::LowWater`] broadcasts from this replica when
    /// leading, according to whether the partition's erasure gate tracks any
    /// cryptographic erasures.
    pub fn set_want_low_water(&mut self, want: bool, out: &mut Vec<Output>) {
        self.want_low_water = want;
        if want {
            self.maybe_broadcast_low_water(out);
        }
    }

    /// Broadcasts [`Body::LowWater`] to version-2+ group peers whenever an
    /// erasure gate wants low-water notices and this primary's aggregated
    /// [`Replica::replay_low_water`] advances above the last broadcast value in
    /// the current view.
    fn maybe_broadcast_low_water(&mut self, out: &mut Vec<Output>) {
        if !self.want_low_water || !self.is_primary() || !self.v1_peers.is_empty() {
            return;
        }
        let lw = self.replay_low_water().0;
        if lw <= self.sent_low_water {
            return;
        }
        self.sent_low_water = lw;
        for j in 0..self.members.len() {
            if Some(j) == self.me_pos {
                continue;
            }
            let peer = self.members.as_slice()[j].node;
            if !self.v1_peers.contains(&peer) {
                self.send(peer, Body::LowWater { low_water: lw }, out);
            }
        }
        if let Some(learner) = self
            .pending_change
            .as_ref()
            .and_then(|p| p.learner.as_ref())
            .map(|l| l.node)
            && !self.v1_peers.contains(&learner)
        {
            self.send(learner, Body::LowWater { low_water: lw }, out);
        }
        if let Some(extra) = self
            .open_entry
            .as_ref()
            .and_then(|o| o.extra.as_ref())
            .map(|e| e.node)
            && !self.v1_peers.contains(&extra)
        {
            self.send(extra, Body::LowWater { low_water: lw }, out);
        }
    }

    /// Partition number this replica belongs to.
    pub fn partition(&self) -> PartitionId {
        self.cfg.partition
    }

    /// Configured cryptographic erasure deadline ([`Config::erase_deadline`]).
    pub fn erase_deadline(&self) -> Nanos {
        self.cfg.erase_deadline
    }

    /// Sets the wall-clock time in milliseconds since the Unix epoch from the
    /// replica's driver (the system clock in the runtime, or the simulated
    /// clock in simulation). The replica never reads an operating-system clock
    /// itself.
    pub fn set_wall(&mut self, wall_ms: u64) {
        self.wall_ms = wall_ms;
    }

    /// The last wall-clock reading passed through [`Replica::set_wall`], in
    /// milliseconds since the Unix epoch.
    pub fn wall_ms(&self) -> u64 {
        self.wall_ms
    }

    /// Notes the durable snapshot position `lsn`, its partition record clock
    /// `time` (`Core.at`), and its incarnation boundary list `(j, H_j, T)`.
    ///
    /// Drivers call this at open before the replica's first step, after each
    /// durable snapshot save, and after each installed snapshot. Derives the
    /// log base's incarnation `(j + 1, T)` from the last entry with `H_j`
    /// strictly below the log's base, or `(0, 0)` when no entry precedes it.
    pub fn note_time(&mut self, lsn: Lsn, time: Timestamp, list: &[(u32, Lsn, u64)]) {
        if self.noted.is_some_and(|(prev, _)| lsn < prev) {
            let new_inc = list
                .last()
                .map_or(0, |&(ended, _, _)| ended.saturating_add(1));
            let prev_inc = self
                .noted_list
                .last()
                .map_or(0, |&(ended, _, _)| ended.saturating_add(1));
            let advances_or_diverges = new_inc > prev_inc || !self.noted_list.starts_with(list);
            if !advances_or_diverges {
                return;
            }
        }
        self.noted = Some((lsn, time));
        self.noted_list = list.to_vec();
        let base = self.log.base();
        self.base_incarnation = Self::incarnation_from_list(list, base);
        if let Some((inst_base, prev_at_base, prev_head)) = self.pending_install_inc_check
            && lsn.0 >= inst_base
        {
            self.pending_install_inc_check = None;
            let at_inst = Self::incarnation_from_list(list, inst_base);
            if at_inst != prev_at_base || at_inst != prev_head {
                self.incarnations_taken_since_log_view.insert(inst_base);
            }
        }
        if let Some(inst) = self.install.as_mut()
            && inst.head == base
            && lsn.0 == base
            && let Some(w) = inst.waiver.as_mut()
            && w.boundary_time.is_none()
        {
            w.boundary_time = Some(time);
            w.reading_time = false;
        }
    }

    /// The latest `(lsn, time)` recorded by [`Replica::note_time`], if any.
    pub fn noted_time(&self) -> Option<(Lsn, Timestamp)> {
        self.noted
    }

    /// The log base's `(incarnation, decided_at_ms)` derived from the snapshot
    /// incarnation list handed to [`Replica::note_time`].
    pub fn base_incarnation(&self) -> (u32, u64) {
        self.base_incarnation
    }

    fn check_noted_base(&mut self) {
        if self.log.base() > 0 && self.noted.is_none_or(|(lsn, _)| lsn.0 < self.log.base()) {
            self.counters.unnoted_base += 1;
        }
    }

    /// Committed cluster-wide read-only write fence state on this replica.
    pub fn read_only_fence(&self) -> &ReadOnlyFence {
        &self.read_only_fence
    }

    /// Effective [`ReadOnlyFence`] combining the committed fence with any
    /// uncommitted fence or unfence entries currently in this replica's log.
    pub fn effective_fence(&self) -> ReadOnlyFence {
        let mut eff = self.read_only_fence.clone();
        let _ = eff.advance_epoch(u64::from(self.record.epoch));
        for &(fenced, epoch) in self.pending_fences.values() {
            Self::apply_fence_transition(&mut eff, fenced, epoch);
        }
        eff
    }

    /// Effective fenced epoch combining the committed fence with any uncommitted
    /// fence or unfence entries currently in this replica's log.
    pub fn effective_fenced_epoch(&self) -> Option<u64> {
        self.effective_fence().fenced_epoch()
    }

    fn superblock_read_only_fence(&self) -> SuperblockReadOnlyFence {
        SuperblockReadOnlyFence::new(
            self.read_only_fence.current_epoch(),
            self.read_only_fence.is_fenced(),
        )
    }

    fn apply_fence_transition(target: &mut ReadOnlyFence, fenced: bool, epoch: u64) {
        if fenced {
            let _ = target.fence_read_only(epoch);
        } else {
            let _ = target.unfence(epoch);
        }
    }

    fn parse_record_fence_transition(rec: &[u8]) -> Result<Option<(bool, u64)>, &'static str> {
        if rec.first() != Some(&1) || rec.get(1) != Some(&RECORD_FLAG_SYSTEM) {
            return Ok(None);
        }
        let view = RecordView::parse(rec).map_err(|_| "malformed system record")?;
        let Some(sys) = view.system else {
            return Ok(None);
        };
        if sys.kind() != SYSTEM_KIND_READ_ONLY_FENCE {
            return Ok(None);
        }
        let mut found = None;
        for (key, end) in sys.entries() {
            let (fenced, epoch) =
                decode_read_only_fence_key(key).ok_or("malformed read-only fence system key")?;
            if end != Timestamp(0) {
                if found.is_some() {
                    return Err("read-only fence system record holds multiple live keys");
                }
                found = Some((fenced, epoch));
            }
        }
        match found {
            Some(v) => Ok(Some(v)),
            None => Err("read-only fence system record holds no live key"),
        }
    }

    fn note_frame_fences(&mut self, first: u64, frame: &[u8]) -> bool {
        let Ok((h, mark)) = decode_replica_batch_header_mark(frame) else {
            return false;
        };
        if mark != BatchMark::Plain || h.first.0 != first {
            return false;
        }
        let prev = self.superblock_read_only_fence();
        for (idx, rec) in batch_records(frame).enumerate() {
            let lsn = first.saturating_add(idx as u64);
            if let Ok(Some((fenced, epoch))) = Self::parse_record_fence_transition(rec) {
                if lsn <= self.commit {
                    Self::apply_fence_transition(&mut self.read_only_fence, fenced, epoch);
                    let _ = self
                        .read_only_fence
                        .advance_epoch(u64::from(self.record.epoch));
                } else if lsn <= self.log.head() {
                    self.pending_fences.insert(lsn, (fenced, epoch));
                }
            }
        }
        self.superblock_read_only_fence() != prev
    }

    /// Scans a single WAL record read from disk at startup so any committed or
    /// prepared [`SYSTEM_KIND_READ_ONLY_FENCE`] record above `base` is reflected
    /// in `read_only_fence` and `pending_fences` immediately.
    pub fn note_boot_record(&mut self, lsn: Lsn, raw: &[u8], out: &mut Vec<Output>) {
        if lsn.0 <= self.log.base() || lsn.0 > self.log.head() {
            return;
        }
        let prev = self.superblock_read_only_fence();
        if let Ok(Some((fenced, epoch))) = Self::parse_record_fence_transition(raw) {
            if lsn.0 <= self.commit {
                Self::apply_fence_transition(&mut self.read_only_fence, fenced, epoch);
                let _ = self
                    .read_only_fence
                    .advance_epoch(u64::from(self.record.epoch));
            } else {
                self.pending_fences.insert(lsn.0, (fenced, epoch));
            }
        }
        if self.superblock_read_only_fence() != prev && self.anchored && !self.sb.recovering {
            self.write_superblock(out);
        }
    }

    /// Scans an intact WAL batch read from disk at startup so any committed or
    /// prepared [`SYSTEM_KIND_READ_ONLY_FENCE`] record above `base` is reflected
    /// in `read_only_fence` and `pending_fences` immediately.
    pub fn note_boot_batch(&mut self, first: u64, frame: &[u8], out: &mut Vec<Output>) {
        if first <= self.log.base() || first > self.log.head() {
            return;
        }
        if self.note_frame_fences(first, frame) && self.anchored && !self.sb.recovering {
            self.write_superblock(out);
        }
    }

    /// Appends a cluster-wide read-only fence record at `fence_epoch` as a
    /// durable VSR batch on this primary.
    pub fn submit_read_only_fence(
        &mut self,
        fence_epoch: u64,
        out: &mut Vec<Output>,
    ) -> Result<Lsn, Refusal> {
        let key = encode_read_only_fence_key(true, fence_epoch);
        let at = Timestamp(self.wall_ms.saturating_mul(1_000_000));
        let mut raw = Vec::with_capacity(32);
        put_system_record(
            &mut raw,
            at,
            SYSTEM_KIND_READ_ONLY_FENCE,
            &[(&key, Timestamp(u64::MAX))],
        )
        .map_err(|e| Refusal::new(RefusalCode::BadMessage, e.to_string()))?;
        let mut records = Records::new();
        records.push(&raw);
        self.submit_with_promise(&records, Promise::Durable, out)
    }

    /// Appends a cluster-wide unfence record at strictly higher `new_epoch` as a
    /// durable VSR batch on this primary.
    pub fn submit_unfence(
        &mut self,
        new_epoch: u64,
        out: &mut Vec<Output>,
    ) -> Result<Lsn, Refusal> {
        let key = encode_read_only_fence_key(false, new_epoch);
        let at = Timestamp(self.wall_ms.saturating_mul(1_000_000));
        let mut raw = Vec::with_capacity(32);
        put_system_record(
            &mut raw,
            at,
            SYSTEM_KIND_READ_ONLY_FENCE,
            &[(&key, Timestamp(u64::MAX))],
        )
        .map_err(|e| Refusal::new(RefusalCode::BadMessage, e.to_string()))?;
        let mut records = Records::new();
        records.push(&raw);
        self.submit_with_promise(&records, Promise::Durable, out)
    }

    /// Restores committed read-only fence state `(current_epoch, fenced)` from a
    /// verified snapshot and persists it to the superblock when strictly newer
    /// in the total `(epoch, fenced)` order.
    pub fn restore_read_only_fence(
        &mut self,
        current_epoch: u64,
        fenced: bool,
        out: &mut Vec<Output>,
    ) {
        let cur = (
            self.read_only_fence.current_epoch(),
            self.read_only_fence.is_fenced(),
        );
        if (current_epoch, fenced) <= cur {
            return;
        }
        let prev = self.superblock_read_only_fence();
        if fenced {
            let _ = self.read_only_fence.fence_read_only(current_epoch);
        } else {
            let _ = self.read_only_fence.unfence(current_epoch);
        }
        let _ = self
            .read_only_fence
            .advance_epoch(u64::from(self.record.epoch));
        if self.superblock_read_only_fence() != prev && self.anchored && !self.sb.recovering {
            self.write_superblock(out);
        }
    }

    /// Appends `records` as one batch asking for [`Promise::Durable`] (no early
    /// memory acknowledgement requested), if this replica is the primary.
    /// Returns the position of the last record. The batch is committed
    /// once [`Output::Committed`] reaches that position and the chain hash
    /// there is still the one [`Replica::hash_at`] gives now.
    pub fn submit(&mut self, records: &Records, out: &mut Vec<Output>) -> Result<Lsn, Refusal> {
        self.submit_with_promise(records, Promise::Durable, out)
    }

    /// Appends `records` as one batch under `promise`, if this replica is the
    /// primary. When `promise` is [`Promise::Replicated`] and
    /// [`Replica::memory_acks_active`] is `true`, the outgoing `Prepare` asks
    /// voting backups for an immediate memory acknowledgement (`want = Q`).
    /// Otherwise `want` is `0`.
    ///
    /// While `commit_mem` leads the durable `commit` point,
    /// [`Promise::Replicated`] appends that would exceed `max_unsynced_bytes`
    /// or arrive after `max_unsynced_age` from the oldest uncommitted batch
    /// are refused immediately with [`RefusalCode::Overloaded`].
    /// [`Promise::Durable`] appends continue to pipeline up to `pipeline`
    /// while the memory commit point remains capped by the backlog bound.
    /// `pipeline` always counts from the durable `commit` point.
    pub fn submit_with_promise(
        &mut self,
        records: &Records,
        promise: Promise,
        out: &mut Vec<Output>,
    ) -> Result<Lsn, Refusal> {
        if self.adopting.as_ref().is_some_and(|a| a.stay_primary) {
            return Err(Refusal::overloaded(1));
        }
        if !self.is_primary() || (self.disk_stalled && self.has_peers()) {
            return Err(self.not_leader());
        }
        if self.log.has_marked_after(self.commit.max(self.record.q))
            || self.adopting.is_some()
            || self.leadership_transfer.is_some()
            || self
                .pending_change
                .as_ref()
                .is_some_and(|p| p.holding_since.is_some())
        {
            return Err(Refusal::overloaded(1));
        }
        if records.is_empty() {
            return Err(Refusal::new(RefusalCode::BadMessage, "an empty batch"));
        }
        let mut eff_fence = self.effective_fence();
        let mut has_fence_record = false;
        for i in 0..records.len() {
            let rec = records.get(i);
            if rec.first() == Some(&1)
                && rec.get(1) == Some(&RECORD_FLAG_INCARNATION)
                && RecordView::parse(rec).is_ok_and(|v| v.incarnation.is_some())
            {
                return Err(Refusal::new(
                    RefusalCode::Forbidden,
                    "incarnation records are placed only by the view-change collector",
                ));
            }
            match Self::parse_record_fence_transition(rec) {
                Ok(Some((fenced, epoch))) => {
                    has_fence_record = true;
                    if fenced {
                        eff_fence
                            .fence_read_only(epoch)
                            .map_err(FenceEpochError::to_refusal)?;
                    } else {
                        eff_fence
                            .unfence(epoch)
                            .map_err(FenceEpochError::to_refusal)?;
                    }
                }
                Ok(None) => {
                    if let Err(err) = eff_fence.check_write() {
                        let _ = self.read_only_fence.check_client_command();
                        return Err(err.to_refusal());
                    }
                }
                Err(msg) => return Err(Refusal::new(RefusalCode::BadMessage, msg)),
            }
        }
        let promise = if has_fence_record {
            Promise::Durable
        } else {
            promise
        };
        let len = batch_len(records);
        if len > self.cfg.max_batch_bytes {
            return Err(Refusal::new(
                RefusalCode::TooLarge,
                "the batch is larger than a replica takes",
            ));
        }
        let uncommitted = self.log.len() - self.log.index_after(self.commit);
        if uncommitted >= self.cfg.pipeline
            || self.log.len() >= self.cfg.max_batches
            || !self.room()
        {
            return Err(Refusal::overloaded(1));
        }
        if let MemoryAcks::On {
            max_unsynced_bytes,
            max_unsynced_age,
            ..
        } = self.cfg.memory_acks
            && promise == Promise::Replicated
            && self.memory_acks_active()
            && self.commit_mem > self.commit
            && self.memory_backlog_exceeded(len as u64, max_unsynced_bytes, max_unsynced_age)
        {
            self.counters.memory_backlog_refused += 1;
            return Err(Refusal::overloaded(1));
        }
        let head = self.log.head();
        let Some(parent) = self.log.hash_at(head) else {
            self.record_anomaly("submit_with_promise");
            return Err(Refusal::new(
                RefusalCode::Internal,
                "the log's head has no chain hash",
            ));
        };
        let mut buf = Vec::with_capacity(len);
        encode_batch(&mut buf, Lsn(head + 1), self.view, parent, records);
        let frame = Bytes::from(buf);
        let h = decode_batch_header(&frame)
            .map_err(|_| Refusal::new(RefusalCode::Internal, "a new batch failed its checks"))?;
        self.append(h, frame.clone(), out);
        self.batches_appended = self.batches_appended.saturating_add(1);
        let has_uncommitted_inc = self.log.first_incarnation_after(self.commit).is_some();
        let want = if promise != Promise::Replicated || has_uncommitted_inc {
            0
        } else if let Some(q) = self.active_memory_quorum() {
            self.wanted_mem = self.wanted_mem.max(h.last().0);
            self.wanted_q = if self.wanted_q == 0 {
                q
            } else {
                self.wanted_q.min(q)
            };
            self.ensure_exposed(q, out);
            if self.mem_ready() && !self.exposed_for(q) {
                self.note_not_exposed(h.last().0);
            }
            q
        } else {
            if self.cfg.memory_acks.is_on() && !self.v1_peers.is_empty() {
                self.counters.memory_fallback_peer_version += 1;
            }
            0
        };
        let commit = self.commit;
        let commit_mem = self.wire_commit_mem();
        let body = Body::Prepare {
            commit,
            commit_mem,
            want,
            frame,
        };
        self.send_all_with_learner(body, out);
        Ok(h.last())
    }

    /// Requests replicated-memory acknowledgements through `upto` when an
    /// already-submitted plain batch was sent with `want = 0` and a later
    /// [`Promise::Replicated`] batch is now waiting behind it.
    ///
    /// Does nothing when this replica is not primary, when memory
    /// acknowledgements are inactive, when a control or incarnation entry
    /// blocks memory commitment, when the unsynced backlog bound is already
    /// reached, or when `wanted_mem` already covers `upto`.
    pub fn want_memory(&mut self, upto: Lsn, out: &mut Vec<Output>) {
        if !self.is_primary() || !self.memory_acks_active() {
            return;
        }
        if self.log.has_marked_after(self.commit.max(self.record.q))
            || self.adopting.is_some()
            || self.leadership_transfer.is_some()
            || self.log.first_incarnation_after(self.commit).is_some()
        {
            return;
        }
        let target = self.control_cap(upto.0.min(self.log.head()));
        if target <= self.commit_mem || target <= self.wanted_mem {
            return;
        }
        if let MemoryAcks::On {
            max_unsynced_bytes,
            max_unsynced_age,
            ..
        } = self.cfg.memory_acks
            && self.commit_mem > self.commit
            && self.memory_backlog_exceeded(0, max_unsynced_bytes, max_unsynced_age)
        {
            return;
        }
        let Some(q) = self.active_memory_quorum() else {
            return;
        };
        let Some(i) = self.log.index_holding(target) else {
            return;
        };
        let e = self.log.get(i);
        if e.mark.is_control() {
            return;
        }
        let first = e.first;
        let last = e.last;
        let Some(hash) = e.hash else {
            return;
        };
        let Some(frame) = self
            .cache
            .get(&first)
            .and_then(|(ch, frame)| (*ch == hash).then(|| frame.clone()))
        else {
            return;
        };
        self.wanted_mem = self.wanted_mem.max(last);
        self.wanted_q = if self.wanted_q == 0 {
            q
        } else {
            self.wanted_q.min(q)
        };
        self.ensure_exposed(q, out);
        if self.mem_ready() && !self.exposed_for(q) {
            self.note_not_exposed(last);
        }
        let commit = self.commit;
        let commit_mem = self.wire_commit_mem();
        let body = Body::Prepare {
            commit,
            commit_mem,
            want: q,
            frame,
        };
        self.send_all_with_learner(body, out);
        self.try_commit(self.last_now, out);
    }

    /// Initiates a graceful leadership transfer to `target` without new peer
    /// wire tags: stops accepting new writes (`Overloaded`), probes and drains
    /// committed batches until `target` durably acknowledges up to the log
    /// head, and then moves to the smallest view strictly above the current
    /// view mapped to `target` via `StartViewChange`.
    ///
    /// If `target` fails to catch up and answer within
    /// [`Config::transfer_timeout_in_force`], the transfer aborts cleanly and
    /// this primary resumes taking writes.
    pub fn transfer_leadership(
        &mut self,
        target: u16,
        now: Nanos,
        out: &mut Vec<Output>,
    ) -> Result<TransferStatus, TransferError> {
        self.last_now = self.last_now.max(now);
        if self.status != Status::Normal
            || !self.is_primary()
            || (self.disk_stalled && self.has_peers())
            || self.member_role != MemberRole::Member
            || !self.anchored
            || self.adopting.is_some()
            || self.crossing.is_some()
            || self.idle
        {
            return Err(TransferError::NotPrimary);
        }
        if self.leadership_transfer.is_some() {
            return Err(TransferError::Busy);
        }
        if target == self.cfg.replica {
            return Ok(TransferStatus::AlreadyLeader);
        }
        if self.pending_change.is_some()
            || self.open_entry.is_some()
            || self.loading_open_entry.is_some()
            || self.log.has_marked_after(self.commit.max(self.record.q))
        {
            return Err(TransferError::ChangeInProgress);
        }
        let Some(target_pos) = self.members.position_of_node(target) else {
            return Err(TransferError::UnknownTarget);
        };
        let Some(next_view) = self.next_view_for_pos(target_pos) else {
            return Err(TransferError::ViewExhausted);
        };
        // Send an immediate heartbeat so `target` answers with a fresh
        // `PrepareOk` carrying `probe_round` (and begins fetching any tail it
        // lacks) without waiting for the next heartbeat interval.
        self.heartbeat(now, out);
        self.leadership_transfer = Some(LeadershipTransfer {
            target,
            target_pos,
            next_view,
            probe_round: self.round,
            started_at: now,
        });
        self.counters.leadership_transfers_started += 1;
        Ok(TransferStatus::Started {
            target,
            view: next_view,
        })
    }

    /// Cancels an active graceful leadership transfer drain on this primary,
    /// resuming normal write admission immediately. Returns whether a transfer
    /// was active.
    pub fn cancel_transfer(&mut self) -> bool {
        self.leadership_transfer.take().is_some()
    }

    /// The target node of an active leadership transfer drain, if any.
    pub fn transferring_to(&self) -> Option<u16> {
        self.leadership_transfer.map(|lt| lt.target)
    }

    /// Steps an active primary in a multi-replica group down to `(view + 1,
    /// Status::ViewChange)`, incrementing `step_downs` and emitting the normal
    /// superblock and role-transition outputs without marking the disk stalled.
    ///
    /// Returns `false` on non-primaries, single-member groups, or stopped/idle
    /// replicas.
    pub fn give_up_leadership(&mut self, now: Nanos, out: &mut Vec<Output>) -> bool {
        self.last_now = self.last_now.max(now);
        if self.status != Status::Normal
            || !self.is_primary()
            || !self.has_peers()
            || self.member_role != MemberRole::Member
            || self.idle
        {
            return false;
        }
        self.leadership_transfer = None;
        let old_view = self.view;
        if self.raise(now, out) {
            self.counters.step_downs += 1;
            self.push_event(ReplicaEvent::PrimarySteppedDown {
                view: old_view,
                reason: "give_up_leadership",
            });
            return true;
        }
        false
    }

    /// Smallest view strictly above `self.view` whose primary is the member at
    /// position `target_pos`, or `None` if past [`LAST_VIEW`].
    fn next_view_for_pos(&self, target_pos: usize) -> Option<u64> {
        let n = self.members.len() as u64;
        if n == 0 || target_pos >= self.members.len() {
            return None;
        }
        let start = self.view.checked_add(1)?;
        let rem = start % n;
        let want = target_pos as u64;
        let delta = (want + n - rem) % n;
        let view = start.checked_add(delta)?;
        (view <= LAST_VIEW).then_some(view)
    }

    /// Advances an active leadership transfer drain: aborts on timeout, or
    /// steps into `next_view` once every batch is durably committed and
    /// acknowledged by `target` on a round sent after the transfer started.
    fn leadership_transfer_progress(&mut self, now: Nanos, out: &mut Vec<Output>) {
        let Some(lt) = self.leadership_transfer else {
            return;
        };
        if self.status != Status::Normal
            || !self.is_primary()
            || self.adopting.is_some()
            || self.crossing.is_some()
        {
            self.leadership_transfer = None;
            return;
        }
        let limit = self.cfg.transfer_timeout_in_force();
        if now >= lt.started_at.saturating_add(limit) {
            self.leadership_transfer = None;
            self.counters.leadership_transfers_timed_out += 1;
            return;
        }
        let head = self.log.head();
        let caught_up = self.writes == 0
            && self.commit >= head
            && self.commit >= self.commit_mem
            && self.acks.get(lt.target_pos).copied().unwrap_or(0) >= head
            && self.rounds.get(lt.target_pos).copied().unwrap_or(0) >= lt.probe_round;
        if caught_up {
            let next_view = lt.next_view;
            self.leadership_transfer = None;
            self.counters.leadership_transfers_handed_off += 1;
            self.start_view_change(now, next_view, out);
        }
    }

    /// Registers a single-step membership `change` at the primary (in memory
    /// only) with maximum head-hold duration `hold` (`0` to [`MAX_CHANGE_HOLD`]).
    ///
    /// Returns [`ChangeAccepted::Done`] when the active record already reflects
    /// `change` by node and stint, [`ChangeAccepted::UnderWay`] when registered
    /// or repeated identically, or a [`ChangeError`] describing the refusal.
    ///
    /// Once catch-up and reachability pass, the replica emits
    /// [`Output::HandOut`] with the canonical [`EntryBody`]. An engine call
    /// accepting that body (`Ok(lsn)`) does not guarantee commit: if the engine
    /// stops or steps down before adoption finishes, the change may or may not
    /// be in the log, and the group decides strictly from the log.
    pub fn change(
        &mut self,
        now: Nanos,
        change: MemberChange,
        hold: Nanos,
        out: &mut Vec<Output>,
    ) -> Result<ChangeAccepted, ChangeError> {
        self.last_now = self.last_now.max(now);
        if hold > MAX_CHANGE_HOLD {
            return Err(ChangeError::InvalidHold);
        }
        if self.adopting.as_ref().is_some_and(|a| a.stay_primary) {
            return Err(ChangeError::EntryOpen);
        }
        if !self.is_primary() || (self.disk_stalled && self.has_peers()) {
            return Err(ChangeError::NotPrimary {
                leader: if self.disk_stalled {
                    None
                } else {
                    self.leader()
                },
            });
        }
        if self.leadership_transfer.is_some() {
            return Err(ChangeError::AnotherInProgress);
        }
        if let Some(pending) = &self.pending_change {
            if pending.handed_out.is_some() {
                return Err(ChangeError::HandedOut);
            }
            if pending.change == change {
                return Ok(ChangeAccepted::UnderWay);
            }
            return Err(ChangeError::AnotherInProgress);
        }
        if self.log.has_marked_after(self.commit.max(self.record.q))
            || self.open_entry.is_some()
            || self.adopting.is_some()
        {
            return Err(ChangeError::EntryOpen);
        }
        let Some(proposed) = plan_member_change(&self.members, self.cfg.replica, &change)? else {
            return Ok(ChangeAccepted::Done);
        };
        let next_epoch = self
            .record
            .epoch
            .checked_add(1)
            .ok_or(ChangeError::EpochExhausted)?;
        if self.view >= LAST_VIEW {
            return Err(ChangeError::LastView);
        }
        let first_view = compute_first_view(&self.members, &proposed, self.cfg.replica, self.view)
            .ok_or(ChangeError::LastView)?;
        let preview = EntryBody {
            kind: change.kind(),
            epoch: next_epoch,
            first_view,
            members: proposed.clone(),
        };
        let body_len = preview.to_bytes().len();
        if body_len > ENTRY_BODY_MAX || BATCH_HEADER + 4 + 12 + body_len > self.cfg.max_batch_bytes
        {
            return Err(ChangeError::BodyTooLarge);
        }
        let learner = change.learner().map(|m| {
            let mut samples = VecDeque::with_capacity(16);
            samples.push_back((now, 0, self.batches_appended));
            LearnerTrack {
                node: m.node,
                stint: m.stint,
                held: 0,
                heard: None,
                recovered_round: 0,
                absorbed_batches: 0,
                samples,
                not_converging: None,
            }
        });
        let blob_whole = (self.cfg.replicates_blobs
            && !matches!(change, MemberChange::NewAddress { .. }))
        .then(|| {
            let nonce = self.next_blob_nonce;
            self.next_blob_nonce = self.next_blob_nonce.wrapping_add(1).max(1);
            BlobWholeTrack {
                nonce,
                pin_lsn: self.commit,
                reported: BTreeSet::new(),
            }
        });
        let proposed_bytes = proposed.to_bytes();
        self.pending_change = Some(PendingChange {
            change,
            proposed,
            hold,
            learner,
            blob_whole,
            holding_since: None,
            hold_cooldown_until: 0,
            handed_out: None,
            retry_at_heartbeat: false,
            blocked_reason: None,
        });
        self.proposed_emitted = true;
        out.push(Output::Proposed {
            epoch: self.record.epoch,
            members: Some(proposed_bytes),
        });
        // Prompt a freshly registered learner with the current head right away.
        if let Some(node) = self.extra_learner_node() {
            self.send(
                node,
                Body::Commit {
                    commit: self.commit,
                    commit_mem: self.wire_commit_mem(),
                    head: self.log.head(),
                    round: self.round,
                },
                out,
            );
        }
        self.update_change_progress(now, out);
        Ok(ChangeAccepted::UnderWay)
    }

    /// Forgets the currently registered membership change on this primary.
    ///
    /// Returns `Ok(true)` if a registration was dropped, `Ok(false)` if none
    /// was registered, or refuses with [`ChangeError::HandedOut`] once the
    /// entry body has been handed out to the engine (or
    /// [`ChangeError::EntryOpen`] once the entry is in the log).
    pub fn drop_change(&mut self, out: &mut Vec<Output>) -> Result<bool, ChangeError> {
        if self.adopting.as_ref().is_some_and(|a| a.stay_primary) {
            return Err(ChangeError::EntryOpen);
        }
        if !self.is_primary() || (self.disk_stalled && self.has_peers()) {
            return Err(ChangeError::NotPrimary {
                leader: if self.disk_stalled {
                    None
                } else {
                    self.leader()
                },
            });
        }
        if self.log.has_marked_after(self.commit.max(self.record.q))
            || self.open_entry.is_some()
            || self.adopting.is_some()
        {
            return Err(ChangeError::EntryOpen);
        }
        let Some(pending) = &self.pending_change else {
            return Ok(false);
        };
        if pending.handed_out.is_some() {
            return Err(ChangeError::HandedOut);
        }
        self.end_active_hold(self.last_now);
        self.pending_change = None;
        if self.proposed_emitted {
            self.proposed_emitted = false;
            out.push(Output::Proposed {
                epoch: self.record.epoch,
                members: None,
            });
        }
        Ok(true)
    }

    /// Test-only hook simulating a silent loss of `pending_change` on a stable
    /// primary without advancing the view or emitting `Output::Proposed`.
    #[doc(hidden)]
    pub fn clear_pending_change_for_test(&mut self) -> bool {
        self.end_active_hold(self.last_now);
        self.pending_change.take().is_some()
    }

    /// Tells the primary that its engine refused the last [`Output::HandOut`]
    /// (for example because no engine is mounted yet or no position remains).
    ///
    /// Forgets the hand-out while keeping the registration, records `reason`
    /// for [`Replica::members`], and retries the hand-out check at the next
    /// heartbeat.
    pub fn change_refused(&mut self, reason: impl Into<String>, _out: &mut Vec<Output>) {
        if let Some(pending) = self.pending_change.as_mut()
            && pending.handed_out.is_some()
        {
            pending.handed_out = None;
            pending.retry_at_heartbeat = true;
            pending.blocked_reason = Some(reason.into());
        }
    }

    /// Appends `record` as a standalone marked group-entry batch (`count == 1`,
    /// flag bit 0 set) when it carries a version-1 group record (`0x04`) whose
    /// body equals the canonical [`EntryBody`] currently handed out by this
    /// primary, byte for byte.
    ///
    /// Called by [`crate::Feed::submit`] for [`zr_core::Log::begin_change`].
    /// Returning `Ok(lsn)` appends the marked batch to the local log and sends
    /// `Prepare` to both the old list and any incoming learner; the change
    /// commits only after both majorities hold `lsn` durably and both adopting
    /// superblock copies finish (never from the engine's `Ok` alone).
    pub fn submit_change(&mut self, record: &[u8], out: &mut Vec<Output>) -> Result<Lsn, Refusal> {
        if self.adopting.as_ref().is_some_and(|a| a.stay_primary) {
            return Err(Refusal::overloaded(1));
        }
        if !self.is_primary() || (self.disk_stalled && self.has_peers()) {
            return Err(self.not_leader());
        }
        if let Err(err) = self.effective_fence().check_write() {
            let _ = self.read_only_fence.check_namespace_mutation();
            return Err(err.to_refusal());
        }
        if self.log.has_marked_after(self.commit.max(self.record.q))
            || self.open_entry.is_some()
            || self.adopting.is_some()
        {
            return Err(Refusal::overloaded(1));
        }
        let Some(ho) = self
            .pending_change
            .as_ref()
            .and_then(|p| p.handed_out.as_ref())
            .filter(|ho| ho.view == self.view)
        else {
            return Err(Refusal::new(
                RefusalCode::BadMessage,
                "no membership change entry has been handed out in this view",
            ));
        };
        let parsed = RecordView::parse(record).map_err(|_| {
            Refusal::new(
                RefusalCode::BadMessage,
                "membership change record failed validation",
            )
        })?;
        if parsed.body != Some(ho.bytes.as_ref()) {
            return Err(Refusal::new(
                RefusalCode::BadMessage,
                "membership change record does not match the handed-out body",
            ));
        }
        let len = BATCH_HEADER
            .checked_add(4)
            .and_then(|n| n.checked_add(record.len()))
            .ok_or_else(|| {
                Refusal::new(
                    RefusalCode::TooLarge,
                    "the batch is larger than a replica takes",
                )
            })?;
        if len > self.cfg.max_batch_bytes {
            return Err(Refusal::new(
                RefusalCode::TooLarge,
                "the batch is larger than a replica takes",
            ));
        }
        let uncommitted = self.log.len() - self.log.index_after(self.commit);
        if uncommitted >= self.cfg.pipeline
            || self.log.len() >= self.cfg.max_batches
            || !self.room()
        {
            return Err(Refusal::overloaded(1));
        }
        let head = self.log.head();
        let Some(first) = head.checked_add(1).filter(|&p| p < u64::MAX) else {
            return Err(Refusal::new(
                RefusalCode::Internal,
                "the log has no position left for another record",
            ));
        };
        let Some(parent) = self.log.hash_at(head) else {
            self.record_anomaly("submit_change");
            return Err(Refusal::new(
                RefusalCode::Internal,
                "the log's head has no chain hash",
            ));
        };
        if let Err(why) = ho.body.check_one_step(&self.members, self.view) {
            return Err(Refusal::new(RefusalCode::BadMessage, why));
        }
        let mut buf = Vec::with_capacity(len);
        let hash = encode_marked_batch(&mut buf, first, self.view, parent, record);
        let frame = Bytes::from(buf);
        let (h, mark) = decode_replica_batch_header_mark(&frame)
            .map_err(|_| Refusal::new(RefusalCode::Internal, "a new entry failed its checks"))?;
        if !mark.is_group() {
            return Err(Refusal::new(
                RefusalCode::Internal,
                "a new entry lost its group mark",
            ));
        }
        // Fail any open read rounds immediately: once an entry is open in the
        // log, no read may be answered until adoption (R7).
        for r in self.reads.drain(..) {
            out.push(Output::ReadFailed {
                id: r.id,
                refusal: Refusal::overloaded(1),
            });
        }
        let Some(pending) = self.pending_change.take() else {
            return Err(Refusal::new(
                RefusalCode::Internal,
                "missing pending change during entry submit",
            ));
        };
        let Some(ho) = pending.handed_out else {
            return Err(Refusal::new(
                RefusalCode::Internal,
                "missing handed-out body during entry submit",
            ));
        };
        let extra = pending.learner.map(|l| OpenExtra {
            node: l.node,
            stint: l.stint,
            held: l.held.min(head),
            recovered_round: l.recovered_round,
        });
        self.append_with_mark(h, BatchMark::Group, frame.clone(), out);
        self.open_entry = Some(OpenEntry {
            q: first,
            hash,
            batch_view: self.view,
            body: ho.body,
            extra,
        });
        let commit = self.commit;
        let commit_mem = self.wire_commit_mem();
        let body = Body::Prepare {
            commit,
            commit_mem,
            want: 0,
            frame,
        };
        self.send_all_with_learner(body, out);
        Ok(Lsn(first))
    }

    /// Operator-facing membership summary for this replica.
    pub fn members(&self) -> MembersInfo {
        let pending = self.pending_change.as_ref().map(|p| PendingChangeInfo {
            change: p.change.clone(),
            proposed: p.proposed.clone(),
            hold: p.hold,
            holding: p.holding_since.is_some(),
            learner_held: p.learner.as_ref().map(|l| l.held),
            not_converging: p.learner.as_ref().and_then(|l| l.not_converging),
            handed_out: p.handed_out.is_some(),
            blocked_reason: p.blocked_reason.clone(),
        });
        let open_entry = self.open_entry.as_ref().map(|o| {
            let mut waiting_old = Vec::new();
            let mut old_have = 0usize;
            for (j, m) in self.members.iter().enumerate() {
                let h = if Some(j) == self.me_pos {
                    self.held
                } else {
                    self.acks[j]
                };
                if h >= o.q {
                    old_have += 1;
                } else {
                    waiting_old.push((m.node, m.stint));
                }
            }
            let mut waiting_new = Vec::new();
            let mut new_have = 0usize;
            let allow_r4 = match self.mark {
                AreaMark::None => true,
                AreaMark::Healing => false,
                AreaMark::Mark(m) => m.passes(o.batch_view, o.q),
            };
            for m in o.body.members.iter() {
                let h = if let Some(j) = self.members.position_of(m.node, m.stint) {
                    if Some(j) == self.me_pos {
                        if allow_r4 { self.held } else { 0 }
                    } else {
                        self.acks[j]
                    }
                } else if let Some(ex) = o.extra
                    && (ex.node, ex.stint) == (m.node, m.stint)
                {
                    ex.held
                } else {
                    0
                };
                if h >= o.q {
                    new_have += 1;
                } else {
                    waiting_new.push((m.node, m.stint));
                }
            }
            OpenEntryInfo {
                position: o.q,
                epoch: o.body.epoch,
                batch_view: o.batch_view,
                proposed: o.body.members.clone(),
                waiting_old,
                waiting_new,
                old_have,
                old_need: self.members.quorum(),
                new_have,
                new_need: o.body.members.quorum(),
            }
        });
        MembersInfo {
            record: self.record.clone(),
            node: self.cfg.replica,
            stint: self.stint,
            role: self.member_role,
            mark: self.mark,
            survives: self.members.survives(),
            wait_reason: self.wait_reason,
            pending,
            open_entry,
            settling: self.is_crossing() || self.is_loading_open_entry(),
            durable_log_view: self.durable_log_view(),
        }
    }

    /// Evaluates whether this node may accept a learner join request carrying
    /// `incoming`, based on its durable superblock group area.
    pub fn check_join(&self, incoming: &GroupRecord) -> Result<JoinDecision, JoinError> {
        let local = GroupArea {
            role: self.durable_role,
            mark: self.mark,
            node: self.cfg.replica,
            stint: self.stint,
            record: self.durable_record.clone(),
        };
        let existing = self.has_durable_area.then_some(&local);
        check_join(self.cfg.replica, existing, incoming)
    }

    /// Returns whether this primary stayed primary continuously from
    /// `(epoch, view)` across a durable epoch adoption without stepping down or
    /// truncating any batch above the entry.
    pub fn continued_from(&self, epoch: u32, view: u64) -> bool {
        self.is_primary() && self.continued_from == Some((epoch, view))
    }

    /// Whether the primary is currently holding client appends (`Overloaded`)
    /// so a registered learner can finish catching up.
    pub fn is_holding_head(&self) -> bool {
        self.pending_change
            .as_ref()
            .is_some_and(|p| p.holding_since.is_some())
    }

    /// Whether this node may safely drop this partition's local directory and
    /// stop holding its log.
    ///
    /// * Refuses with [`ChangeError::EntryOpen`] while an adoption superblock
    ///   write is in flight or the current epoch record is not yet durable.
    /// * Allows [`MemberRole::Retired`].
    /// * Refuses [`MemberRole::Member`] with [`ChangeError::DropRefusedMember`].
    /// * For [`MemberRole::Learner`], fails closed with
    ///   [`ChangeError::DropRefusedCounted`] whenever any marked batch above
    ///   `record.q` (in the active log or unjudged `past` tail) names
    ///   `(self.node, self.stint)` or lacks an in-memory negative verification
    ///   (for example after a restart), or whenever any headerless batch sits
    ///   above `record.q`.
    pub fn can_drop_partition(&self) -> Result<(), ChangeError> {
        if self.adopting.is_some() || !self.epoch_durable() {
            return Err(ChangeError::EntryOpen);
        }
        match self.member_role {
            MemberRole::Retired => Ok(()),
            MemberRole::Member => Err(ChangeError::DropRefusedMember),
            MemberRole::Learner => {
                let floor = self.record.q;
                let entries = self.log.entries();
                let past_bounds_floor = self
                    .past
                    .keys()
                    .next()
                    .is_some_and(|&next| next <= floor.saturating_add(1));
                for (i, e) in entries.iter().enumerate() {
                    let trailing_open =
                        i + 1 == entries.len() && e.header.is_none() && !past_bounds_floor;
                    if e.last <= floor && !trailing_open {
                        continue;
                    }
                    if e.header.is_none() {
                        return Err(ChangeError::DropRefusedCounted { position: e.first });
                    }
                    if e.mark.is_group() && self.learner_named_marks.get(&e.first) != Some(&false) {
                        return Err(ChangeError::DropRefusedCounted { position: e.first });
                    }
                }
                // A headerless run starting at or below `floor` in `self.past`
                // can straddle past `floor` unless a subsequent key proves it
                // ends at or before `floor`.
                if let Some((&first, p)) = self.past.range(..=floor).next_back()
                    && p.found.header.is_none()
                {
                    let bounded_by_floor = self
                        .past
                        .range(first.saturating_add(1)..)
                        .next()
                        .is_some_and(|(&next, _)| next <= floor.saturating_add(1));
                    if !bounded_by_floor {
                        return Err(ChangeError::DropRefusedCounted { position: first });
                    }
                }
                for (&first, p) in self.past.range(floor.saturating_add(1)..) {
                    if p.found.header.is_none() {
                        return Err(ChangeError::DropRefusedCounted { position: first });
                    }
                    if p.mark.is_group() && self.learner_named_marks.get(&first) != Some(&false) {
                        return Err(ChangeError::DropRefusedCounted { position: first });
                    }
                }
                Ok(())
            }
        }
    }

    fn note_learner_mark(&mut self, first: u64, marked: bool, frame: &[u8]) {
        if self.member_role != MemberRole::Learner {
            return;
        }
        if marked {
            let names_me = match parse_marked_batch_body(frame) {
                Ok((_, _, body)) => body
                    .members
                    .position_of(self.cfg.replica, self.stint)
                    .is_some(),
                Err(_) => true,
            };
            self.learner_named_marks.insert(first, names_me);
        } else {
            self.learner_named_marks.remove(&first);
        }
    }

    /// Takes read `id`, if this replica is the primary. The read is
    /// answered by [`Output::ReadReady`] once it is safe (D318), or
    /// refused by [`Output::ReadFailed`] if the replica leaves the view.
    pub fn read(&mut self, now: Nanos, id: u64, out: &mut Vec<Output>) -> Result<(), Refusal> {
        self.read_with(now, id, Promise::Durable, out)
    }

    /// Takes read `id` at the commit barrier `promise` names, if this replica
    /// is the primary.
    ///
    /// Under [`Promise::Durable`] the read waits for the durable commit point;
    /// under [`Promise::Replicated`] it waits for the replicated-memory commit
    /// point (which equals the durable commit point while memory
    /// acknowledgements are not active). Both forms enforce the primary lease
    /// or heartbeat-round barrier (D318, D381).
    pub fn read_with(
        &mut self,
        now: Nanos,
        id: u64,
        promise: Promise,
        out: &mut Vec<Output>,
    ) -> Result<(), Refusal> {
        self.last_now = self.last_now.max(now);
        if self.adopting.as_ref().is_some_and(|a| a.stay_primary) {
            return Err(Refusal::overloaded(1));
        }
        if !self.is_primary() || (self.disk_stalled && self.has_peers()) {
            return Err(self.not_leader());
        }
        if self.log.has_marked_after(self.commit.max(self.record.q)) || self.adopting.is_some() {
            return Err(Refusal::overloaded(1));
        }
        if self.reads.len() >= self.cfg.reads_waiting {
            return Err(Refusal::overloaded(1));
        }
        // The read's own round, sent after it came. A round sent earlier
        // cannot stand in for it, even at the same time by the clock: a
        // coarse clock gives two moments one time, and a backup may have
        // answered that round before the read came, then left the view
        // (D318). Under a lease the round waits: it goes out only if the
        // lease lapses before the read is answered (D381).
        let round = if self.leased(now) {
            self.round + 1
        } else {
            self.heartbeat(now, out);
            self.round
        };
        self.reads.push_back(ReadWait {
            id,
            lsn: self.log.head(),
            round,
            promise,
        });
        self.check_reads(now, out);
        Ok(())
    }

    /// Reads back the batch that holds `lsn`, as the scrubber does, because
    /// something that reads the log from the store found it damaged there. A
    /// batch that reads back damaged is faulty, and is repaired from the
    /// peers (D319). One such read is on its way at a time.
    pub fn suspect(&mut self, lsn: Lsn, out: &mut Vec<Output>) {
        if self.disk_stalled
            || self.status == Status::Stopped
            || self.member_role == MemberRole::Retired
            || self
                .adopting
                .as_ref()
                .is_some_and(|a| a.new_role == MemberRole::Retired)
            || self.checking.is_some()
            || !self.room()
        {
            return;
        }
        let Some(i) = self.log.index_holding(lsn.0) else {
            return;
        };
        let e = self.log.get(i);
        if !e.intact || e.hash.is_none() {
            return;
        }
        let first = e.first;
        self.checking = Some(first);
        let pending = Pending::Read { first, serve: None };
        self.issue(DiskOp::Read { first }, pending, out);
    }

    // ----- What a caller may look at -----

    /// The configuration.
    pub fn config(&self) -> &Config {
        &self.cfg
    }

    /// The view the replica is in.
    pub fn view(&self) -> u64 {
        self.view
    }

    /// The last view in which its log was accepted as that view's.
    pub fn log_view(&self) -> u64 {
        self.log_view
    }

    /// Highest view in the current epoch whose log has been durably anchored
    /// in the superblock (`!recovering`), or `None` while unanchored,
    /// recovering, crossing epochs, or not a member.
    ///
    /// A majority of active members reporting `durable_log_view() == Some(v)`
    /// at `view() == v` guarantees by quorum intersection that no uncommitted
    /// entry from any earlier view `< v` can win a future view change.
    pub fn durable_log_view(&self) -> Option<u64> {
        if self.member_role != MemberRole::Member
            || !self.anchored
            || !self.epoch_durable()
            || self.sb_durable.recovering
            || self.is_crossing()
        {
            return None;
        }
        Some(self.sb_durable.view.min(self.log_view))
    }

    /// What it is doing.
    pub fn role(&self) -> Role {
        match self.status {
            Status::Normal if self.is_primary() => Role::Primary,
            Status::Normal => Role::Backup,
            Status::ViewChange => Role::ViewChange,
            Status::Crossing if self.adopting.as_ref().is_some_and(|a| a.stay_primary) => {
                Role::Primary
            }
            Status::Recovering | Status::Crossing => Role::Recovering,
            Status::Stopped => Role::Stopped,
        }
    }

    /// Highest view number this replica has participated in or voted for in
    /// the current epoch, used to fence stale-view blob replication messages.
    pub fn fence_view(&self) -> u64 {
        if self.adopting.is_none() && self.durable_record.epoch == self.record.epoch {
            self.view.max(self.sb_durable.voted_view)
        } else {
            self.view
        }
    }

    /// Whether this primary is currently loading an inherited open membership
    /// entry from disk before emitting [`Output::Proposed`].
    ///
    /// While `true`, blob uploads must not be accepted because the proposed
    /// member list for the open entry is not yet known to the blob copier.
    pub fn is_loading_open_entry(&self) -> bool {
        self.is_primary()
            && (self.loading_open_entry.is_some()
                || (self.open_entry.is_none()
                    && self.adopting.is_none()
                    && self.log.has_marked_after(self.commit.max(self.record.q))))
    }

    /// Returns the active blob-wholeness question for an open membership
    /// registration waiting on clause 3 confirmation, if any.
    pub fn blob_whole_question(&self) -> Option<BlobWholeQuestion> {
        if !self.is_primary() || self.adopting.is_some() || self.open_entry.is_some() {
            return None;
        }
        let pending = self.pending_change.as_ref()?;
        if pending.handed_out.is_some() {
            return None;
        }
        let bw = pending.blob_whole.as_ref()?;
        let missing: Vec<(u16, u64)> = pending
            .proposed
            .iter()
            .map(|m| (m.node, m.stint))
            .filter(|pair| !bw.reported.contains(pair))
            .collect();
        if missing.is_empty() {
            return None;
        }
        Some(BlobWholeQuestion {
            epoch: self.record.epoch,
            view: self.view,
            nonce: bw.nonce,
            pin_lsn: bw.pin_lsn,
            missing,
        })
    }

    /// Records that proposed member `(node, stint)` confirmed blob wholeness
    /// for `(epoch, view, nonce)`, and re-evaluates whether the open change
    /// may now be handed out.
    ///
    /// Returns `true` if the statement matched the active registration's
    /// `(epoch, view, nonce)` and `(node, stint)` belonged to the proposed
    /// member list; ignores stale or mismatched statements and returns `false`.
    #[allow(clippy::too_many_arguments)]
    pub fn note_blob_whole(
        &mut self,
        now: Nanos,
        epoch: u32,
        view: u64,
        node: u16,
        stint: u64,
        nonce: u64,
        out: &mut Vec<Output>,
    ) -> bool {
        self.last_now = self.last_now.max(now);
        if !self.is_primary()
            || self.record.epoch != epoch
            || self.view != view
            || self.adopting.is_some()
            || self.open_entry.is_some()
        {
            return false;
        }
        let accepted = {
            let Some(pending) = self.pending_change.as_mut() else {
                return false;
            };
            if pending.handed_out.is_some() {
                return false;
            }
            let Some(bw) = pending.blob_whole.as_mut() else {
                return false;
            };
            if bw.nonce != nonce || pending.proposed.position_of(node, stint).is_none() {
                return false;
            }
            bw.reported.insert((node, stint));
            true
        };
        if accepted {
            self.update_change_progress(now, out);
        }
        accepted
    }

    /// Its durable commit point.
    pub fn commit(&self) -> Lsn {
        Lsn(self.commit)
    }

    /// Its volatile replicated-memory commit point (`>= commit`). Never moves
    /// backward within an incarnation, and always equals [`Replica::commit`]
    /// while [`MemoryAcks::Off`] is in force.
    pub fn commit_mem(&self) -> Lsn {
        Lsn(self.commit_mem)
    }

    /// Returns whether replicated-memory acknowledgements are currently active
    /// on this replica: [`MemoryAcks::On`], voting member role, at least two
    /// voting members, no peer link below protocol version 2, and not shutting
    /// down.
    pub fn memory_acks_active(&self) -> bool {
        self.cfg.memory_acks.is_on()
            && self.member_role == MemberRole::Member
            && self.members.len() >= 2
            && self.v1_peers.is_empty()
            && !self.shutting_down
    }

    /// Returns whether this replica's durable superblock currently holds the
    /// `exposed` bit set.
    pub fn exposed(&self) -> bool {
        self.sb_durable.exposed
    }

    /// Returns the least recorded memory quorum `q_rec` in this replica's
    /// durable superblock (`0` when not exposed).
    pub fn q_rec(&self) -> u8 {
        self.sb_durable.q_rec
    }

    /// Returns whether this replica started with `exposed` set or on the
    /// distrusting path and has not yet caught up durably to clear
    /// `lost_memory`.
    pub fn lost_memory(&self) -> bool {
        self.lost_memory
    }

    /// Returns whether this replica, as collector of the current view change,
    /// holds at least `f + 1` `DoViewChange` messages but is waiting for
    /// `k = n - q_min + 1` senders that kept their memory.
    pub fn view_waiting_for_kept(&self) -> bool {
        self.k_wait_noted
    }

    /// Returns the `(incarnation, decided_at_ms)` of this replica's log at its
    /// current head (`(0, 0)` when no incarnation entry lies at or below it).
    /// When a faulty incarnation or headerless batch still awaits repair below
    /// the head and the superblock's recorded incarnation still describes the
    /// untruncated log prefix, falls back to that superblock incarnation if
    /// higher so view-change metadata and observers never regress to `(0, 0)`.
    pub fn log_incarnation(&self) -> (u32, u64) {
        let head = self.log.head();
        let from_log = self.incarnation_at(head);
        if self.sb_incarnation_trusted
            && self.sb_incarnation > from_log.0
            && self.has_unresolved_incarnation_before(head.saturating_add(1))
        {
            (self.sb_incarnation, self.sb_incarnation_at)
        } else {
            from_log
        }
    }

    /// Returns the incarnation number of this replica's log at its head.
    pub fn incarnation(&self) -> u32 {
        self.log_incarnation().0
    }

    /// Returns the decision time in milliseconds since the Unix epoch of the
    /// incarnation at this replica's log head (`0` when incarnation is `0`).
    pub fn incarnation_at_ms(&self) -> u64 {
        self.log_incarnation().1
    }

    /// Returns the structured history of incarnation changes decided by this
    /// replica as view-change collector in this run.
    pub fn incarnation_changes(&self) -> &[IncarnationChange] {
        &self.incarnation_changes
    }

    /// Returns the committed incarnation boundary list `(j, H_j, T)` known to
    /// this replica across its noted snapshot base and committed log entries.
    pub fn committed_boundaries(&self) -> Vec<(u32, Lsn, u64)> {
        let base = self.log.base();
        let mut out: Vec<(u32, Lsn, u64)> = self
            .noted_list
            .iter()
            .copied()
            .filter(|&(_, h, _)| h.0 <= base)
            .collect();
        for (&first, &body) in self.log_incarnations.range(..=self.commit) {
            if first <= base || body.incarnation == 0 {
                continue;
            }
            let entry = (body.incarnation - 1, body.boundary, body.decided_at);
            if let Some(pos) = out.iter().position(|&(j, _, _)| j == entry.0) {
                out[pos] = entry;
            } else {
                out.push(entry);
            }
        }
        out.sort_by_key(|&(j, _, _)| j);
        out
    }

    /// Returns whether the volatile operator `accept_loss` flag is currently
    /// set on this replica.
    pub fn accept_loss_set(&self) -> bool {
        self.accept_loss
    }

    /// Returns the monotonic timestamp at which this replica last left
    /// normal status, or `None` while it is in normal status.
    pub fn out_of_normal_since(&self) -> Option<Nanos> {
        self.left_normal_at
    }

    /// Returns the monotonic timestamp since which this replica has lacked a
    /// live primary (including backups stuck in `Status::Normal` Pre-Vote
    /// loops after majority loss), or `None` when stopped, retired, or acting
    /// as primary.
    #[doc(hidden)]
    pub fn without_primary_since(&self) -> Option<Nanos> {
        if self.status == Status::Stopped || self.member_role == MemberRole::Retired {
            return None;
        }
        if self.idle {
            return Some(
                self.left_normal_at
                    .map_or(self.last_heard, |t| t.min(self.last_heard)),
            );
        }
        match self.status {
            Status::Stopped => None,
            Status::Normal => (!self.is_primary()).then_some(self.last_heard),
            Status::Crossing if self.adopting.as_ref().is_some_and(|a| a.stay_primary) => None,
            Status::ViewChange | Status::Recovering | Status::Crossing => Some(
                self.left_normal_at
                    .map_or(self.last_heard, |t| t.min(self.last_heard)),
            ),
        }
    }

    /// Returns the highest commit LSN known from either local commit or the
    /// primary's latest hint in the current view.
    #[doc(hidden)]
    pub fn primary_commit_hint(&self) -> Lsn {
        Lsn(self.primary_commit.max(self.commit))
    }

    /// Replaces `out` with `(node, durable_ack_lsn)` for every voting member
    /// when this replica is the primary; clears `out` otherwise.
    #[doc(hidden)]
    pub fn member_acks(&self, out: &mut Vec<(u16, Lsn)>) {
        out.clear();
        if !self.is_primary() {
            return;
        }
        for (j, m) in self.members.iter().enumerate() {
            let ack = if Some(j) == self.me_pos {
                self.held
            } else {
                self.acks[j]
            };
            out.push((m.node, Lsn(ack)));
        }
    }

    /// Records the operator's volatile word to waive the memory view-change
    /// k-rule in the current stall.
    ///
    /// Refused when the replica is stopped ([`RefusalCode::Stopped`]), when it
    /// is not a voting member or is in normal status
    /// ([`RefusalCode::Forbidden`]), or before `4 * election_timeout` has
    /// elapsed out of normal status ([`RefusalCode::TooEarly`]). Cleared on
    /// restart and on the next entry into normal status.
    pub fn accept_loss(&mut self, now: Nanos, out: &mut Vec<Output>) -> Result<(), Refusal> {
        self.last_now = self.last_now.max(now);
        if self.status == Status::Stopped {
            return Err(Refusal::new(
                RefusalCode::Stopped,
                "the partition has stopped",
            ));
        }
        if self.member_role != MemberRole::Member || self.status == Status::Normal {
            return Err(Refusal::new(
                RefusalCode::Forbidden,
                "accept_loss is allowed only while a voting member is out of normal status",
            ));
        }
        let Some(since) = self.left_normal_at else {
            return Err(Refusal::new(
                RefusalCode::Forbidden,
                "accept_loss is allowed only while out of normal status",
            ));
        };
        let min_wait = self.cfg.election_timeout.saturating_mul(4);
        if now < since.saturating_add(min_wait) {
            return Err(Refusal::new(
                RefusalCode::TooEarly,
                "accept_loss requires four election timeouts out of normal status",
            ));
        }
        self.accept_loss = true;
        self.progress(now, out);
        Ok(())
    }

    /// Starts a clean shutdown of this replica: immediately stops requesting or
    /// sending early memory acknowledgements and counting the primary's own
    /// unsynced head, waits for all queued disk writes to complete, and then
    /// clears `exposed` and `q_rec` with a superblock pair write (unless
    /// `lost_memory` is still set, in which case `exposed` is preserved so the
    /// next restart still treats memory as lost).
    pub fn begin_shutdown(&mut self, now: Nanos, out: &mut Vec<Output>) {
        self.last_now = self.last_now.max(now);
        self.shutting_down = true;
        self.wanted_mem = 0;
        self.wanted_q = 0;
        self.bound_noted = None;
        self.not_exposed_noted = None;
        self.maybe_clear_exposure_for_shutdown(out);
    }

    /// Returns whether [`Replica::begin_shutdown`] has been called on this
    /// replica.
    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down
    }

    /// Returns whether clean shutdown has finished its final sync and (when
    /// anchored with `!lost_memory`) durably cleared the superblock exposure
    /// bit.
    pub fn shutdown_ready(&self) -> bool {
        self.shutting_down
            && self.writes == 0
            && !self.has_pending_superblock()
            && (self.lost_memory || !self.anchored || !self.sb_durable.exposed)
    }

    /// Records the negotiated peer protocol `version` on the link to `peer`.
    ///
    /// Replicated-memory acknowledgements stay off while any known peer link
    /// speaks a version below 2. Entering version-1 fallback keeps
    /// [`Replica::commit_mem`] monotonic, clears pending speculative memory
    /// tracking (`acks_mem` clamped to durable `acks`, `wanted_mem` cleared,
    /// `sent_mem_ack` reset to durable `sent_ack`), and emits only
    /// version-1-compatible field values on the wire until every peer link
    /// reports version 2 or later.
    pub fn set_peer_version(&mut self, peer: u16, version: u16) {
        if peer == self.cfg.replica || peer == NO_NODE {
            return;
        }
        if version >= 2 {
            self.v1_peers.remove(&peer);
        } else {
            let was_empty = self.v1_peers.is_empty();
            self.v1_peers.insert(peer);
            if was_empty {
                self.acks_mem.copy_from_slice(&self.acks);
                self.wanted_mem = 0;
                self.wanted_q = 0;
                self.sent_mem_ack = self.sent_ack;
                self.bound_noted = None;
                self.not_exposed_noted = None;
            }
        }
    }

    /// Clears any recorded peer protocol version entry for `peer` (for example
    /// once `peer` has been removed from the group and its link closed).
    pub fn clear_peer_version(&mut self, peer: u16) {
        self.v1_peers.remove(&peer);
        self.rolling_upgrade.clear_peer_caps(peer);
    }

    /// Initializes the replica's two-phase rolling upgrade state from the
    /// persisted superblock wire versions and this binary's highest supported
    /// wire version.
    pub fn init_rolling_upgrade(
        &mut self,
        max_supported_ver: u16,
        persisted: SuperblockWireVersions,
    ) -> Result<(), WireVersionRefusal> {
        self.rolling_upgrade = RollingUpgradeState::new(
            self.cfg.replica,
            max_supported_ver,
            persisted,
            self.members.iter().map(|m| m.node),
        )?;
        Ok(())
    }

    /// Initializes the replica's two-phase rolling upgrade state at boot from
    /// `local_versions` and any `stored` `ZRWV` record read from the superblock.
    ///
    /// Pre-`ZRWV` directories (`stored == None`) are seeded with the released
    /// wire version clamped into `local_versions` (rather than `(1, 1)`), while
    /// a persisted `active_wire_ver > local_versions.highest()` fails boot with
    /// [`WireVersionRefusal::LocalTooOld`] to block downgrades after Phase 2
    /// activation.
    pub fn boot_rolling_upgrade(
        &mut self,
        local_versions: Versions,
        stored: Option<SuperblockWireVersions>,
    ) -> Result<(), WireVersionRefusal> {
        let persisted = stored.unwrap_or_else(|| {
            let base = Versions::RELEASED
                .lowest()
                .clamp(local_versions.lowest(), local_versions.highest());
            SuperblockWireVersions::new(base, base).unwrap_or(SuperblockWireVersions::DEFAULT)
        });
        if local_versions.highest() < persisted.min_supported_ver {
            return Err(WireVersionRefusal::LocalTooOld {
                required: persisted.min_supported_ver,
                local_max: local_versions.highest(),
            });
        }
        self.init_rolling_upgrade(local_versions.highest(), persisted)
    }

    /// Pending `SuperblockWireVersions` planned for persistence, if any.
    pub fn pending_superblock_wire_versions(&self) -> Option<SuperblockWireVersions> {
        self.rolling_upgrade.pending_superblock()
    }

    /// Consumes the `SuperblockWireVersions` staged for the most recently
    /// emitted [`DiskOp::Superblock`] or [`DiskOp::SuperblockWithArea`], if any.
    pub fn take_staged_wire_versions(&mut self) -> Option<SuperblockWireVersions> {
        self.staged_wire_versions.take()
    }
    /// Returns a read-only view of this replica's rolling-upgrade state.
    pub fn rolling_upgrade(&self) -> &RollingUpgradeState {
        &self.rolling_upgrade
    }

    /// Returns whether this replica's log device is currently marked stalled.
    pub fn is_disk_stalled(&self) -> bool {
        self.disk_stalled
    }

    /// Marks or clears whether this replica's log device has a write-and-sync
    /// or log release stalled past the runtime watchdog threshold.
    ///
    /// On a transition to `true` in a multi-replica group (`has_peers()`), an
    /// active primary steps down immediately to `(view + 1, Status::ViewChange)`
    /// without issuing any [`DiskOp`] (deferring its superblock write until the
    /// stall clears) so the remaining quorum fails over cleanly. Single-member
    /// groups stay in place and wait for their disk. While `stalled` is `true`,
    /// the replica suppresses pre-votes, view-change participation, and new
    /// superblock, truncate, release, sync, or scrub disk operations. When
    /// `stalled` returns to `false`, any deferred superblock write is flushed
    /// and normal catch-up progress resumes.
    pub fn set_disk_stalled(&mut self, now: Nanos, stalled: bool, out: &mut Vec<Output>) {
        self.last_now = self.last_now.max(now);
        if stalled == self.disk_stalled {
            return;
        }
        if self.status == Status::Stopped || self.idle {
            self.disk_stalled = false;
            self.sb_deferred = false;
            return;
        }
        self.disk_stalled = stalled;
        if stalled {
            self.asking = None;
            if self.has_peers() {
                if self.status == Status::Normal && self.is_primary() {
                    let old_view = self.view;
                    if self.raise(now, out) {
                        self.counters.step_downs += 1;
                        self.push_event(ReplicaEvent::PrimarySteppedDown {
                            view: old_view,
                            reason: "disk_stalled",
                        });
                    }
                } else if self.status == Status::Crossing
                    && let Some(ad) = self.adopting.as_mut()
                    && ad.stay_primary
                {
                    ad.stay_primary = false;
                    out.push(Output::Role {
                        epoch: self.record.epoch,
                        view: self.view,
                        role: Role::Recovering,
                    });
                }
            }
        } else {
            if self.sb_deferred {
                self.sb_deferred = false;
                self.write_superblock(out);
            }
            self.progress(now, out);
        }
    }

    /// Returns the wire capabilities advertised by this replica.
    pub fn wire_caps(&self) -> PeerWireCaps {
        self.rolling_upgrade.local_caps()
    }

    /// Returns the currently active outbound wire protocol version persisted in
    /// the superblock.
    pub fn active_wire_ver(&self) -> u16 {
        self.rolling_upgrade.active_wire_ver()
    }

    /// Returns the minimum peer wire protocol version accepted by this replica.
    pub fn min_supported_ver(&self) -> u16 {
        self.rolling_upgrade.min_supported_ver()
    }

    /// Records `caps` advertised by `peer`, refusing peers below
    /// `min_supported_ver` with [`WireVersionRefusal::PeerTooOld`].
    ///
    /// Keeps the link-hello version ([`Replica::set_peer_version`], which gates
    /// replicated-memory acknowledgements on v2+) separate from the rolling
    /// upgrade caps, and returns `Ok(Some(SuperblockUpgradeAction))` once all
    /// active replicas in the VSR group confirm a higher wire version for
    /// Phase 2 activation.
    pub fn observe_peer_wire_caps(
        &mut self,
        peer: u16,
        caps: PeerWireCaps,
    ) -> Result<Option<SuperblockUpgradeAction>, WireVersionRefusal> {
        let _ = self.rolling_upgrade.check_peer(caps)?;
        self.rolling_upgrade.record_peer_caps(peer, caps)
    }

    /// Records `caps` advertised by `peer`, returning the negotiated outbound
    /// wire version and any newly planned [`SuperblockUpgradeAction`], and
    /// immediately scheduling a superblock [`DiskOp`] into `out` when Phase 2
    /// activation is planned.
    pub fn observe_peer_wire_caps_with_output(
        &mut self,
        peer: u16,
        caps: PeerWireCaps,
        out: &mut Vec<Output>,
    ) -> Result<(u16, Option<SuperblockUpgradeAction>), WireVersionRefusal> {
        let negotiated = self.rolling_upgrade.check_peer(caps)?;
        let action = self.rolling_upgrade.record_peer_caps(peer, caps)?;
        if action.is_some() && !self.write_superblock(out) {
            self.sb_deferred = true;
        }
        Ok((negotiated, action))
    }

    /// Confirms that `persisted` wire version bounds have been durably written
    /// to both copies of this replica's superblock.
    pub fn confirm_wire_versions_persisted(&mut self, persisted: SuperblockWireVersions) {
        self.rolling_upgrade.confirm_superblock_persisted(persisted);
    }

    /// Requests advancing the persisted `min_supported_ver` up to
    /// [`Replica::active_wire_ver`], returning a [`SuperblockUpgradeAction`]
    /// when a superblock write is needed.
    pub fn advance_min_supported_ver(
        &mut self,
        new_min: u16,
    ) -> Result<Option<SuperblockUpgradeAction>, WireVersionRefusal> {
        self.rolling_upgrade.advance_min_supported(new_min)
    }

    /// Requests advancing the persisted `min_supported_ver` up to
    /// [`Replica::active_wire_ver`] and immediately schedules a superblock
    /// [`DiskOp`] into `out` when an update is planned.
    pub fn advance_min_supported_ver_with_output(
        &mut self,
        new_min: u16,
        out: &mut Vec<Output>,
    ) -> Result<Option<SuperblockUpgradeAction>, WireVersionRefusal> {
        let action = self.rolling_upgrade.advance_min_supported(new_min)?;
        if action.is_some() && !self.write_superblock(out) {
            self.sb_deferred = true;
        }
        Ok(action)
    }

    /// Returns a live snapshot of this replica's unsynced replicated-memory
    /// state at monotonic time `now`.
    pub fn memory_stats(&self, now: Nanos) -> MemoryStats {
        let active = self.memory_acks_active();
        let unsynced_batches = if self.writes == 0 {
            0
        } else if self.cfg.memory_acks.is_on() {
            let start = self.queued_at.partition_point(|e| e.1 <= self.held);
            self.queued_at
                .range(start..)
                .filter(|e| e.3 > self.done_seq)
                .count()
        } else {
            let i0 = self.log.index_after(self.held);
            self.log
                .entries()
                .range(i0..)
                .filter(|e| e.written > self.done_seq)
                .count()
        };
        let unsynced_bytes = self.log.bytes_after(self.held);
        let oldest_unsynced_age = if unsynced_batches == 0 {
            0
        } else {
            self.oldest_unsynced_age(now)
        };
        let slowest_member = self.slowest_memory_member(now);
        let (incarnation, incarnation_at) = self.log_incarnation();
        MemoryStats {
            commit_mem: Lsn(self.commit_mem),
            commit: Lsn(self.commit),
            active,
            unsynced_batches,
            unsynced_bytes,
            oldest_unsynced_age,
            slowest_member,
            exposed: self.sb_durable.exposed,
            q_rec: self.sb_durable.q_rec,
            lost_memory: self.lost_memory,
            view_waiting_for_kept: self.k_wait_noted,
            incarnation,
            incarnation_at,
            incarnation_changes: self.counters.incarnation_changes,
            incarnation_changes_auto: self.counters.incarnation_changes_auto,
            incarnation_changes_operator: self.counters.incarnation_changes_operator,
        }
    }

    /// The last position of its log.
    pub fn head(&self) -> Lsn {
        Lsn(self.log.head())
    }

    /// The last position released: its log starts after it, and what came
    /// before is held by snapshots. 0 if nothing was released.
    pub fn base(&self) -> Lsn {
        Lsn(self.log.base())
    }

    /// Whether a snapshot is being received from a peer.
    pub fn receiving(&self) -> bool {
        self.transfer.is_some()
    }

    /// The chain hash at `lsn` in its log, if a batch ends there and its
    /// hash is known; 0 at position 0.
    pub fn hash_at(&self, lsn: Lsn) -> Option<u64> {
        self.log.hash_at(lsn.0)
    }

    /// The chain hash of the batch holding `lsn`, or the base's hash at
    /// [`Replica::base`] (0 at position 0), if known. In memory; reads no disk.
    pub fn chain_hash_at(&self, lsn: Lsn) -> Option<u64> {
        self.log.chain_hash_at(lsn.0)
    }

    /// The view of the batch holding `lsn`, if held and intact with a known
    /// header. In memory; reads no disk.
    pub fn view_at(&self, lsn: Lsn) -> Option<u64> {
        self.log.view_at(lsn.0)
    }

    /// The highest position in `(above, min(upto, head)]` held in `view`, or
    /// `None` if there is none or a faulty batch overlaps that range. In
    /// memory; binary search over non-decreasing views.
    pub fn last_in_view(&self, view: u64, above: Lsn, upto: Lsn) -> Option<Lsn> {
        self.log.last_in_view(view, above.0, upto.0).map(Lsn)
    }

    /// How many of its batches are faulty or of unknown chain hash.
    pub fn faulty(&self) -> usize {
        self.log.faulty().union(self.log.unknown()).count()
    }

    /// The first position of the lowest of the batches that `faulty`
    /// counts, if there is one.
    pub fn first_faulty(&self) -> Option<Lsn> {
        let faulty = self.log.faulty().first();
        let unknown = self.log.unknown().first();
        faulty
            .into_iter()
            .chain(unknown)
            .min()
            .map(|&first| Lsn(first))
    }

    /// How far its store is known to hold its log: the end of the longest
    /// run of batches from the start of its log that are whole, of known
    /// chain hash and written. A backup acknowledges no further, and a
    /// primary counts its own copy no further.
    pub fn held(&self) -> Lsn {
        Lsn(self.held)
    }

    /// The batches of its log, in order.
    pub fn batches(&self) -> impl Iterator<Item = BatchState> + '_ {
        self.log.entries().iter().map(|e| BatchState {
            first: Lsn(e.first),
            last: Lsn(e.last),
            hash: e.hash,
            intact: e.intact,
        })
    }

    /// The batch of its log that holds `lsn`, if one does.
    pub fn batch_holding(&self, lsn: Lsn) -> Option<BatchState> {
        let e = self.log.get(self.log.index_holding(lsn.0)?);
        Some(BatchState {
            first: Lsn(e.first),
            last: Lsn(e.last),
            hash: e.hash,
            intact: e.intact,
        })
    }

    /// Whether it is in normal status with its log in line with its
    /// primary's: the primary itself, or a backup that has accepted the
    /// primary's log, durably anchored its superblock (for voting members),
    /// and holds all it has been shown of it.
    pub fn settled(&self) -> bool {
        if self.snapshot_needed || self.leadership_transfer.is_some() {
            return false;
        }
        if self.member_role == MemberRole::Member && (!self.anchored || self.sb_durable.recovering)
        {
            return false;
        }
        match self.status {
            Status::Normal if self.is_primary() => true,
            Status::Normal => {
                self.log_view == self.view
                    && self.past.is_empty()
                    && self.sync.as_ref().is_some_and(|s| {
                        s.want.is_empty()
                            && s.matched == self.log.head()
                            && s.goal.is_none_or(|g| s.matched >= g)
                    })
            }
            _ => false,
        }
    }

    /// What it has done since it started.
    pub fn counters(&self) -> &Counters {
        &self.counters
    }

    /// Enables or disables recording cold-path [`ReplicaEvent`] items.
    ///
    /// Disabled by default so callers without an event sink incur zero
    /// allocations.
    #[inline]
    pub fn set_record_events(&mut self, enabled: bool) {
        self.record_events = enabled;
        if !enabled {
            self.events.clear();
        }
    }

    /// Returns `true` if at least one recorded [`ReplicaEvent`] is waiting to
    /// be drained via [`Replica::take_events`].
    #[inline]
    pub fn has_events(&self) -> bool {
        !self.events.is_empty()
    }

    /// Drains all recorded [`ReplicaEvent`] items into `out` in order.
    #[inline]
    pub fn take_events(&mut self, out: &mut Vec<ReplicaEvent>) {
        if !self.events.is_empty() {
            out.append(&mut self.events);
        }
    }

    #[inline]
    fn push_event(&mut self, event: ReplicaEvent) {
        if self.record_events {
            self.events.push(event);
        }
    }

    #[inline]
    fn record_anomaly(&mut self, site: &'static str) {
        self.counters.anomalies += 1;
        if self.record_events {
            self.events.push(ReplicaEvent::ProtocolAnomaly { site });
        }
    }

    /// The ordered member list currently in force.
    pub fn member_list(&self) -> &Members {
        &self.members
    }

    /// Majority count for the member list currently in force.
    pub fn quorum(&self) -> usize {
        self.members.quorum()
    }

    /// Address of `node` for `use_kind` in the member list currently in force.
    pub fn address_of(&self, node: u16, use_kind: AddressUse) -> Option<&str> {
        self.members.address_of(node, use_kind)
    }

    /// The peers it keeps its log for, each with the position it keeps the
    /// log after. Where the room for a peer is 0, a hold a release passed
    /// over is listed while it lasts, as long as the log holds its
    /// position: a later release may keep it again.
    pub fn holds(&self) -> impl Iterator<Item = (u16, Lsn)> + '_ {
        let base = self.log.base();
        self.slots
            .iter()
            .enumerate()
            .filter_map(move |(j, slot)| match *slot {
                Slot::Live { need, .. } if need >= base => Some((self.members.node(j), Lsn(need))),
                Slot::Live { .. } | Slot::Empty | Slot::GaveWay { .. } => None,
            })
    }

    /// How many batches its log has room for before it grows: the room of
    /// the buffer that holds one entry of a fixed size per batch. The room
    /// stays as the longest log left it, until a trim hands it back to the
    /// allocator.
    pub fn log_room(&self) -> usize {
        self.log.room()
    }

    /// The last position its log can be read up to from its store: every
    /// batch up to here is committed, its write has completed and it was
    /// found whole. The log can hold batches past the commit point that a
    /// view change truncates, and a batch at or below the commit point whose
    /// write is still on its way can hold what was there before, so whatever
    /// reads the log on this replica stops here (D339).
    pub fn readable(&self) -> Lsn {
        Lsn(self.readable)
    }

    /// The primary it follows, when it knows one: in normal status the
    /// primary of its view, which is itself when it is the primary.
    pub fn leader(&self) -> Option<u16> {
        if self.status == Status::Crossing && self.adopting.as_ref().is_some_and(|a| a.stay_primary)
        {
            return Some(self.cfg.replica);
        }
        (self.status == Status::Normal).then(|| self.primary_of(self.view))
    }

    /// The latest time, on its own clock, as of which it holds every batch
    /// its group had committed a message's delay before, once its log is
    /// applied through its commit point. `None` while it cannot say: outside
    /// normal status, before its commit point has reached the head its view
    /// started with (every batch an earlier view committed is at or before
    /// that head, though the commit point a view starts with may be behind
    /// it), and for a backup whose commit point is behind the primary's
    /// latest it has heard of.
    ///
    /// A backup's is its last word from the primary of its view: the primary
    /// sent it in that view, so no later view had begun, and with it the
    /// primary's commit point, which the backup's has reached. A primary's is
    /// the latest time by which f backups had answered it in this view (or
    /// the view's start, which f + 1 replicas took part in), so that no
    /// later view could have begun without one of them. A group of one
    /// replica is its own quorum: [`Nanos::MAX`].
    ///
    /// A primary cut off from its quorum keeps sending to the backups it
    /// still reaches until it gives its view up, twice the election timeout
    /// after its last quorum, later under leases while those it counts on
    /// last: a backup that hears it goes on answering with that word until
    /// then, though a later view may have begun among the others.
    pub fn confirmed(&self) -> Option<Nanos> {
        if self.status != Status::Normal || self.member_role == MemberRole::Retired {
            return None;
        }
        if !self.is_primary() {
            return (self.primary_commit >= self.view_head && self.commit >= self.primary_commit)
                .then_some(self.last_heard);
        }
        if self.commit < self.view_head {
            return None;
        }
        let need = self.members.quorum() - 1;
        if need == 0 {
            return Some(Nanos::MAX);
        }
        // The `need`-th latest answer of the other members, with no allocation:
        // the latest time that at least `quorum - 1` of them have answered at
        // or after.
        let me = self.me_pos;
        let others = || (0..self.heard.len()).filter(move |&j| Some(j) != me);
        others()
            .map(|j| self.heard[j])
            .filter(|&t| others().filter(|&k| self.heard[k] >= t).count() >= need)
            .max()
    }

    /// The current membership epoch.
    pub fn epoch(&self) -> u32 {
        self.record.epoch
    }

    /// This node's membership stint in this partition.
    pub fn stint(&self) -> u64 {
        self.stint
    }

    /// This node's membership role in the current epoch.
    pub fn member_role(&self) -> MemberRole {
        self.member_role
    }

    /// The current epoch's group record.
    pub fn group_record(&self) -> &GroupRecord {
        &self.record
    }

    /// The active recovery healing mark `(view, position)`, if one is carried.
    pub fn healing_mark(&self) -> Option<HealingMark> {
        self.mark.mark()
    }

    /// Whether this replica is currently healing after a no-whole-copy start.
    pub fn is_healing(&self) -> bool {
        self.mark.is_healing()
    }

    /// Whether this replica currently holds an anchor in its epoch.
    pub fn is_anchored(&self) -> bool {
        self.anchored
    }

    /// Whether this replica is stopped idle without sending or writing.
    pub fn is_idle(&self) -> bool {
        self.idle
    }

    /// Plain-text reason this replica is idle or waiting for a recovery round
    /// in a new epoch, if any.
    pub fn wait_reason(&self) -> Option<&'static str> {
        self.wait_reason
    }

    /// Whether this replica is stopped in its old epoch while crossing to or
    /// adopting a higher epoch.
    pub fn is_crossing(&self) -> bool {
        self.status == Status::Crossing || self.adopting.is_some()
    }

    /// Canonical encoded bytes of this replica's current [`GroupArea`].
    pub fn area_bytes(&self) -> Arc<[u8]> {
        self.encode_area()
    }

    // ----- Helpers -----

    fn primary_of(&self, view: u64) -> u16 {
        self.members.primary_of(view)
    }

    fn is_primary(&self) -> bool {
        self.member_role == MemberRole::Member
            && self.status == Status::Normal
            && self.primary_of(self.view) == self.cfg.replica
    }

    /// A timeout between the election timeout and twice that.
    fn spread(&mut self) -> Nanos {
        self.cfg.election_timeout + self.rng.below(self.cfg.election_timeout)
    }

    fn not_leader(&self) -> Refusal {
        match self.status {
            Status::Normal => {
                Refusal::not_leader(Some(self.primary_of(self.view)), "this replica is a backup")
            }
            Status::Stopped => Refusal::new(RefusalCode::Stopped, "the replica has stopped"),
            _ => Refusal::not_leader(None, "the group is changing views"),
        }
    }

    fn send(&self, to: u16, body: Body, out: &mut Vec<Output>) {
        out.push(Output::Send {
            to,
            message: Message {
                cluster_id: self.cfg.cluster_id,
                partition: self.cfg.partition,
                from: self.cfg.replica,
                epoch: self.record.epoch,
                stint: self.stint,
                view: self.view,
                body,
            },
        });
    }

    fn send_all(&self, body: Body, out: &mut Vec<Output>) {
        for m in self.members.iter() {
            if m.node != self.cfg.replica {
                self.send(m.node, body.clone(), out);
            }
        }
    }

    fn send_dvc(&self, to: u16, d: Dvc, out: &mut Vec<Output>) {
        let (flags, q_rec, incarnation, incarnation_at) = if self.v1_peers.contains(&to) {
            (0, 0, 0, 0)
        } else {
            (d.flags, d.q_rec, d.incarnation, d.incarnation_at)
        };
        let body = Body::DoViewChange {
            log_view: d.log_view,
            commit: d.commit,
            head: d.head,
            head_hash: d.head_hash,
            whole: d.whole,
            flags,
            q_rec,
            incarnation,
            incarnation_at,
        };
        self.send(to, body, out);
    }

    fn send_start_view(&self, to: u16, out: &mut Vec<Output>) {
        let (incarnation, incarnation_at) = if self.v1_peers.contains(&to) {
            (0, 0)
        } else {
            self.log_incarnation()
        };
        let body = Body::StartView {
            commit: self.commit,
            head: self.log.head(),
            incarnation,
            incarnation_at,
        };
        self.send(to, body, out);
    }

    fn send_start_view_all(&self, out: &mut Vec<Output>) {
        for m in self.members.iter() {
            if m.node != self.cfg.replica {
                self.send_start_view(m.node, out);
            }
        }
    }

    fn note_left_normal(&mut self, now: Nanos) {
        if self.left_normal_at.is_none() {
            self.left_normal_at = Some(now);
        }
    }

    fn halt_damaged(&mut self, why: &'static str, out: &mut Vec<Output>) {
        self.record_anomaly("halt_damaged");
        self.wait_reason = Some(why);
        self.stop(out);
    }

    fn incarnation_at(&self, pos: u64) -> (u32, u64) {
        if let Some((_, body)) = self.log_incarnations.range(..=pos).next_back() {
            (body.incarnation, body.decided_at)
        } else {
            self.base_incarnation
        }
    }

    fn incarnations_possible(&self) -> bool {
        self.cfg.memory_acks.is_on()
            || self.sb_durable.exposed
            || self.sb_durable.incarnation > 0
            || self.sb_incarnation > 0
            || !self.log_incarnations.is_empty()
            || self.base_incarnation.0 > 0
    }

    fn has_unresolved_incarnation_before(&self, first: u64) -> bool {
        self.log.faulty().range(..first).any(|&f| {
            self.log
                .starting(f)
                .is_some_and(|e| e.header.is_none() || e.mark.is_incarnation())
        })
    }

    fn has_unresolved_incarnation_for_view(&self, first: u64) -> bool {
        let check_headerless = self.incarnations_possible();
        self.log.faulty().range(..first).any(|&f| {
            self.log.starting(f).is_some_and(|e| {
                e.mark.is_incarnation() || (check_headerless && e.header.is_none())
            })
        })
    }

    fn record_log_incarnation(&mut self, first: u64, body: IncarnationBody) {
        self.log_incarnations.insert(first, body);
        self.incarnations_taken_since_log_view.insert(first);
    }

    fn verify_incarnation_body_at(
        &mut self,
        first: u64,
        body: IncarnationBody,
        out: &mut Vec<Output>,
    ) -> bool {
        let parent_inc = self.incarnation_at(first.saturating_sub(1)).0;
        if parent_inc.checked_add(1) != Some(body.incarnation) {
            self.halt_damaged("incarnation batch number is not one above parent", out);
            return false;
        }
        self.record_log_incarnation(first, body);
        if first > self.commit && self.commit_mem >= first {
            self.lower_memory_floor_for_incarnation(first.saturating_sub(1));
        }
        true
    }

    fn verify_and_record_incarnation(
        &mut self,
        h: &BatchHeader,
        frame: &[u8],
        out: &mut Vec<Output>,
    ) -> bool {
        let Ok((parsed_h, _at, body)) = parse_incarnation_batch_body(frame) else {
            self.halt_damaged("incarnation batch failed structural check", out);
            return false;
        };
        if parsed_h != *h {
            self.halt_damaged("incarnation batch header mismatch", out);
            return false;
        }
        self.verify_incarnation_body_at(h.first.0, body, out)
    }

    fn truncate_incarnations(&mut self, after: u64) {
        let cutoff = after.saturating_add(1);
        let _ = self.log_incarnations.split_off(&cutoff);
        let _ = self.incarnations_taken_since_log_view.split_off(&cutoff);
        let _ = self.pending_fences.split_off(&cutoff);
        self.sb_incarnation_trusted = false;
    }

    fn release_incarnations(&mut self, upto: u64) {
        let kept = self.log_incarnations.split_off(&(upto.saturating_add(1)));
        if let Some((_, last_body)) = self.log_incarnations.pop_last() {
            self.base_incarnation = (last_body.incarnation, last_body.decided_at);
        }
        self.log_incarnations = kept;
    }

    fn incarnation_from_list(list: &[(u32, Lsn, u64)], base: u64) -> (u32, u64) {
        list.iter()
            .rev()
            .find(|&&(_, boundary, _)| boundary.0 < base)
            .map_or((0, 0), |&(ended, _, decided_at)| {
                (ended.saturating_add(1), decided_at)
            })
    }

    fn note_followed_view_incarnation(&mut self, incarnation: u32, incarnation_at: u64) {
        self.followed_view_incarnation = match self.followed_view_incarnation {
            Some(prev) if prev.0 > incarnation => Some(prev),
            _ => Some((incarnation, incarnation_at)),
        };
    }

    fn snapshot_crosses_incarnation(&self, base: u64) -> (bool, bool) {
        let prev_at_base = self.incarnation_at(base);
        let prev_head = self.log_incarnation();
        let from_view = self
            .followed_view_incarnation
            .is_some_and(|f_inc| f_inc != prev_head);
        let from_noted = self.noted.is_some_and(|(lsn, _)| lsn.0 >= base) && {
            let noted_at = Self::incarnation_from_list(&self.noted_list, base);
            noted_at != prev_at_base || noted_at != prev_head
        };
        let known_diff = from_view || from_noted;
        let known_same = self
            .followed_view_incarnation
            .is_some_and(|f_inc| f_inc == prev_head)
            && !from_noted;
        (known_diff, known_same)
    }

    fn refresh_base_incarnation_from_noted(&mut self) {
        let base = self.log.base();
        if self.noted.is_some_and(|(lsn, _)| lsn.0 >= base) {
            self.base_incarnation = Self::incarnation_from_list(&self.noted_list, base);
        }
    }

    fn write_log_view_superblock(&mut self, out: &mut Vec<Output>) -> bool {
        let prev_inc = self.sb_incarnation;
        let prev_inc_at = self.sb_incarnation_at;
        let prev_inc_trusted = self.sb_incarnation_trusted;
        let prev_exp = self.desired_exposed;
        let prev_q = self.desired_q_rec;
        let prev_max_ack = self.max_sent_mem_ack;
        let prev_last_at = self.last_mem_ack_at;
        let resolved = !self.has_unresolved_incarnation_for_view(self.log.head().saturating_add(1))
            && !self.requires_noted_base();
        let (inc, inc_at) = self.log_incarnation();
        self.sb_incarnation = inc;
        self.sb_incarnation_at = inc_at;
        self.sb_incarnation_trusted = resolved || prev_inc_trusted;
        if !self.incarnations_taken_since_log_view.is_empty() {
            self.desired_exposed = false;
            self.desired_q_rec = 0;
            self.max_sent_mem_ack = 0;
            self.last_mem_ack_at = None;
        }
        if self.write_superblock(out) {
            self.incarnations_taken_since_log_view.clear();
            true
        } else {
            self.sb_incarnation = prev_inc;
            self.sb_incarnation_at = prev_inc_at;
            self.sb_incarnation_trusted = prev_inc_trusted;
            self.desired_exposed = prev_exp;
            self.desired_q_rec = prev_q;
            self.max_sent_mem_ack = prev_max_ack;
            self.last_mem_ack_at = prev_last_at;
            false
        }
    }

    /// Effective voting-member `accept_loss` quorum in force for the current
    /// membership (`restart_quorum` clamped into `[quorum, members.len()]`, or
    /// `quorum` when unset).
    pub fn effective_restart_quorum(&self) -> usize {
        let q = self.members.quorum();
        let n = self.members.len();
        self.cfg.restart_quorum.unwrap_or(q).clamp(q, n)
    }

    fn requires_noted_base(&self) -> bool {
        self.log.base() > 0
            && self.noted.is_none_or(|(lsn, _)| lsn.0 < self.log.base())
            && (self.cfg.memory_acks.is_on()
                || self.sb_durable.exposed
                || self.sb_durable.incarnation > 0
                || !self.log_incarnations.is_empty())
    }

    fn check_operator_waiver(&self, offered: &[(u16, Dvc)]) -> Option<IncarnationCause> {
        if !self.v1_peers.is_empty() {
            return None;
        }
        let accept_count = offered
            .iter()
            .filter(|(_, d)| d.flags & Body::DVC_FLAG_ACCEPT_LOSS != 0)
            .count();
        (accept_count >= self.effective_restart_quorum()).then_some(IncarnationCause::Operator)
    }

    fn check_waiver(&self, offered: &[(u16, Dvc)]) -> Option<IncarnationCause> {
        if let Some(cause) = self.check_operator_waiver(offered) {
            return Some(cause);
        }
        if !self.v1_peers.is_empty() {
            return None;
        }
        let n = self.members.len();
        if offered.len() == n
            && offered
                .iter()
                .all(|(_, d)| d.flags & Body::DVC_FLAG_AUTO_ALLOWED != 0)
        {
            let latest_prior = offered
                .iter()
                .filter(|(_, d)| d.incarnation > 0)
                .map(|(_, d)| d.incarnation_at)
                .max();
            let window_ok = match latest_prior {
                None => true,
                Some(max_at) => max_at
                    .checked_add(self.cfg.incarnation_auto_window_ms)
                    .is_some_and(|ready_at| self.wall_ms >= ready_at),
            };
            if window_ok {
                return Some(IncarnationCause::Automatic);
            }
        }
        None
    }

    fn check_view_incarnation(&mut self, out: &mut Vec<Output>) {
        let Some((view, head, exp_inc, exp_at)) = self.view_inc_check else {
            return;
        };
        if self.pair_recovery.is_none() && view != self.view {
            self.view_inc_check = None;
            return;
        }
        if head < self.log.base() {
            self.view_inc_check = None;
            return;
        }
        let Some(matched) = self.sync.as_ref().map(|s| s.matched) else {
            return;
        };
        if matched < head || self.log.head() < head {
            return;
        }
        if self.has_unresolved_incarnation_before(head.saturating_add(1)) {
            return;
        }
        if self.log.base() > 0
            && self.noted.is_none_or(|(lsn, _)| lsn.0 < self.log.base())
            && (exp_inc > 0 || self.requires_noted_base())
        {
            return;
        }
        let actual = self.incarnation_at(head);
        self.view_inc_check = None;
        if actual != (exp_inc, exp_at) {
            self.halt_damaged(
                "StartView or RecoveryResponse incarnation disagrees with log",
                out,
            );
        }
    }

    fn last_record_timestamp(frame: &[u8]) -> Option<Timestamp> {
        let last = batch_records(frame).last()?;
        let inner = if last.len() >= 108 && &last[..4] == b"ZREN" {
            let total_len = u32::from_le_bytes([last[8], last[9], last[10], last[11]]) as usize;
            if (total_len == 108 || total_len == 116) && total_len <= last.len() {
                let expected = u32::from_le_bytes([
                    last[total_len - 4],
                    last[total_len - 3],
                    last[total_len - 2],
                    last[total_len - 1],
                ]);
                if zr_base::crc32c(&last[..total_len - 4]) != expected {
                    return None;
                }
                &last[total_len..]
            } else {
                return None;
            }
        } else {
            last
        };
        RecordView::parse(inner).ok().map(|v| v.at)
    }

    fn read_boundary_time_done(
        &mut self,
        seq: u64,
        first: u64,
        hash: u64,
        view: u64,
        bytes: Option<Bytes>,
    ) {
        if self.status != Status::ViewChange || self.view != view {
            return;
        }
        let valid = bytes.and_then(|b| {
            check_replica_batch_mark(&b)
                .ok()
                .filter(|(h, mark)| h.first.0 == first && batch_header_hash_for(h, *mark) == hash)
                .map(|_| b)
        });
        let Some(frame) = valid else {
            if let Some(i) = self.log.index_starting(first) {
                let e = self.log.get(i);
                if e.written < seq && e.intact {
                    let (first_lsn, last_lsn) = (e.first, e.last);
                    self.log.mark_faulty(i);
                    self.held = self.held.min(first.saturating_sub(1));
                    self.counters.found_faulty += 1;
                    self.push_event(ReplicaEvent::BatchDamaged {
                        first_lsn,
                        last_lsn,
                        reason: "boundary_batch_corrupt",
                    });
                }
            }
            if let Some(w) = self.install.as_mut().and_then(|i| i.waiver.as_mut()) {
                w.reading_time = false;
            }
            return;
        };
        let Some(ts) = Self::last_record_timestamp(&frame) else {
            // Keep `reading_time = true` so the view waits instead of spinning reads.
            self.record_anomaly("read_boundary_time_done");
            self.wait_reason = Some("boundary batch has no valid record timestamp");
            return;
        };
        self.remember(first, hash, frame);
        if let Some(w) = self.install.as_mut().and_then(|i| i.waiver.as_mut()) {
            w.boundary_time = Some(ts);
            w.reading_time = false;
        }
    }

    fn lower_memory_floor_for_incarnation(&mut self, after: u64) {
        let floor = after.max(self.commit);
        self.commit_mem = self.commit_mem.min(floor);
        self.primary_commit_mem = self.primary_commit_mem.min(floor);
        self.wanted_mem = self.wanted_mem.min(floor);
        self.sent_mem_ack = self.sent_mem_ack.min(floor);
        self.max_sent_mem_ack = self.max_sent_mem_ack.min(floor);
    }

    #[must_use]
    fn cut_after_for_incarnation(&mut self, after: u64, out: &mut Vec<Output>) -> bool {
        if after < self.commit {
            self.record_anomaly("cut_after_for_incarnation");
            return false;
        }
        let saved = (
            self.commit_mem,
            self.primary_commit_mem,
            self.wanted_mem,
            self.sent_mem_ack,
            self.max_sent_mem_ack,
        );
        self.lower_memory_floor_for_incarnation(after);
        if self.cut_after(after, out) {
            true
        } else {
            (
                self.commit_mem,
                self.primary_commit_mem,
                self.wanted_mem,
                self.sent_mem_ack,
                self.max_sent_mem_ack,
            ) = saved;
            false
        }
    }

    #[must_use]
    fn truncate_for_incarnation(&mut self, after: u64, out: &mut Vec<Output>) -> bool {
        if after < self.commit || (!self.anchored && after < self.recorded_commit()) {
            self.record_anomaly("truncate_for_incarnation");
            return false;
        }
        let saved = (
            self.commit_mem,
            self.primary_commit_mem,
            self.wanted_mem,
            self.sent_mem_ack,
            self.max_sent_mem_ack,
        );
        self.lower_memory_floor_for_incarnation(after);
        if self.truncate(after, out) {
            true
        } else {
            (
                self.commit_mem,
                self.primary_commit_mem,
                self.wanted_mem,
                self.sent_mem_ack,
                self.max_sent_mem_ack,
            ) = saved;
            false
        }
    }

    /// A member node other than this replica, drawn at random.
    fn pick_peer(&mut self) -> Option<u16> {
        self.members.pick_peer(&mut self.rng, self.cfg.replica)
    }

    /// The most disk operations outstanding before appends, reads and
    /// repairs wait (D320).
    fn room(&self) -> bool {
        self.ops.len() < self.cfg.max_disk_ops()
    }

    // ----- Keeping the log for a peer catching up -----

    /// How long the log is kept for a peer after its last request that
    /// kept it, and after its last that asked for something new: as long as
    /// an asker waits for a silent source, its tries at the back-off's cap,
    /// and at least the election timeout for which a request for a snapshot
    /// keeps the log where the room for a peer is 0. 6.4 s at the default
    /// request timeout.
    fn hold_timeout(&self) -> Nanos {
        self.cfg
            .request_timeout
            .saturating_mul(u64::from(TRANSFER_TRIES) * BACK_OFF_CAP)
            .max(self.cfg.election_timeout)
    }

    /// Whether a peer that last asked for a snapshot at `asked`, if it
    /// has, did so within an election timeout of `now`.
    fn asked_for_snapshot(&self, now: Nanos, asked: Option<Nanos>) -> bool {
        asked.is_some_and(|at| now < at.saturating_add(self.cfg.election_timeout))
    }

    /// The position a request after `pos` keeps the log after: the end of
    /// the batch `margin` batches before the first that ends after `pos`,
    /// or the log's start where there are fewer. `None` where the log does
    /// not hold `pos`.
    fn hold_point(&self, pos: u64, margin: usize) -> Option<u64> {
        if pos < self.log.base() || pos > self.log.head() {
            return None;
        }
        let k = self.log.index_after(pos).saturating_sub(margin);
        Some(match k {
            0 => self.log.base(),
            _ => self.log.get(k - 1).last,
        })
    }

    /// The batches a request for headers or for a batch keeps below the
    /// position it names: two fetch windows, at most a quarter of the
    /// room. A peer asks for at most a window at a time, in order, so every
    /// batch it has yet to fetch lies above.
    fn hold_margin(&self) -> usize {
        let room = self.cfg.catch_up_room_in_force();
        self.cfg.fetch_window.saturating_mul(2).min(room / 4)
    }

    /// What a release does with a hold of what follows `pos` for a peer. It
    /// stands while the batches after `pos`, and their bytes, are fewer than
    /// the room the log has for a peer, and gives way past them. Where that
    /// room is 0, it stands for a peer that asked for a snapshot within an
    /// election timeout (`snapshot`), whatever the bytes, while the log has
    /// room for a pipeline of batches beside what it holds. That is the hold
    /// of before there was a room (D372): the snapshot is not outrun as long
    /// as the log does not need the room. Otherwise, where that room is 0, a
    /// release passes it over, releasing as it would without it, and keeps
    /// it for a later release: a peer that asks for its snapshot again after
    /// an election timeout has the log kept for it again, as it had before
    /// there was a room.
    fn keep(&self, pos: u64, snapshot: bool) -> Keep {
        match self.cfg.catch_up_room_in_force() {
            0 if snapshot && self.log.len() + self.cfg.pipeline < self.cfg.max_batches => {
                Keep::Hold
            }
            0 => Keep::Pass,
            room if self.log.len() - self.log.index_after(pos) < room
                && self.log.bytes_after(pos) < self.cfg.catch_up_bytes =>
            {
                Keep::Hold
            }
            _ => Keep::Yield,
        }
    }

    /// Keeps the log after `pos` for `peer`, which asked for what follows
    /// it in a request of kind `ask` that names `mark`, where the log may
    /// keep it: its slot becomes live there, or a live one is lowered to
    /// it. A batch request sets it there where the room for a peer is above
    /// 0, since the margin below it covers the batches of a window asked
    /// for before it; where that room is 0 there is no margin, and an
    /// earlier batch whose answer was lost is still needed, so it lowers
    /// the slot as the others do. A live slot whose position the log no
    /// longer holds, a release having passed it over and past it, is set to
    /// `pos` rather than lowered: the log cannot keep what it released, and
    /// what it still holds is kept. A request past its kind's mark is
    /// progress, and only such a request makes live again a slot that gave
    /// way: a peer that cannot use what it is sent asks for the same again
    /// and again, and the log is not kept for it. Where the hold would give
    /// way at once nothing changes: a hold cannot bring back what is
    /// released. Nor does anything change where the room for a peer is 0
    /// and the peer has not asked for a snapshot within an election timeout:
    /// requests for headers and batches alone keep nothing there, and a
    /// request for a snapshot keeps the log again for an election timeout,
    /// though the slot's clock of progress runs on.
    ///
    /// A request for a snapshot past its length, which this replica knows
    /// from the first chunk it read for the peer, names its length: only
    /// bytes not asked for before are progress, and there are none past the
    /// end. So the requests at the length that a peer sends while it
    /// installs the snapshot are progress once, at the first: an install
    /// moves no request on, and a hold kept for one gives way, counted, a
    /// hold timeout after that first request, where the room for a peer is
    /// 0 as elsewhere.
    fn hold_for(&mut self, now: Nanos, peer: u16, pos: u64, ask: Ask, mark: (u64, u64)) {
        if peer == self.cfg.replica {
            return;
        }
        let Some(j) = self.members.position_of_node(peer) else {
            return;
        };
        let k = ask as usize;
        let (live, mut marks, snapshot) = match self.slots[j] {
            Slot::Empty => (None, [None; 3], None),
            Slot::Live {
                need,
                moved,
                snapshot,
                marks,
                ..
            } => (Some((need, moved)), marks, snapshot),
            Slot::GaveWay { marks, .. } => (None, marks, None),
        };
        let mut mark = mark;
        if ask == Ask::Snapshot
            && let Some(Some((lsn, total))) = self.snap_sent.get(j).copied()
            && lsn == mark.0
        {
            mark.1 = mark.1.min(total);
        }
        let progress = marks[k].is_none_or(|m| mark > m);
        let snapshot = if ask == Ask::Snapshot {
            Some(now)
        } else {
            snapshot
        };
        let asked = self.asked_for_snapshot(now, snapshot);
        if self.keep(pos, asked) == Keep::Yield
            || (!asked && self.cfg.catch_up_room_in_force() == 0)
        {
            return;
        }
        let sets = ask == Ask::Batch && self.cfg.catch_up_room_in_force() > 0;
        marks[k] = marks[k].max(Some(mark));
        self.slots[j] = match (self.slots[j], live) {
            (Slot::GaveWay { .. }, _) if !progress => Slot::GaveWay { heard: now, marks },
            (_, Some((need, moved))) => Slot::Live {
                need: if sets || need < self.log.base() {
                    pos
                } else {
                    need.min(pos)
                },
                heard: now,
                moved: if progress { now } else { moved },
                snapshot,
                marks,
            },
            _ => Slot::Live {
                need: pos,
                heard: now,
                moved: now,
                snapshot,
                marks,
            },
        };
    }

    fn issue(&mut self, op: DiskOp, pending: Pending, out: &mut Vec<Output>) -> u64 {
        let seq = self.next_seq;
        self.next_seq += 1;
        if matches!(
            pending,
            Pending::Write
                | Pending::Truncate
                | Pending::Remove
                | Pending::Overwrite { .. }
                | Pending::OverwritePast { .. }
        ) {
            self.writes += 1;
        }
        self.ops.push_back((seq, pending));
        out.push(Output::Disk(op));
        seq
    }

    /// Gives the store a superblock with the replica's state. Returns
    /// whether it did, or had given the same state already.
    fn write_superblock(&mut self, out: &mut Vec<Output>) -> bool {
        if self.adopting.is_some() {
            return false;
        }
        if !self.anchored {
            // Only the write that takes the view as the log view anchors
            // the replica. Until then, its superblock is marked as
            // recovering, and says only where its log starts (D311,
            // D369).
            if self.member_role != MemberRole::Member
                || self.pair_recovery.is_some()
                || self.log_view == 0
                || self.log_view != self.view
            {
                let Some(hash) = self.log.base_hash() else {
                    // Not known yet: a start finds where the log starts as
                    // this one did.
                    return false;
                };
                let base = self.log.base();
                let state = SuperblockState {
                    cluster_id: self.cfg.cluster_id,
                    partition: self.cfg.partition,
                    commit_lsn: Lsn(base),
                    commit_chain_hash: hash,
                    base: Lsn(base),
                    base_chain_hash: hash,
                    recovering: true,
                    read_only_fence: self.superblock_read_only_fence(),
                    ..SuperblockState::default()
                };
                if state != self.sb
                    || self.area_dirty
                    || self.rolling_upgrade.pending_superblock().is_some()
                {
                    if self.disk_stalled || !self.room() {
                        self.sb_deferred = true;
                        return false;
                    }
                    if self.area_dirty {
                        let rec = self.record.clone();
                        let raw = self.notice_bytes.clone();
                        let mark = self.mark;
                        let role = self.member_role;
                        self.write_superblock_with_area(state, rec, raw, mark, role, out);
                    } else {
                        let wv = self.rolling_upgrade.pending_superblock();
                        if wv.is_some() {
                            self.staged_wire_versions = wv;
                        }
                        self.sb = state;
                        self.issue(
                            DiskOp::Superblock(state),
                            Pending::Superblock(state, wv),
                            out,
                        );
                    }
                }
                return true;
            }
        }
        let (Some(hash), Some(base_hash)) = (self.log.hash_at(self.commit), self.log.base_hash())
        else {
            self.record_anomaly("write_superblock");
            return false;
        };
        if self.disk_stalled || !self.room() {
            self.sb_deferred = true;
            return false;
        }
        if !self.anchored {
            self.anchored = true;
            self.hint_only = false;
            self.wait_reason = None;
            if let Some(m) = self.pending_mark.take() {
                self.mark = AreaMark::Mark(m);
                self.area_dirty = true;
            }
        }
        let (exposed, q_rec) = if self.desired_exposed && self.desired_q_rec > 0 {
            (true, self.desired_q_rec)
        } else {
            (false, 0)
        };
        let state = SuperblockState {
            cluster_id: self.cfg.cluster_id,
            partition: self.cfg.partition,
            view: self.log_view,
            voted_view: self.view,
            commit_lsn: Lsn(self.commit),
            commit_chain_hash: hash,
            base: Lsn(self.log.base()),
            base_chain_hash: base_hash,
            recovering: false,
            exposed,
            q_rec,
            incarnation: self.sb_incarnation,
            incarnation_at: self.sb_incarnation_at,
            read_only_fence: self.superblock_read_only_fence(),
        };
        if self.area_dirty {
            let rec = self.record.clone();
            let raw = self.notice_bytes.clone();
            let mark = self.mark;
            let role = self.member_role;
            self.write_superblock_with_area(state, rec, raw, mark, role, out);
        } else {
            let wv = self.rolling_upgrade.pending_superblock();
            if wv.is_some() {
                self.staged_wire_versions = wv;
            }
            self.sb = state;
            self.issue(
                DiskOp::Superblock(state),
                Pending::Superblock(state, wv),
                out,
            );
        }
        true
    }

    fn append(&mut self, h: BatchHeader, frame: Bytes, out: &mut Vec<Output>) {
        self.append_with_mark(h, BatchMark::Plain, frame, out);
    }

    fn append_with_mark(
        &mut self,
        h: BatchHeader,
        mark: BatchMark,
        frame: Bytes,
        out: &mut Vec<Output>,
    ) {
        let first = h.first.0;
        let hash = batch_header_hash_for(&h, mark);
        let op = DiskOp::Append {
            first,
            frame: frame.clone(),
        };
        let seq = self.issue(op, Pending::Write, out);
        self.log.push(Entry {
            first,
            last: h.last().0,
            hash: Some(hash),
            header: Some(h),
            mark,
            intact: true,
            written: seq,
            total: 0,
        });
        if self.cfg.memory_acks.is_on() {
            self.record_queued_at(first, h.last().0, seq);
        }
        self.note_learner_mark(first, mark.is_group(), &frame);
        self.remember(first, hash, frame);
    }

    fn replace_with_mark(
        &mut self,
        i: usize,
        h: BatchHeader,
        mark: BatchMark,
        frame: Bytes,
        from_peer: Option<u16>,
        out: &mut Vec<Output>,
    ) {
        let first = h.first.0;
        let hash = batch_header_hash_for(&h, mark);
        debug_assert!(!self.log.is_joined(first));
        let op = DiskOp::Replace {
            first,
            frame: frame.clone(),
        };
        let seq = self.issue(op, Pending::Write, out);
        self.log.rewritten_mark(i, h, mark, seq);
        if self.cfg.memory_acks.is_on() {
            self.record_queued_at(first, h.last().0, seq);
        }
        self.held = self.held.min(first - 1);
        if i > 0 && self.log.get(i - 1).hash.is_none() {
            self.log.learn(i - 1, h.parent, None);
        } else if i == 0 {
            // The batch the next one chains onto, by its chain hash: what it
            // follows is the chain hash at the base, if that was not known
            // (D369).
            self.log.learn_base(h.parent);
        }
        self.counters.repaired += 1;
        self.push_event(ReplicaEvent::BatchRepaired {
            first_lsn: first,
            last_lsn: h.last().0,
            view: h.view,
            from_peer,
        });
        self.note_learner_mark(first, mark.is_group(), &frame);
        self.remember(first, hash, frame);
    }

    fn recorded_commit(&self) -> u64 {
        self.recorded
            .filter(|rec| rec.check == CommitCheck::Pending)
            .map_or(0, |rec| rec.commit)
    }

    fn commit_check_failed(&self) -> bool {
        self.recorded
            .is_some_and(|rec| rec.check == CommitCheck::Failed)
    }

    /// Checks the chain hash at the recorded commit point once `matched` first
    /// reaches or passes it, before `follow_commit` or any subsequent release.
    fn check_recorded(&mut self, out: &mut Vec<Output>) {
        let Some(matched) = self.sync.as_ref().map(|s| s.matched) else {
            return;
        };
        let Some(rec) = self.recorded.as_mut() else {
            return;
        };
        if rec.check != CommitCheck::Pending || matched < rec.commit {
            return;
        }
        let c = rec.commit;
        let h = rec.commit_hash;
        if self.log.hash_at(c) == Some(h) {
            rec.check = CommitCheck::Passed;
            if c > self.commit {
                self.set_commit(c, out);
            }
        } else {
            rec.check = CommitCheck::Failed;
            self.record_anomaly("check_recorded");
        }
    }

    /// Verifies that an incoming batch header `h` covering or reaching past a
    /// pending recorded commit point matches its chain hash before modifying
    /// local disk state there. Returns `false` and flags the check failed once
    /// on contradiction.
    fn check_header_against_recorded(&mut self, mh: &MarkedHeader) -> bool {
        let Some(rec) = self.recorded.as_mut() else {
            return true;
        };
        match rec.check {
            CommitCheck::Passed => return true,
            CommitCheck::Failed => return false,
            CommitCheck::Pending => {}
        }
        let h = &mh.header;
        let first = h.first.0;
        let last = h.last().0;
        if last < rec.commit {
            return true;
        }
        let matches = if last == rec.commit {
            mh.hash() == rec.commit_hash
        } else if first <= rec.commit {
            false
        } else {
            self.log.hash_at(rec.commit) == Some(rec.commit_hash)
        };
        if !matches {
            rec.check = CommitCheck::Failed;
            self.record_anomaly("check_header_against_recorded");
            return false;
        }
        true
    }

    /// Advances the recorded commit point when a snapshot install or release
    /// moves the log's base past it, checking the chain hash when it lands
    /// directly on the recorded commit point.
    fn advance_recorded(&mut self, base: u64, base_hash: u64) {
        let Some(rec) = self.recorded.as_mut() else {
            return;
        };
        if rec.check != CommitCheck::Pending || base < rec.commit {
            return;
        }
        if base == rec.commit && base_hash != rec.commit_hash {
            rec.check = CommitCheck::Failed;
            self.record_anomaly("advance_recorded");
            return;
        }
        rec.commit = base;
        rec.commit_hash = base_hash;
        rec.check = CommitCheck::Passed;
    }

    /// Removes every entry of `self.past` whose first position lies in
    /// `first..=last`.
    fn drop_past_range(&mut self, first: u64, last: u64) {
        if first > last || self.past.is_empty() {
            return;
        }
        let keys: Vec<u64> = self.past.range(first..=last).map(|(&k, _)| k).collect();
        for k in keys {
            self.past.remove(&k);
        }
    }

    /// Moves every batch of `self.log` starting after `after` into `self.past`
    /// without issuing any disk operation.
    fn move_tail_to_past(&mut self, after: u64) {
        if self.log.head() <= after {
            return;
        }
        let from = self.log.index_after(after);
        let moved: Vec<(u64, PastEntry)> = self
            .log
            .entries()
            .range(from..)
            .filter(|e| e.first > after && !(self.log.is_joined(e.first) && e.first > after + 1))
            .map(|e| {
                (
                    e.first,
                    PastEntry {
                        found: Found {
                            first: e.first,
                            header: e.header,
                            intact: e.intact,
                            marked: e.mark.is_group(),
                        },
                        mark: e.mark,
                        inc_body: self.log_incarnations.get(&e.first).copied(),
                        written: e.written,
                    },
                )
            })
            .collect();
        let _ = self.log.truncate_after(after);
        self.truncate_incarnations(after);
        self.truncate_queued_at(after);
        self.held = self.held.min(self.log.head());
        for (first, entry) in moved {
            self.past.insert(first, entry);
        }
        self.fetch
            .retain(|&first, f| f.kind == Kind::Append || first <= after);
        self.repairs.retain(|&first, _| first <= after);
        self.learner_named_marks.retain(|&first, _| first <= after);
    }

    /// Cuts the log after `after`. On an anchored replica this is
    /// [`Self::truncate`]. On an unanchored replica entries at or below the
    /// recorded commit point, entries at or past the first headerless batch or
    /// chain break, and everything in `self.past` stay on disk to be judged
    /// against the followed log's headers.
    #[must_use]
    fn cut_after(&mut self, after: u64, out: &mut Vec<Output>) -> bool {
        if self.anchored {
            return self.truncate(after, out);
        }
        if self.commit_check_failed() {
            return false;
        }
        if after < self.commit {
            self.record_anomaly("cut_after");
            return false;
        }
        if after < self.commit_mem {
            self.record_anomaly("cut_after");
            debug_assert!(
                after >= self.commit_mem,
                "cut after {after} falls below memory commit point {}",
                self.commit_mem
            );
            return false;
        }
        if self.log.head() <= after {
            return true;
        }
        if after < self.recorded_commit() {
            self.move_tail_to_past(after);
            return true;
        }
        let from = self.log.index_after(after);
        let mut prev_hash = self.log.hash_at(after);
        let mut cut_count = 0usize;
        let mut cut_last = after;
        for e in self.log.entries().range(from..) {
            let Some(h) = e.header else {
                break;
            };
            if prev_hash != Some(h.parent) {
                break;
            }
            prev_hash = Some(batch_header_hash_for(&h, e.mark));
            cut_last = e.last;
            cut_count += 1;
        }
        if cut_count == 0 {
            self.move_tail_to_past(after);
            return true;
        }
        let total_tail = self.log.len() - from;
        if cut_count < total_tail {
            self.move_tail_to_past(cut_last);
        }
        let removed = self.log.truncate_after(after);
        self.truncate_incarnations(after);
        self.truncate_queued_at(after);
        self.held = self.held.min(self.log.head());
        self.counters.truncated += removed as u64;
        if self.past.is_empty() {
            self.issue(DiskOp::Truncate { after }, Pending::Truncate, out);
        } else {
            self.issue(
                DiskOp::Remove {
                    first: after + 1,
                    last: cut_last,
                },
                Pending::Remove,
                out,
            );
        }
        self.fetch
            .retain(|&first, f| f.kind == Kind::Append || first <= after);
        self.repairs.retain(|&first, _| first <= after);
        self.learner_named_marks.retain(|&first, _| first <= after);
        true
    }

    /// Removes the batches after `after`. Never at or below the durable commit
    /// point (D316) or the volatile memory commit point within an incarnation.
    /// Returns `false` when refusing an illegal cut.
    #[must_use]
    fn truncate(&mut self, after: u64, out: &mut Vec<Output>) -> bool {
        if after < self.commit || (!self.anchored && after < self.recorded_commit()) {
            self.record_anomaly("truncate");
            return false;
        }
        if after < self.commit_mem {
            self.record_anomaly("truncate");
            debug_assert!(
                after >= self.commit_mem,
                "truncation after {after} cuts below memory commit point {}",
                self.commit_mem
            );
            return false;
        }
        if self.log.head() <= after {
            return true;
        }
        let removed = self.log.truncate_after(after);
        self.truncate_incarnations(after);
        self.truncate_queued_at(after);
        self.held = self.held.min(self.log.head());
        self.counters.truncated += removed as u64;
        self.issue(DiskOp::Truncate { after }, Pending::Truncate, out);
        self.fetch
            .retain(|&first, f| f.kind == Kind::Append || first <= after);
        self.repairs.retain(|&first, _| first <= after);
        self.learner_named_marks.retain(|&first, _| first <= after);
        true
    }

    /// Keeps a recent batch for peers that ask for it.
    fn remember(&mut self, first: u64, hash: u64, frame: Bytes) {
        let _ = self.note_frame_fences(first, &frame);
        if self.cache.insert(first, (hash, frame)).is_none() {
            self.cache_order.push_back(first);
        }
        let cap = 2 * self.cfg.pipeline + 64;
        while self.cache.len() > cap {
            let Some(old) = self.cache_order.pop_front() else {
                break;
            };
            self.cache.remove(&old);
        }
    }

    fn set_commit(&mut self, c: u64, out: &mut Vec<Output>) {
        let c = self.r9_cap(c);
        if c <= self.commit {
            return;
        }
        let prev_fence = self.superblock_read_only_fence();
        while let Some((&lsn, &(fenced, epoch))) = self.pending_fences.first_key_value() {
            if lsn > c {
                break;
            }
            self.pending_fences.pop_first();
            Self::apply_fence_transition(&mut self.read_only_fence, fenced, epoch);
            let _ = self
                .read_only_fence
                .advance_epoch(u64::from(self.record.epoch));
        }
        let fence_changed = self.superblock_read_only_fence() != prev_fence;
        self.commit = c;
        self.commit_mem = self.commit_mem.max(c);
        self.prune_queued_at();
        self.blocked_since = None;
        out.push(Output::Committed { lsn: Lsn(c) });
        let since = self
            .log
            .index_after(c)
            .saturating_sub(self.log.index_after(self.sb.commit_lsn.0));
        if since as u64 >= self.cfg.commit_every || fence_changed {
            self.write_superblock(out);
        }
    }

    /// Whether this primary has stood behind its own damage for an election
    /// timeout: a faulty batch above its commit point, and the commit point
    /// not moving. Either no peer holds the batch, and then it was never
    /// committed and only a new view, chosen from logs without it, can move
    /// on; or no peer can be reached, and then a new view is due anyway
    /// (D322).
    fn blocked(&mut self, now: Nanos) -> bool {
        let damaged = self.log.faulty().range(self.commit + 1..).next().is_some();
        if self.members.len() < 2 || !damaged {
            self.blocked_since = None;
            return false;
        }
        let since = *self.blocked_since.get_or_insert(now);
        now >= since + self.cfg.election_timeout
    }

    /// Moves the held point over each batch after it that is whole, whose
    /// chain hash is known and whose last write the store has answered. It
    /// is pulled back where a batch is found damaged, written again or
    /// removed, so it never stands on a write the store still has in hand.
    ///
    /// A group of one has no peer to hold a batch for it or to give it one
    /// again: what it has committed counts as held, as it always did, or
    /// one damaged batch would stop it for good.
    fn advance_held(&mut self) {
        if !self.has_peers() {
            self.held = self.held.max(self.commit);
        }
        let base = self.log.base();
        if self.held < base {
            // The log starts later than it did: what is below is held by a
            // snapshot, and counts once the store has answered every write
            // it was given before the start moved.
            if self.done_seq < self.base_after {
                return;
            }
            self.held = base;
        }
        let mut i = self.log.index_after(self.held);
        while i < self.log.len() {
            let e = self.log.get(i);
            if !e.intact || e.written > self.done_seq || e.hash.is_none() {
                break;
            }
            self.held = e.last;
            i += 1;
        }
        if self.held >= self.wanted_mem {
            self.wanted_q = 0;
        }
        self.prune_queued_at();
    }

    /// Whether the log is whole, so that a view may start from it (D315):
    /// no write outstanding, every chain hash known, and nothing faulty
    /// above the commit point.
    fn clean(&self) -> bool {
        self.writes == 0
            && self.past.is_empty()
            && self.log.unknown().is_empty()
            && self.log.faulty().range(self.commit + 1..).next().is_none()
    }

    fn stop(&mut self, out: &mut Vec<Output>) {
        self.clear_proposed(out);
        self.continued_from = None;
        self.status = Status::Stopped;
        for r in self.reads.drain(..) {
            out.push(Output::ReadFailed {
                id: r.id,
                refusal: Refusal::new(RefusalCode::Stopped, "the replica has stopped"),
            });
        }
        out.push(Output::Role {
            epoch: self.record.epoch,
            view: self.view,
            role: Role::Stopped,
        });
    }

    /// Forgets what belonged to the view being left.
    fn clear_view_state(&mut self, out: &mut Vec<Output>) {
        self.clear_view_state_inner(false, out);
    }

    fn clear_view_state_inner(&mut self, keep_proposed: bool, out: &mut Vec<Output>) {
        if keep_proposed {
            self.end_active_hold(self.last_now);
            self.pending_change = None;
            self.open_entry = None;
            self.loading_open_entry = None;
            self.loading_learner_recovered = 0;
        } else {
            self.clear_proposed(out);
        }
        self.peer_heard.fill(None);
        self.peer_low_water.fill(0);
        self.learner_low_water.clear();
        self.leader_low_water = 0;
        self.sent_low_water = 0;
        self.continued_from = None;
        self.leadership_transfer = None;
        for r in self.reads.drain(..) {
            out.push(Output::ReadFailed {
                id: r.id,
                refusal: Refusal::not_leader(None, "the primary left its view"),
            });
        }
        self.acks.fill(0);
        self.acks_mem.fill(0);
        self.recovered.fill(0);
        self.rounds.fill(0);
        self.round = 0;
        self.leases.fill(0);
        self.sent.clear();
        self.blocked_since = None;
        self.primary_commit = 0;
        self.primary_commit_mem = 0;
        self.wanted_mem = 0;
        self.wanted_q = 0;
        self.view_head = u64::MAX;
        self.seen_round = 0;
        self.sent_ack = 0;
        self.sent_mem_ack = 0;
        self.echo = false;
        self.bound_noted = None;
        self.not_exposed_noted = None;
        self.lost_goal = None;
        if self.k_wait_noted {
            self.k_wait_noted = false;
            self.wait_reason = None;
        }
        self.asking = None;
        self.sync = None;
        self.pair_recovery = None;
        self.probe = None;
        self.early.clear();
        self.install = None;
        self.view_inc_check = None;
        self.followed_view_incarnation = None;
        self.svc = 0;
        self.svc_sent = None;
        self.dvc_sent = None;
        self.dvcs.fill(None);
        // What is asked for to repair a batch of this log, or to write over
        // one, outlives the view: the batch is safe to write whatever view
        // comes.
        self.fetch.retain(|_, f| f.kind != Kind::Append);
        self.arrived.clear();
    }

    /// Does whatever the state now allows.
    fn progress(&mut self, now: Nanos, out: &mut Vec<Output>) {
        if self.idle {
            return;
        }
        self.advance_held();
        if self.member_role == MemberRole::Retired {
            self.advance_readable();
            self.maybe_clear_exposure_for_shutdown(out);
            return;
        }
        let vote_pending = self.member_role == MemberRole::Member
            && self.anchored
            && !self.sb_durable.recovering
            && self.sb_durable.voted_view < self.view;
        match self.status {
            Status::Stopped => return,
            Status::Crossing => {
                self.crossing_progress(now, out);
                if self.status == Status::Stopped {
                    return;
                }
                if self.adopting.is_none() {
                    self.transfer_progress(now, out);
                }
                self.advance_readable();
                return;
            }
            Status::Recovering => {
                if let Some(pr) = self.pair_recovery {
                    if !pr.anchored_written {
                        self.sync_progress(now, out);
                        if self.status == Status::Stopped {
                            return;
                        }
                    }
                    self.finish_pair_recovery(now, out);
                    if self.status == Status::Stopped {
                        return;
                    }
                }
            }
            Status::ViewChange => {
                self.view_change_progress(now, out);
                if self.install.is_some() {
                    if !vote_pending {
                        self.sync_progress(now, out);
                        if self.status == Status::Stopped {
                            return;
                        }
                    }
                    self.finish_install(now, out);
                    if self.status == Status::Stopped {
                        return;
                    }
                }
            }
            Status::Normal => {
                if self.is_primary() {
                    self.maybe_clear_lost_memory();
                    self.ensure_open_entry(out);
                    self.update_change_progress(now, out);
                    self.try_commit(now, out);
                    self.leadership_transfer_progress(now, out);
                } else {
                    if !vote_pending {
                        self.sync_progress(now, out);
                    }
                    self.check_view_incarnation(out);
                    if self.status == Status::Stopped {
                        return;
                    }
                    self.follow_commit(out);
                    self.declare(out);
                    self.maybe_clear_lost_memory();
                    self.ack(now, out);
                }
            }
        }
        if !vote_pending {
            self.probe_progress(now, out);
        }
        self.drain_repairs(out);
        if self.status == Status::Stopped {
            return;
        }
        if !vote_pending {
            self.request_repairs(now, out);
        }
        if self.snapshot_needed
            && self.transfer.is_none()
            && self.status != Status::Crossing
            && self.adopting.is_none()
            && now >= self.snap_repair_wait_until
        {
            self.start_local_snapshot_repair(now);
        }
        if !vote_pending {
            self.transfer_progress(now, out);
        }
        self.advance_readable();
        self.maybe_clear_exposure_for_shutdown(out);
    }

    /// Moves the readable point over each batch after it that is
    /// committed, written in its committed form and whole. It never moves
    /// back: a batch it has passed is the committed one wherever its copy
    /// on disk is whole, and a copy that is not fails its checksum when it
    /// is read (D339).
    fn advance_readable(&mut self) {
        let mut i = self.log.index_after(self.readable);
        while i < self.log.len() {
            let e = self.log.get(i);
            if e.last > self.commit
                || !e.intact
                || e.written > self.done_seq
                || e.hash.is_none()
                || self.log.faulty().contains(&e.first)
            {
                break;
            }
            self.readable = e.last;
            i += 1;
        }
    }

    // ----- Normal operation -----

    fn heartbeat(&mut self, now: Nanos, out: &mut Vec<Output>) {
        self.round += 1;
        if self.cfg.query_mode == QueryMode::Lease {
            let grain = self.cfg.lease_duration / SENT_GRAIN;
            if self
                .sent
                .back()
                .is_none_or(|&(_, at)| now >= at.saturating_add(grain))
            {
                if self.sent.len() == SENT_KEPT {
                    self.sent.pop_front();
                }
                self.sent.push_back((self.round, now));
            }
        }
        let body = Body::Commit {
            commit: self.commit,
            commit_mem: self.wire_commit_mem(),
            head: self.log.head(),
            round: self.round,
        };
        self.send_all_with_learner(body, out);
        self.next_heartbeat = now + self.cfg.heartbeat;
        if let Some(pending) = self.pending_change.as_mut() {
            pending.retry_at_heartbeat = false;
        }
        self.sample_learner_and_eval(now, out);
    }

    fn active_memory_quorum(&self) -> Option<u8> {
        if !self.memory_acks_active() {
            return None;
        }
        let quorum = self.cfg.memory_acks.quorum()?;
        u8::try_from(quorum.count(self.members.len())).ok()
    }

    fn wire_commit_mem(&self) -> u64 {
        if self.memory_acks_active() {
            self.commit_mem
        } else {
            self.commit
        }
    }

    /// Stops `pos` strictly before the first unadopted group entry above
    /// `max(commit, record.q)` and strictly before the first uncommitted
    /// incarnation entry above `commit`.
    fn control_cap(&self, pos: u64) -> u64 {
        let mut out = pos;
        if let Some(q) = self.log.first_marked_after(self.commit.max(self.record.q)) {
            out = out.min(q.saturating_sub(1));
        }
        if let Some(inc) = self.log.first_incarnation_after(self.commit) {
            out = out.min(inc.saturating_sub(1));
        }
        out
    }

    /// Whether the durable superblock has anchored this replica and recorded
    /// the current view as both view and log view (plus active epoch).
    fn mem_ready(&self) -> bool {
        self.epoch_durable()
            && self.anchored
            && !self.sb_durable.recovering
            && self.sb_durable.view == self.view
            && self.sb_durable.voted_view == self.view
    }

    fn state_exposes(s: &SuperblockState, q: u8) -> bool {
        !s.recovering && s.exposed && s.q_rec > 0 && s.q_rec <= q
    }

    fn has_pending_superblock(&self) -> bool {
        self.ops.iter().any(|(_, op)| {
            matches!(
                op,
                Pending::Superblock(_, _) | Pending::SuperblockWithArea { .. }
            )
        })
    }

    /// Whether every superblock state that is durable, in flight, or queued
    /// holds `exposed` with `q_rec <= q`, and shutdown has not begun.
    fn exposed_for(&self, q: u8) -> bool {
        if q == 0
            || self.shutting_down
            || !self.desired_exposed
            || self.desired_q_rec == 0
            || self.desired_q_rec > q
            || !Self::state_exposes(&self.sb_durable, q)
            || !Self::state_exposes(&self.sb, q)
        {
            return false;
        }
        for (_, op) in &self.ops {
            if let Pending::Superblock(s, _) | Pending::SuperblockWithArea { state: s, .. } = op
                && !Self::state_exposes(s, q)
            {
                return false;
            }
        }
        true
    }

    fn note_not_exposed(&mut self, target: u64) {
        let token = (target, self.held);
        if self.not_exposed_noted != Some(token) {
            self.not_exposed_noted = Some(token);
            self.counters.memory_fallback_not_exposed += 1;
        }
    }

    fn ensure_exposed(&mut self, q: u8, out: &mut Vec<Output>) {
        if q == 0 || self.shutting_down || !self.mem_ready() || !self.memory_acks_active() {
            return;
        }
        let need_write = !self.desired_exposed || self.desired_q_rec == 0 || self.desired_q_rec > q;
        if !need_write {
            return;
        }
        let prev_exposed = self.desired_exposed;
        let prev_q = self.desired_q_rec;
        self.desired_exposed = true;
        self.desired_q_rec = if prev_q == 0 { q } else { prev_q.min(q) };
        if !self.write_superblock(out) {
            self.desired_exposed = prev_exposed;
            self.desired_q_rec = prev_q;
        }
    }

    fn on_superblock_durable(&mut self, now: Nanos, prev: SuperblockState, state: SuperblockState) {
        if state.exposed {
            if self.last_mem_ack_at.is_none() || !prev.exposed || prev.q_rec != state.q_rec {
                self.last_mem_ack_at = Some(now);
            }
        } else {
            self.max_sent_mem_ack = 0;
            self.last_mem_ack_at = None;
        }
        self.not_exposed_noted = None;
    }

    fn maybe_clear_exposure(&mut self, now: Nanos, out: &mut Vec<Output>) {
        if !self.desired_exposed
            || self.shutting_down
            || self.lost_memory
            || !self.anchored
            || !self.epoch_durable()
            || self.sb_durable.recovering
            || self.adopting.is_some()
            || self.has_pending_superblock()
            || matches!(self.status, Status::Stopped | Status::Crossing)
            || self.max_sent_mem_ack > self.held
        {
            return;
        }
        let Some(last_at) = self.last_mem_ack_at else {
            return;
        };
        if now < last_at.saturating_add(self.cfg.memory_clean_after) {
            return;
        }
        let prev_q = self.desired_q_rec;
        self.desired_exposed = false;
        self.desired_q_rec = 0;
        if !self.write_superblock(out) {
            self.desired_exposed = true;
            self.desired_q_rec = prev_q;
        }
    }

    fn maybe_clear_exposure_for_shutdown(&mut self, out: &mut Vec<Output>) {
        if !self.shutting_down
            || !self.desired_exposed
            || self.lost_memory
            || !self.anchored
            || !self.epoch_durable()
            || self.sb_durable.recovering
            || self.adopting.is_some()
            || matches!(self.status, Status::Stopped | Status::Crossing)
            || self.writes > 0
            || self.max_sent_mem_ack > self.held
        {
            return;
        }
        let prev_q = self.desired_q_rec;
        self.desired_exposed = false;
        self.desired_q_rec = 0;
        if !self.write_superblock(out) {
            self.desired_exposed = true;
            self.desired_q_rec = prev_q;
        }
    }

    fn maybe_clear_lost_memory(&mut self) {
        if !self.lost_memory
            || self.status != Status::Normal
            || !self.anchored
            || self.sb_durable.recovering
        {
            return;
        }
        let Some((goal_view, g)) = self.lost_goal else {
            return;
        };
        if goal_view != self.view {
            return;
        }
        let matched = if self.is_primary() {
            self.log.head()
        } else {
            match &self.sync {
                Some(s) => s.matched,
                None => return,
            }
        };
        if self.held >= g && matched >= g {
            self.lost_memory = false;
            self.lost_goal = None;
        }
    }

    fn required_kept(n: usize, offered: &[(u16, Dvc)]) -> usize {
        match offered
            .iter()
            .filter_map(|(_, d)| (d.q_rec > 0).then_some(usize::from(d.q_rec)))
            .min()
        {
            Some(q_min) => n.saturating_sub(q_min).saturating_add(1).max(1),
            None => 1,
        }
    }

    fn note_waiting_for_kept(&mut self) {
        if !self.k_wait_noted {
            self.k_wait_noted = true;
            self.counters.memory_view_change_waits += 1;
            self.wait_reason = Some("waiting for replicas that kept their memory");
        }
    }

    fn record_queued_at(&mut self, first: u64, last: u64, seq: u64) {
        let entry = (first, last, self.last_now, seq);
        if self.queued_at.back().is_none_or(|e| e.0 < first) {
            self.queued_at.push_back(entry);
            return;
        }
        let i = self.queued_at.partition_point(|e| e.0 < first);
        if let Some(slot) = self.queued_at.get_mut(i)
            && slot.0 == first
        {
            *slot = entry;
        } else {
            self.queued_at.insert(i, entry);
        }
    }

    fn prune_queued_at(&mut self) {
        if self.queued_at.is_empty() {
            return;
        }
        let durable = self.held.min(self.commit);
        let floor = durable.max(self.log.base());
        while self.queued_at.front().is_some_and(|e| e.1 <= floor) {
            self.queued_at.pop_front();
        }
    }

    fn truncate_queued_at(&mut self, after: u64) {
        while self.queued_at.back().is_some_and(|e| e.0 > after) {
            self.queued_at.pop_back();
        }
    }

    fn oldest_unsynced_age(&self, now: Nanos) -> Nanos {
        if self.queued_at.is_empty() || self.writes == 0 {
            return 0;
        }
        let start = self.queued_at.partition_point(|e| e.1 <= self.held);
        self.queued_at
            .range(start..)
            .filter(|e| e.3 > self.done_seq)
            .map(|e| e.2)
            .min()
            .map_or(0, |at| now.saturating_sub(at))
    }

    fn oldest_uncommitted_age(&self, now: Nanos) -> Nanos {
        if self.queued_at.is_empty() {
            return 0;
        }
        let start = self.queued_at.partition_point(|e| e.1 <= self.commit);
        self.queued_at
            .range(start..)
            .map(|e| e.2)
            .min()
            .map_or(0, |at| now.saturating_sub(at))
    }

    fn memory_backlog_exceeded(
        &self,
        next_len: u64,
        max_unsynced_bytes: u64,
        max_unsynced_age: Nanos,
    ) -> bool {
        let gap_bytes = self.log.bytes_after(self.commit);
        if gap_bytes.saturating_add(next_len) > max_unsynced_bytes {
            return true;
        }
        self.oldest_uncommitted_age(self.last_now) > max_unsynced_age
    }

    fn note_bound(&mut self, target: u64, bounded: bool, age_capped: bool) {
        if !bounded {
            self.bound_noted = None;
            return;
        }
        let tag = (target, self.held, age_capped);
        if self.bound_noted != Some(tag) {
            self.bound_noted = Some(tag);
            self.counters.memory_fallback_bound += 1;
        }
    }

    /// Highest intact, known-hash position at or below `ceiling` that this
    /// replica may report from memory at `now`, capped by `max_unsynced_bytes`
    /// and `max_unsynced_age`, stopping strictly before any unsynced marked
    /// control entry. Returns `(point, bounded, age_capped)`.
    fn capped_memory_head(&self, now: Nanos, ceiling: u64) -> (u64, bool, bool) {
        let floor = self.held.min(ceiling);
        let MemoryAcks::On {
            max_unsynced_bytes,
            max_unsynced_age,
            ..
        } = self.cfg.memory_acks
        else {
            return (floor, false, false);
        };
        if !self.memory_acks_active() || ceiling <= self.held || self.held < self.log.base() {
            return (floor, false, false);
        }
        let i0 = self.log.index_after(self.held);
        let Some(first_unsynced) = self.log.entries().get(i0) else {
            return (floor, false, false);
        };
        if !first_unsynced.intact
            || first_unsynced.hash.is_none()
            || first_unsynced.mark.is_control()
            || first_unsynced.last > ceiling
            || self.log.faulty().contains(&first_unsynced.first)
        {
            return (floor, false, false);
        }
        if self.oldest_unsynced_age(now) > max_unsynced_age {
            return (floor, true, true);
        }
        let mut acc: u64 = 0;
        let mut point = floor;
        let mut bounded = false;
        let mut i = i0;
        while i < self.log.len() {
            let e = self.log.get(i);
            if e.last > ceiling
                || !e.intact
                || e.hash.is_none()
                || e.mark.is_control()
                || self.log.faulty().contains(&e.first)
            {
                break;
            }
            let bytes = e
                .header
                .map_or(self.cfg.max_batch_bytes as u64, |h| h.len() as u64);
            let next = acc.saturating_add(bytes);
            if next > max_unsynced_bytes {
                bounded = true;
                break;
            }
            acc = next;
            point = e.last;
            i += 1;
        }
        (point, bounded, false)
    }

    fn slowest_memory_member(&self, now: Nanos) -> Option<u16> {
        if !self.is_primary() || !self.memory_acks_active() || self.commit_mem >= self.wanted_mem {
            return None;
        }
        let target = self.control_cap(self.log.head().min(self.wanted_mem));
        if self.commit_mem >= target {
            return None;
        }
        let own_mem = if self.mem_ready()
            && target > self.held
            && self
                .active_memory_quorum()
                .is_some_and(|q| self.exposed_for(q))
        {
            self.capped_memory_head(now, target).0
        } else {
            self.held.min(target)
        };
        let me = self.me_pos;
        let mut best: Option<(u64, u16)> = None;
        for j in 0..self.members.len() {
            let h = if Some(j) == me {
                own_mem
            } else {
                self.acks_mem[j].max(self.acks[j])
            };
            if h < target {
                let node = self.members.node(j);
                if best.is_none_or(|(bh, bn)| (h, node) < (bh, bn)) {
                    best = Some((h, node));
                }
            }
        }
        best.map(|(_, node)| node)
    }

    fn try_commit_mem(&mut self, now: Nanos, out: &mut Vec<Output>) -> (bool, bool) {
        self.commit_mem = self.commit_mem.max(self.commit);
        let MemoryAcks::On { quorum, .. } = self.cfg.memory_acks else {
            return (false, false);
        };
        if !self.memory_acks_active() || self.wanted_mem <= self.commit_mem {
            self.bound_noted = None;
            self.not_exposed_noted = None;
            return (false, false);
        }
        let target = self.control_cap(self.log.head().min(self.wanted_mem));
        let n = self.members.len();
        let q = quorum.count(n);
        let q_u8 = u8::try_from(q).unwrap_or(0);
        let (own_mem, bounded, age_capped, not_exposed) = if self.mem_ready() && target > self.held
        {
            if q_u8 > 0 && self.exposed_for(q_u8) {
                self.not_exposed_noted = None;
                let (head, b, age) = self.capped_memory_head(now, target);
                (head, b, age, false)
            } else {
                if q_u8 > 0 {
                    self.ensure_exposed(q_u8, out);
                    self.note_not_exposed(target);
                }
                (self.held.min(target), false, false, true)
            }
        } else {
            self.not_exposed_noted = None;
            (self.held.min(target), false, false, false)
        };
        self.note_bound(target, bounded, age_capped);
        if own_mem > self.held && own_mem > self.max_sent_mem_ack {
            self.max_sent_mem_ack = own_mem;
            self.last_mem_ack_at = Some(now);
        }
        let me = self.me_pos;
        let mut buf = [0u64; MAX_REPLICAS as usize];
        let points = &mut buf[..n];
        for (j, slot) in points.iter_mut().enumerate() {
            *slot = if Some(j) == me {
                own_mem
            } else {
                self.acks_mem[j].max(self.acks[j])
            };
        }
        points.sort_unstable_by(|a, b| b.cmp(a));
        let raw = points[q - 1].min(self.wanted_mem);
        let capped = self.control_cap(raw);
        if capped > self.commit_mem && self.log.hash_at(capped).is_some() {
            self.commit_mem = capped;
        }
        (bounded, not_exposed)
    }

    fn note_wanted(&mut self, mh: &MarkedHeader, want: u8) {
        if want > 0 && !mh.is_control() && self.memory_acks_active() {
            self.wanted_mem = self.wanted_mem.max(mh.header.last().0);
            self.wanted_q = if self.wanted_q == 0 {
                want
            } else {
                self.wanted_q.min(want)
            };
        }
    }

    fn try_commit(&mut self, now: Nanos, out: &mut Vec<Output>) {
        let own = self.held;
        let me = self.me_pos;
        let n = self.acks.len();
        let mut buf = [0u64; MAX_REPLICAS as usize];
        let points = &mut buf[..n];
        for (j, slot) in points.iter_mut().enumerate() {
            *slot = if Some(j) == me { own } else { self.acks[j] };
        }
        points.sort_unstable_by(|a, b| b.cmp(a));
        let q = self.members.quorum();
        let c = points[q - 1].max(self.snapshot_commit().unwrap_or(0));
        let (own_bounded, own_not_exposed) = self.try_commit_mem(now, out);
        if c > self.commit {
            let wanted_target = self.control_cap(c.min(self.wanted_mem));
            if self.memory_acks_active()
                && wanted_target > self.commit_mem
                && !own_bounded
                && !own_not_exposed
            {
                self.counters.memory_fallback_member_behind += 1;
            }
            self.set_commit(c, out);
        }
        self.try_commit_open_entry(now, out);
        if self.is_primary()
            && !self.log.has_marked_after(self.commit.max(self.record.q))
            && self.adopting.is_none()
        {
            self.check_reads(now, out);
        }
    }

    /// The end of the batch that holds the newest snapshot of this
    /// primary's standby, if that is above the commit point. A standby reads
    /// only what its replica committed, and a peer sends only a snapshot at
    /// or below its commit point, so the snapshot's position was committed;
    /// and a primary's log holds every committed batch it reaches. After a
    /// restart the commit point the superblock gives can lag the standby's
    /// snapshot, and a backup that needs what this replica released can be
    /// sent nothing above the commit point (D378).
    fn snapshot_commit(&self) -> Option<u64> {
        if !self.is_primary() || self.snapshot <= self.commit {
            return None;
        }
        let e = self.log.get(self.log.index_holding(self.snapshot)?);
        e.hash.map(|_| e.last)
    }

    /// Answers the reads whose barrier has passed, keeping FIFO order within
    /// each promise level: the read's commit point (`commit` for
    /// [`Promise::Durable`], `commit_mem` for [`Promise::Replicated`]) covers
    /// the head as it was when the read came, and either f backups' leases
    /// last at `now` or f backups have answered the read's round (D318, D381).
    fn check_reads(&mut self, now: Nanos, out: &mut Vec<Output>) {
        let me = self.me_pos;
        let need = self.members.quorum() - 1;
        let leased = self.leased(now);
        if !leased && self.reads.back().is_some_and(|r| r.round > self.round) {
            // Reads came under a lease that has lapsed: their round goes
            // out now, after they came. Rounds only grow along the queue.
            self.heartbeat(now, out);
        }
        let mut i = 0;
        let mut blocked_durable = false;
        let mut blocked_replicated = false;
        while i < self.reads.len() {
            let r = self.reads[i];
            let promise_blocked = match r.promise {
                Promise::Durable => blocked_durable,
                Promise::Replicated => blocked_replicated,
            };
            if promise_blocked {
                i += 1;
                continue;
            }
            let target = match r.promise {
                Promise::Durable => self.commit,
                Promise::Replicated => self.commit_mem,
            };
            if target < r.lsn {
                match r.promise {
                    Promise::Durable => blocked_durable = true,
                    Promise::Replicated => blocked_replicated = true,
                }
                if blocked_durable && blocked_replicated {
                    break;
                }
                i += 1;
                continue;
            }
            if leased {
                self.counters.leased_reads += 1;
            } else {
                let answered = (0..self.rounds.len())
                    .filter(|&j| Some(j) != me && self.rounds[j] >= r.round)
                    .count();
                if answered < need {
                    // Rounds grow monotonically along `self.reads`, so no later
                    // read can pass the round check either.
                    break;
                }
            }
            out.push(Output::ReadReady {
                id: r.id,
                lsn: Lsn(r.lsn),
            });
            self.reads.remove(i);
        }
    }

    /// Whether `quorum - 1` backups' leases last at `now`, under
    /// [`QueryMode::Lease`]: then no view after this one can have started,
    /// since that needs `quorum` replicas to take part, and every backup but
    /// those that promised would not be enough without this primary
    /// (D381).
    fn leased(&self, now: Nanos) -> bool {
        if self.cfg.query_mode != QueryMode::Lease || !self.is_primary() {
            return false;
        }
        let me = self.me_pos;
        let need = self.members.quorum() - 1;
        let lasting = (0..self.leases.len())
            .filter(|&j| Some(j) != me && self.leases[j] > now)
            .count();
        lasting >= need
    }

    /// When heartbeat round `round` of this view was sent, or a time
    /// before that: the time of the last round kept at or before it.
    fn sent_at(&self, round: u64) -> Option<Nanos> {
        let i = self.sent.partition_point(|&(r, _)| r <= round);
        i.checked_sub(1).map(|i| self.sent[i].1)
    }

    /// Takes a backup's acknowledgement. Returns whether it is one of this
    /// primary's view: then the backup has been heard from, whatever it
    /// holds.
    #[allow(clippy::too_many_arguments)]
    fn on_prepare_ok(
        &mut self,
        j: usize,
        view: u64,
        head: u64,
        hash: u64,
        memory: u64,
        memory_hash: u64,
        low_water: u64,
        round: u64,
        lease: u64,
    ) -> bool {
        if view != self.view || !self.is_primary() || j >= self.members.len() {
            return false;
        }
        self.rounds[j] = self.rounds[j].max(round);
        if round >= self.recovered[j] {
            self.peer_low_water[j] = self.peer_low_water[j].max(low_water);
        }
        if head > self.acks[j] && round >= self.recovered[j] && self.log.hash_at(head) == Some(hash)
        {
            self.acks[j] = head;
            // The backup holds everything up to `head` on disk, so a hold
            // for it need keep nothing below.
            if let Some(Slot::Live { need, .. }) = self.slots.get_mut(j) {
                *need = (*need).max(head);
            }
        }
        // A memory head below the durable head counts as the durable head.
        if self.acks_mem[j] < self.acks[j] {
            self.acks_mem[j] = self.acks[j];
        }
        if self.memory_acks_active()
            && memory > self.acks_mem[j]
            && round >= self.recovered[j]
            && self.log.hash_at(memory) == Some(memory_hash)
        {
            self.acks_mem[j] = memory;
        }
        // The backup promised after it saw `round`, so after the round was
        // sent; counting from when it was sent, by this clock, and giving
        // up the margin for drift, the lease ends before the promise does
        // while the clocks keep within it (D381).
        let drift = self.cfg.max_clock_drift;
        if self.cfg.query_mode == QueryMode::Lease
            && lease > drift
            && let Some(sent) = self.sent_at(round)
        {
            let until = sent.saturating_add(lease.min(self.cfg.lease_duration) - drift);
            self.leases[j] = self.leases[j].max(until);
        }
        true
    }

    /// Whether this primary has gone without the answers of a quorum for
    /// too long: fewer than `quorum - 1` backups have acknowledged anything in this
    /// view within twice the election timeout, so that with itself it has
    /// heard from fewer than a quorum. It can commit nothing then, and it
    /// gives the view up. Without that, a backup that still hears it would
    /// go on telling the peers that ask to wait: where what the primary
    /// sends arrives and the answers to it are lost, or where it reaches
    /// fewer backups than it needs, the group would stand still for as
    /// long as the links stay as they are.
    ///
    /// Twice the election timeout is the longest a backup waits before it
    /// asks for a new view, so where the backups that lost the primary can
    /// agree among themselves they have done so before this acts. Under
    /// leases the primary first lets the leases it counts on run out:
    /// until then it answers reads as before.
    fn deserted(&self, now: Nanos) -> bool {
        let me = self.me_pos;
        let need = self.members.quorum() - 1;
        let limit = self.cfg.election_timeout.saturating_mul(2);
        let heard = (0..self.heard.len())
            .filter(|&j| Some(j) != me && now < self.heard[j].saturating_add(limit))
            .count();
        heard < need && !self.leased(now)
    }

    fn can_follow(&self, from: u16, view: u64) -> bool {
        view >= self.view
            && from == self.primary_of(view)
            && (view > self.view || matches!(self.status, Status::Normal | Status::ViewChange))
    }

    /// A message from the primary of `view`: follows it into that view if
    /// it is a later one, or out of a view change into normal status.
    /// Returns whether the message is to be acted on.
    fn follow(&mut self, now: Nanos, from: u16, view: u64, out: &mut Vec<Output>) -> bool {
        if view < self.view || from != self.primary_of(view) {
            return false;
        }
        if view > self.view {
            self.view = view;
            self.clear_view_state(out);
            self.write_superblock(out);
            self.counters.view_changes += 1;
            self.become_backup(now, out);
        } else {
            match self.status {
                Status::Normal => {}
                Status::ViewChange => {
                    self.clear_view_state(out);
                    self.become_backup(now, out);
                }
                Status::Recovering | Status::Crossing | Status::Stopped => return false,
            }
        }
        self.heard_at(now);
        true
    }

    /// It heard from the primary of its view, or took a view up: its wait
    /// starts again, and a pre-vote under way is dropped, for the answers
    /// it gathered came while it had not heard.
    fn heard_at(&mut self, now: Nanos) {
        self.last_heard = now;
        self.asking = None;
    }

    fn become_backup(&mut self, now: Nanos, out: &mut Vec<Output>) {
        self.status = Status::Normal;
        self.left_normal_at = None;
        self.accept_loss = false;
        self.patience = self.spread();
        self.heard_at(now);
        let s = self.new_sync(self.primary_of(self.view), false);
        self.sync = Some(s);
        out.push(Output::Role {
            epoch: self.record.epoch,
            view: self.view,
            role: Role::Backup,
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn on_prepare(
        &mut self,
        now: Nanos,
        from: u16,
        view: u64,
        commit: u64,
        commit_mem: u64,
        want: u8,
        frame: Bytes,
        out: &mut Vec<Output>,
    ) {
        if frame.len() > self.cfg.max_batch_bytes {
            return;
        }
        let Ok((h, mark)) = check_replica_batch_mark(&frame) else {
            return;
        };
        if h.view > view {
            self.record_anomaly("on_prepare");
            return;
        }
        if !self.can_follow(from, view) {
            return;
        }
        match mark {
            BatchMark::Plain => {}
            BatchMark::Group => {
                if self.validate_marked_frame(&h, &frame).is_err() {
                    self.counters.marked_refused += 1;
                    self.record_anomaly("on_prepare");
                    return;
                }
            }
            BatchMark::Incarnation => {
                if parse_incarnation_batch_body(&frame).is_err() {
                    self.halt_damaged("malformed incarnation batch from primary", out);
                    return;
                }
            }
        }
        if !self.follow(now, from, view, out) {
            return;
        }
        let effective_want = if want == 0 {
            0
        } else if mark.is_control()
            || usize::from(want) < self.members.quorum()
            || usize::from(want) > self.members.len()
        {
            self.record_anomaly("on_prepare");
            0
        } else if self.memory_acks_active() {
            want
        } else {
            if self.member_role == MemberRole::Member
                && self.cfg.memory_acks.is_on()
                && !self.v1_peers.is_empty()
            {
                self.counters.memory_fallback_peer_version += 1;
            }
            0
        };
        self.primary_commit = self.primary_commit.max(commit);
        if self.memory_acks_active() {
            self.primary_commit_mem = self.primary_commit_mem.max(commit_mem.max(commit));
        }
        let Some(s) = self.sync.as_mut() else {
            return;
        };
        s.raise_goal(h.last().0);
        self.offer(
            now,
            MarkedHeader { header: h, mark },
            frame,
            effective_want,
            out,
        );
    }

    fn on_commit(&mut self, now: Nanos, from: u16, view: u64, body: Body, out: &mut Vec<Output>) {
        let Body::Commit {
            commit,
            commit_mem,
            head,
            round,
        } = body
        else {
            return;
        };
        if !self.follow(now, from, view, out) {
            return;
        }
        self.primary_commit = self.primary_commit.max(commit);
        if self.memory_acks_active() {
            self.primary_commit_mem = self.primary_commit_mem.max(commit_mem.max(commit));
        }
        self.view_head = self.view_head.min(head);
        self.seen_round = self.seen_round.max(round);
        self.echo = true;
        if let Some(s) = self.sync.as_mut() {
            s.raise_goal(head);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn on_start_view(
        &mut self,
        now: Nanos,
        from: u16,
        view: u64,
        commit: u64,
        head: u64,
        incarnation: u32,
        incarnation_at: u64,
        out: &mut Vec<Output>,
    ) {
        if incarnation == 0 && incarnation_at != 0 {
            self.record_anomaly("on_start_view");
            return;
        }
        if !self.follow(now, from, view, out) {
            return;
        }
        if !self.v1_peers.contains(&from) {
            self.note_followed_view_incarnation(incarnation, incarnation_at);
            if self
                .view_inc_check
                .is_none_or(|(v, h, _, _)| v < view || (v == view && head >= h))
            {
                self.view_inc_check = Some((view, head, incarnation, incarnation_at));
            }
        }
        self.primary_commit = self.primary_commit.max(commit);
        self.view_head = self.view_head.min(head);
        if self.lost_memory
            && self.member_role == MemberRole::Member
            && !self.is_primary()
            && view > self.start_voted_view
            && self.lost_goal.is_none_or(|(gv, _)| gv != view)
        {
            self.lost_goal = Some((view, head));
        }
        if let Some(s) = self.sync.as_mut() {
            s.raise_goal(head);
        }
    }

    /// A backup's commit point: the primary's, as far as this log is known
    /// to equal the primary's and after any recorded commit point has passed
    /// verification.
    fn follow_commit(&mut self, out: &mut Vec<Output>) {
        self.check_recorded(out);
        if self
            .recorded
            .is_some_and(|rec| rec.check != CommitCheck::Passed)
        {
            return;
        }
        let Some(s) = &self.sync else {
            return;
        };
        let matched = s.matched;
        let c = self.r9_cap(self.primary_commit.min(matched));
        if c > self.commit && self.log.hash_at(c).is_some() {
            self.set_commit(c, out);
        }
        if self.memory_acks_active() {
            let cm = self.control_cap(self.primary_commit_mem.min(matched));
            if cm > self.commit_mem && self.log.hash_at(cm).is_some() {
                self.commit_mem = cm;
            }
        }
    }

    /// A backup accepts the primary's log as its view's once it holds all
    /// of it the primary had when it was last heard from, and drops
    /// anything of its own beyond that (D309, D316).
    fn declare(&mut self, out: &mut Vec<Output>) {
        if self.disk_stalled
            || self.ops.len().saturating_add(1) >= self.cfg.max_disk_ops()
            || self.log_view == self.view
        {
            return;
        }
        let Some(s) = &self.sync else {
            return;
        };
        let Some(goal) = s.goal else {
            return;
        };
        if !s.want.is_empty() || s.matched < goal || s.matched < self.commit {
            return;
        }
        if self
            .view_inc_check
            .is_some_and(|(v, h, _, _)| v == self.view && h <= s.matched)
        {
            return;
        }
        if self.pending_install_inc_check.is_some() && self.requires_noted_base() {
            return;
        }
        if self.has_unresolved_incarnation_for_view(s.matched.saturating_add(1))
            || self.requires_noted_base()
        {
            return;
        }
        if s.matched < self.commit_mem {
            self.record_anomaly("declare");
            return;
        }
        // The superblock that takes the view as the log view says where the
        // log starts and the chain hash there, which a log found beside no
        // superblock it trusts may not know yet (D369).
        if self.log.base_hash().is_none() {
            return;
        }
        self.check_recorded(out);
        if self
            .recorded
            .is_some_and(|rec| rec.check != CommitCheck::Passed)
        {
            return;
        }
        let Some(m) = self.sync.as_ref().map(|s| s.matched) else {
            return;
        };
        if self.past.range(..=m).next().is_some() {
            return;
        }
        if m < self.commit_mem {
            self.record_anomaly("declare");
            return;
        }
        if self.log.head() > m {
            if !self.truncate(m, out) {
                return;
            }
        } else {
            // Drain any parked batches at or below the matched head and remove
            // any uncompared entries past it before the superblock that
            // anchors this view.
            self.issue(DiskOp::Truncate { after: m }, Pending::Truncate, out);
        }
        if !self.past.is_empty() {
            self.counters.truncated += self.past.len() as u64;
            self.past.clear();
        }
        let prev_log_view = self.log_view;
        self.log_view = self.view;
        if !self.write_log_view_superblock(out) {
            self.log_view = prev_log_view;
            return;
        }
        self.recorded = None;
    }

    fn ack(&mut self, now: Nanos, out: &mut Vec<Output>) {
        if self.member_role == MemberRole::Retired || !self.epoch_durable() {
            return;
        }
        if self.member_role == MemberRole::Learner {
            let Some(s) = &self.sync else {
                return;
            };
            let primary = self.primary_of(self.view);
            let low_water = if self.v1_peers.contains(&primary) {
                0
            } else {
                self.local_replay_floor.0
            };
            let point = self.r4_mark_cap(self.held.min(s.matched));
            if point > self.sent_ack || self.echo {
                let Some(hash) = self.log.hash_at(point) else {
                    return;
                };
                // A learner never grants a read lease and never votes; it only
                // acknowledges what its store durably holds (R6, R10).
                let body = Body::PrepareOk {
                    head: point,
                    hash,
                    round: self.seen_round,
                    lease: 0,
                    memory: point,
                    memory_hash: hash,
                    low_water,
                    store: StorePosition::NONE,
                };
                self.send(primary, body, out);
                self.sent_ack = self.sent_ack.max(point);
                self.echo = false;
            }
            return;
        }
        if (self.record.epoch > 0 || self.members.len() == 2)
            && (!self.anchored || self.sb_durable.recovering)
        {
            return;
        }
        if self.anchored && !self.sb_durable.recovering && self.sb_durable.voted_view < self.view {
            return;
        }
        let Some(s) = &self.sync else {
            return;
        };
        let matched = s.matched;
        let ready = self.sb_durable.view == self.view && self.sb_durable.voted_view == self.view;
        let mem_ready = self.mem_ready();
        let point = if ready {
            self.r4_mark_cap(self.held.min(matched))
        } else {
            0
        };
        let mem_target = if mem_ready && self.memory_acks_active() {
            self.control_cap(matched.min(self.wanted_mem))
        } else {
            point
        };
        let (mem_point, bounded, age_capped) = if mem_target > point {
            let want_q = self.wanted_q;
            if want_q > 0 && self.exposed_for(want_q) {
                self.not_exposed_noted = None;
                self.capped_memory_head(now, mem_target)
            } else {
                if want_q > 0 {
                    self.ensure_exposed(want_q, out);
                    self.note_not_exposed(mem_target);
                }
                (point, false, false)
            }
        } else {
            self.not_exposed_noted = None;
            (point, false, false)
        };
        self.note_bound(mem_target, bounded, age_capped);
        let primary = self.primary_of(self.view);
        let low_water = if self.v1_peers.contains(&primary) {
            0
        } else {
            self.local_replay_floor.0
        };
        if point > self.sent_ack || mem_point > self.sent_mem_ack || self.echo {
            let hash = self.log.hash_at(point).unwrap_or(0);
            let (memory, memory_hash) = if mem_point > point {
                match self.log.hash_at(mem_point) {
                    Some(h) => (mem_point, h),
                    None => (point, hash),
                }
            } else {
                (point, hash)
            };
            let lease = match self.cfg.query_mode {
                QueryMode::Lease => {
                    self.promise(now);
                    self.cfg.lease_duration
                }
                QueryMode::Quorum => 0,
            };
            let body = Body::PrepareOk {
                head: point,
                hash,
                round: self.seen_round,
                lease,
                memory,
                memory_hash,
                low_water,
                store: StorePosition::NONE,
            };
            self.send(primary, body, out);
            self.sent_ack = self.sent_ack.max(point);
            self.sent_mem_ack = self.sent_mem_ack.max(memory);
            if memory > point {
                self.counters.memory_acks_sent += 1;
                self.max_sent_mem_ack = self.max_sent_mem_ack.max(memory);
                self.last_mem_ack_at = Some(now);
            }
            self.echo = false;
        }
    }

    // ----- Leases -----

    /// Promises, under [`QueryMode::Lease`], to take no part in a view
    /// change until `lease_duration` from `now` (D381).
    fn promise(&mut self, now: Nanos) {
        if self.cfg.query_mode == QueryMode::Lease {
            self.promised_until = self
                .promised_until
                .max(now.saturating_add(self.cfg.lease_duration));
        }
    }

    /// Promises, under [`QueryMode::Lease`], as a replica starts, what it
    /// may have promised before it stopped: no part in a view change for
    /// `lease_duration` (D382). It cannot know when it last promised, nor
    /// to which primary, so the promise runs from now and nothing frees it.
    fn promise_at_start(&mut self, now: Nanos) {
        if self.cfg.query_mode == QueryMode::Lease {
            self.kept_until = now.saturating_add(self.cfg.lease_duration);
        }
    }

    /// Whether a promise holds at `now`: the replica neither starts nor
    /// joins a view change, though it follows a view that has started
    /// without it, and a primary of a later view that it hears from.
    fn promised(&self, now: Nanos) -> bool {
        now < self.promised_until.max(self.kept_until)
    }

    /// A message from `from` for a view later than this replica's: if it
    /// came from the primary of the view this backup is in, that primary
    /// has left the view, and answers no read in it any more. The backup is
    /// free of what it promised in this run: to that primary, and to those
    /// of earlier views, which answer none under a lease once a later view
    /// has formed (D383).
    fn freed_by(&mut self, from: u16) {
        if self.status == Status::Normal && from == self.primary_of(self.view) {
            self.promised_until = 0;
        }
    }

    // ----- View change -----

    /// The view after this one, unless this is the last view there is.
    fn next_view(&self) -> Option<u64> {
        self.view.checked_add(1).filter(|&next| next <= LAST_VIEW)
    }

    /// Starts the change to the next view. Returns whether there is one:
    /// the last view is never left.
    fn raise(&mut self, now: Nanos, out: &mut Vec<Output>) -> bool {
        let Some(next) = self.next_view() else {
            return false;
        };
        self.start_view_change(now, next, out);
        true
    }

    fn start_view_change(&mut self, now: Nanos, view: u64, out: &mut Vec<Output>) {
        if self.member_role != MemberRole::Member {
            return;
        }
        self.note_left_normal(now);
        self.view = view;
        self.status = Status::ViewChange;
        self.clear_view_state(out);
        self.counters.view_changes += 1;
        self.deadline = now + self.spread();
        self.heard_at(now);
        self.write_superblock(out);
        out.push(Output::Role {
            epoch: self.record.epoch,
            view,
            role: Role::ViewChange,
        });
    }

    /// In a view change, a message from the new view's primary shows that
    /// it is at work on the view: this replica's wait for it starts again.
    fn heard_from_new_primary(&mut self, now: Nanos, from: u16, view: u64) {
        if self.status == Status::ViewChange && view == self.view && from == self.primary_of(view) {
            self.wait_on(now);
        }
    }

    /// In a view change, puts off the end of this replica's own wait for
    /// the new view by an election timeout from now: its primary is at
    /// work on it. A pre-vote under way is dropped. What it answers a peer
    /// that asks does not change: once it has had the view an election
    /// timeout it says yes, however busy the primary is. A new primary that
    /// can go no further is let go so: nothing puts off its own wait, which
    /// runs out, it asks, and its peers say yes. One that went on without
    /// end and never finished would hold the group, for what it sends puts
    /// off its peers' waits and what it takes in its own: a snapshot it
    /// would refuse once installed, asked for again and again, was such a
    /// case, and is not asked for (DX15131).
    fn wait_on(&mut self, now: Nanos) {
        self.deadline = self.deadline.max(now + self.cfg.election_timeout);
        self.asking = None;
    }

    // ----- Pre-vote -----

    /// Whether the wait of this replica has run out: a backup's for its
    /// primary, or, in a view change, the wait for the new view.
    fn overdue(&self, now: Nanos) -> bool {
        match self.status {
            Status::ViewChange => now >= self.deadline,
            Status::Normal => {
                !self.is_primary() && self.anchored && now >= self.last_heard + self.patience
            }
            Status::Recovering | Status::Crossing | Status::Stopped => false,
        }
    }

    /// Asks the peers whether they have stopped hearing from the primary
    /// too, and asks again every heartbeat while the wait stays run out.
    /// Nothing is raised and nothing is written here: the view is raised
    /// when f peers have said yes, which with this replica is a quorum of
    /// the group. A question or an answer that is lost only delays that,
    /// for the question goes out again; and each round of an election
    /// timeout starts with no answer counted, so that a yes is never used
    /// long after it was given.
    fn ask(&mut self, now: Nanos, out: &mut Vec<Output>) {
        if self.disk_stalled
            || self.member_role != MemberRole::Member
            || !self.anchored
            || self.idle
        {
            return;
        }
        let Some(next) = self.next_view() else {
            // The last view is never left: there is nothing to ask for.
            return;
        };
        if self.members.quorum() == 1 {
            // No peer's word is needed.
            self.start_view_change(now, next, out);
            return;
        }
        let nonce = match self.asking {
            Some(a) if now < a.since + self.cfg.election_timeout => {
                if now < a.sent + self.cfg.heartbeat {
                    return;
                }
                self.asking = Some(Asking { sent: now, ..a });
                a.nonce
            }
            _ => {
                let nonce = self.rng.next_u64();
                self.asking = Some(Asking {
                    nonce,
                    yes: 0,
                    since: now,
                    sent: now,
                });
                self.counters.pre_votes += 1;
                nonce
            }
        };
        self.send_all(Body::PreVote { nonce }, out);
    }

    /// A peer's wait has run out, and it asks before it raises its view.
    /// The answer is yes when this replica could take part in a view
    /// change and, as a backup, has itself not heard from its primary for
    /// an election timeout, or, in a view change, took the view up an
    /// election timeout ago and it has not come about. A backup that hears
    /// its primary says no, and so does the primary: so a replica that is
    /// cut off, alone or with fewer than a quorum, cannot move the group
    /// out of a view whose primary still reaches a quorum. In a view
    /// change what the new primary has sent since does not count: it has
    /// no view yet to lose, and one that cannot finish taking its view up
    /// is let go this way. Answering changes nothing here.
    fn on_pre_vote(&mut self, now: Nanos, from: u16, nonce: u64, out: &mut Vec<Output>) {
        if self.member_role != MemberRole::Member
            || !self.epoch_durable()
            || self.sb_durable.recovering
        {
            return;
        }
        let quiet = now >= self.last_heard.saturating_add(self.cfg.election_timeout);
        let free = match self.status {
            Status::Normal => !self.is_primary(),
            Status::ViewChange => true,
            Status::Recovering | Status::Crossing | Status::Stopped => false,
        };
        let yes = !self.disk_stalled && free && quiet && self.anchored && !self.promised(now);
        self.send(from, Body::PreVoteAnswer { nonce, yes }, out);
    }

    /// An answer to this replica's pre-vote, counted only in the round it
    /// answers and while that round lasts. With `quorum - 1` peers saying yes, the
    /// wait still run out and no promise in the way, the view is raised.
    fn on_pre_vote_answer(
        &mut self,
        now: Nanos,
        from: u16,
        nonce: u64,
        yes: bool,
        out: &mut Vec<Output>,
    ) {
        if self.member_role != MemberRole::Member {
            return;
        }
        let Some(pos) = self.members.position_of_node(from) else {
            return;
        };
        let need = self.members.quorum() - 1;
        let round = self.cfg.election_timeout;
        let Some(a) = self.asking.as_mut() else {
            return;
        };
        if a.nonce != nonce || now >= a.since.saturating_add(round) {
            // Another round's, or one that has run out: a yes is never
            // counted an election timeout after its round began.
            return;
        }
        if yes {
            a.yes |= 1u32 << pos;
        } else {
            a.yes &= !(1u32 << pos);
        }
        let agreed = a.yes.count_ones() as usize >= need;
        if agreed && self.overdue(now) && !self.promised(now) {
            self.raise(now, out);
        }
    }

    fn on_svc(&mut self, now: Nanos, from: u16, view: u64, out: &mut Vec<Output>) {
        if self.member_role != MemberRole::Member
            || !self.anchored
            || !self.epoch_durable()
            || self.sb_durable.recovering
        {
            return;
        }
        if view > self.view {
            self.freed_by(from);
            if self.promised(now) {
                return;
            }
            self.start_view_change(now, view, out);
        }
        if view != self.view {
            return;
        }
        let Some(pos) = self.members.position_of_node(from) else {
            return;
        };
        match self.status {
            Status::ViewChange => {
                self.svc |= 1u32 << pos;
                self.heard_from_new_primary(now, from, view);
            }
            Status::Normal if self.is_primary() => {
                self.send_start_view(from, out);
            }
            _ => {}
        }
    }

    fn on_dvc(&mut self, now: Nanos, from: u16, view: u64, d: Dvc, out: &mut Vec<Output>) {
        if self.member_role != MemberRole::Member
            || !self.anchored
            || !self.epoch_durable()
            || self.sb_durable.recovering
            || self.primary_of(view) != self.cfg.replica
        {
            return;
        }
        if view > self.view {
            self.freed_by(from);
            if self.promised(now) {
                return;
            }
            self.start_view_change(now, view, out);
        }
        if view != self.view {
            return;
        }
        let Some(pos) = self.members.position_of_node(from) else {
            return;
        };
        match self.status {
            Status::ViewChange => {
                // Its sender has written the view to its superblock, as one
                // that sent StartViewChange has.
                self.svc |= 1u32 << pos;
                if self.install.is_none() {
                    let merged = match self.dvcs[pos] {
                        Some(prev)
                            if (prev.log_view, prev.head, prev.head_hash)
                                == (d.log_view, d.head, d.head_hash) =>
                        {
                            Dvc {
                                flags: d.flags
                                    | (prev.flags
                                        & (Body::DVC_FLAG_LOST | Body::DVC_FLAG_ACCEPT_LOSS)),
                                ..d
                            }
                        }
                        _ => d,
                    };
                    self.dvcs[pos] = Some(merged);
                }
            }
            Status::Normal => {
                self.send_start_view(from, out);
            }
            _ => {}
        }
    }

    fn view_change_progress(&mut self, now: Nanos, out: &mut Vec<Output>) {
        let me = self.cfg.replica;
        let primary = self.primary_of(self.view);
        if self.member_role != MemberRole::Member
            || !self.anchored
            || !self.epoch_durable()
            || self.sb_durable.recovering
            || self.sb_durable.voted_view < self.view
            || self.barred
            || self.disk_stalled
        {
            // A barred replica takes no part in forming its view: it chooses
            // no log, and so never comes to lead it. It still serves its
            // peers' requests for headers, batches and snapshots.
            return;
        }
        if self.svc_sent.is_none() {
            self.send_all(Body::StartViewChange, out);
            self.svc_sent = Some(now);
        }
        // A replica offers its log once no write of its is outstanding,
        // whole or not, and says which (D315). One that cannot stand behind
        // its log still counts towards the quorum the new primary needs: a
        // last batch whose header is gone has no chain hash to ask for it by
        // until a view has started, and without its word the view could
        // not start where the one peer up holds that batch whole.
        let need = self.members.quorum() - 1;
        let first =
            self.dvc_sent.is_none() && self.svc.count_ones() as usize >= need && self.writes == 0;
        // A log offered as not whole is offered again once it is whole: the
        // new primary may be waiting for it.
        let again = self.dvc_sent.is_some_and(|(_, d)| !d.whole) && self.clean();
        let accept_added = self.accept_loss
            && self
                .dvc_sent
                .is_some_and(|(_, d)| d.flags & Body::DVC_FLAG_ACCEPT_LOSS == 0);
        if first || again || accept_added {
            if self.requires_noted_base() {
                self.counters.unnoted_base += 1;
                self.wait_reason = Some("waiting for snapshot note_time at or above log base");
                return;
            }
            if !self.sb_incarnation_trusted
                && self.has_unresolved_incarnation_for_view(self.commit.saturating_add(1))
            {
                self.wait_reason = Some("waiting to repair incarnation batch before DoViewChange");
                return;
            }
            let head = self.log.head();
            let (incarnation, incarnation_at) = self.log_incarnation();
            let mut flags = 0u8;
            if self.lost_memory {
                flags |= Body::DVC_FLAG_LOST;
            }
            if self.accept_loss {
                flags |= Body::DVC_FLAG_ACCEPT_LOSS;
            }
            if self.cfg.on_loss == OnLoss::Automatic
                && (self.cfg.memory_acks.is_on()
                    || self.sb_durable.exposed
                    || self.lost_memory
                    || incarnation > 0
                    || self.sb_durable.incarnation > 0)
            {
                flags |= Body::DVC_FLAG_AUTO_ALLOWED;
            }
            let d = Dvc {
                log_view: self.sb_durable.view,
                commit: self.commit,
                head,
                head_hash: self.log.hash_at(head).unwrap_or(0),
                whole: self.clean(),
                flags,
                q_rec: if self.sb_durable.exposed {
                    self.sb_durable.q_rec
                } else {
                    0
                },
                incarnation,
                incarnation_at,
            };
            if primary != me {
                self.send_dvc(primary, d, out);
            } else if self.install.is_none()
                && let Some(me_pos) = self.me_pos
            {
                self.dvcs[me_pos] = Some(d);
            }
            self.dvc_sent = Some((now, d));
        }
        if primary == me && self.install.is_none() {
            self.choose(now);
        }
    }

    /// The new primary chooses the log the view starts from, from f + 1
    /// DoViewChange messages: the one with the highest log view, then the
    /// highest head, a whole log before one that is not, then its own.
    ///
    /// A log that is not whole is never chosen (D315): its head may fall
    /// short of where it ends, and the batch it cannot read may be committed
    /// with no copy in another log offered. If the greatest log offered is
    /// not whole, the choice is made over the whole logs alone once f + 1
    /// of them are there, as over any f + 1 logs. Until then the primary
    /// waits: a whole log that ends before the batch could lose it, and the
    /// log that is not whole may still become whole and be offered again.
    ///
    /// A whole log that comes first holds every committed batch. A batch
    /// committed in view w was acknowledged by f + 1 replicas, so one of the
    /// f + 1 offering here holds it, with a log view of at least w and a
    /// head at least where the batch starts, even where its log is not
    /// whole. Every log whose log view is at least w and which reaches where
    /// the batch starts holds the batch: a log is taken as a view's only
    /// once it is that view's primary's, and is cut only where it is shown
    /// to differ (D316). One whose log view is later than w reaches it, as
    /// the log chosen for that view did; one of the same log view reaches
    /// it if its head is at least that replica's. The whole log that comes
    /// first is one or the other.
    fn choose(&mut self, now: Nanos) {
        let me = self.cfg.replica;
        let q = self.members.quorum();
        let got: Vec<(u16, Dvc)> = self
            .dvcs
            .iter()
            .enumerate()
            .filter_map(|(j, d)| d.map(|d| (self.members.node(j), d)))
            .collect();
        if got.len() < q {
            return;
        }
        let mem_aware = self.cfg.memory_acks.is_on()
            || self.sb_durable.exposed
            || self.lost_memory
            || got.iter().any(|(_, d)| d.q_rec > 0);
        let kept_count = |offered: &[(u16, Dvc)]| {
            offered
                .iter()
                .filter(|(node, d)| {
                    d.flags & Body::DVC_FLAG_LOST == 0
                        && (!mem_aware || !self.v1_peers.contains(node))
                })
                .count()
        };
        let n = self.members.len();
        let conservative_k = n.saturating_sub(q).saturating_add(1).max(1);
        let required_k = |offered: &[(u16, Dvc)]| {
            let mut req = Self::required_kept(n, offered);
            if mem_aware && offered.iter().any(|(node, _)| self.v1_peers.contains(node)) {
                req = req.max(conservative_k);
            }
            req
        };
        let k = required_k(&got);
        let mut waiver_cause = if kept_count(&got) < k {
            match self.check_waiver(&got) {
                Some(cause) => Some(cause),
                None => {
                    self.note_waiting_for_kept();
                    return;
                }
            }
        } else {
            None
        };
        let greatest = |offered: &[(u16, Dvc)]| {
            let mut best = offered[0];
            for &(node, d) in &offered[1..] {
                // Rank strictly by (log_view, head, whole), never incarnation.
                let key = (d.log_view, d.head, d.whole);
                let top = (best.1.log_view, best.1.head, best.1.whole);
                if key > top || (key == top && node == me) {
                    best = (node, d);
                }
            }
            best
        };
        let mut best = greatest(&got);
        if !best.1.whole {
            let whole: Vec<(u16, Dvc)> = got.iter().copied().filter(|(_, d)| d.whole).collect();
            if whole.len() < q {
                return;
            }
            let k_whole = required_k(&whole).max(k);
            if kept_count(&whole) < k_whole {
                // Excluding a `!whole` member whose `(log_view, head)` exceeds
                // `greatest(&whole)` could discard intact, durably-synced
                // memory-acknowledged batches held only on that member's disk,
                // so `OnLoss::Automatic` must not waive `k` when
                // `whole.len() < n`. Only an explicit operator `accept_loss`
                // quorum over the anchored `DoViewChange` set `got` may
                // authorize dropping that damaged tail.
                match self.check_operator_waiver(&got) {
                    Some(cause) => waiver_cause = Some(cause),
                    None => {
                        self.note_waiting_for_kept();
                        return;
                    }
                }
            } else {
                waiver_cause = None;
            }
            best = greatest(&whole);
        }
        if waiver_cause.is_some() && best.1.incarnation == u32::MAX {
            self.record_anomaly("choose");
            self.wait_reason = Some("incarnation number has reached its maximum");
            return;
        }
        if self.k_wait_noted {
            self.k_wait_noted = false;
            self.wait_reason = None;
        }
        let commit = got.iter().map(|(_, d)| d.commit).max().unwrap_or(0);
        if commit > best.1.head {
            self.record_anomaly("choose");
        }
        let waiver = waiver_cause.map(|cause| IncarnationWaiver {
            cause,
            expected_base_inc: best.1.incarnation,
            expected_base_at: best.1.incarnation_at,
            boundary_time: None,
            reading_time: false,
            decided: None,
        });
        self.install = Some(Install {
            from: best.0,
            log_view: best.1.log_view,
            head: best.1.head,
            head_hash: best.1.head_hash,
            commit: commit.min(best.1.head),
            waiver,
            written: false,
        });
        if best.0 != me {
            let mut s = self.new_sync(best.0, true);
            s.goal = Some(best.1.head);
            self.sync = Some(s);
        }
        self.wait_on(now);
    }

    fn finish_install(&mut self, now: Nanos, out: &mut Vec<Output>) {
        if self.disk_stalled {
            return;
        }
        let Some(inst) = self.install.clone() else {
            return;
        };
        if inst.written {
            if self.epoch_durable()
                && !self.sb_durable.recovering
                && self.sb_durable.view == self.view
                && self.sb_durable.voted_view == self.view
            {
                self.become_primary(now, out);
            }
            return;
        }
        if inst.from != self.cfg.replica {
            let Some(s) = &self.sync else {
                return;
            };
            if s.matched < inst.head || !s.want.is_empty() {
                return;
            }
        } else if self.log.head() != inst.head {
            self.record_anomaly("finish_install");
            return;
        }
        let has_waiver = inst.waiver.is_some();
        if inst.head < self.commit || (!has_waiver && inst.head < self.commit_mem) {
            self.record_anomaly("finish_install");
            return;
        }
        if self.log.head() > inst.head {
            let cut_ok = if has_waiver {
                self.truncate_for_incarnation(inst.head, out)
            } else {
                self.truncate(inst.head, out)
            };
            if !cut_ok {
                return;
            }
        } else if has_waiver && inst.head < self.commit_mem {
            self.lower_memory_floor_for_incarnation(inst.head);
        }
        let commit = self.commit.max(inst.commit);
        if self.log.faulty().range(commit + 1..).next().is_some() {
            return;
        }
        if self.has_unresolved_incarnation_for_view(inst.head.saturating_add(1))
            || self.requires_noted_base()
        {
            return;
        }
        if let Some(w) = inst.waiver {
            if self.has_unresolved_incarnation_before(inst.head.saturating_add(1))
                || self.requires_noted_base()
            {
                return;
            }
            let Some(boundary_hash) = self.log.hash_at(inst.head) else {
                self.record_anomaly("finish_install");
                return;
            };
            if boundary_hash != inst.head_hash {
                self.halt_damaged("chosen incarnation boundary hash mismatch", out);
                return;
            }
            let (cur_inc, cur_at) = self.log_incarnation();
            if (cur_inc, cur_at) != (w.expected_base_inc, w.expected_base_at) {
                self.halt_damaged(
                    "chosen log incarnation disagrees with sender DoViewChange",
                    out,
                );
                return;
            }
            let boundary_time = if let Some(ts) = w.boundary_time {
                ts
            } else if inst.head == 0 {
                Timestamp(0)
            } else if inst.head == self.log.base() {
                if let Some((lsn, ts)) = self.noted
                    && lsn.0 == inst.head
                {
                    ts
                } else {
                    if !w.reading_time {
                        self.record_anomaly("finish_install");
                        self.wait_reason = Some("missing snapshot time at incarnation boundary");
                        if let Some(wm) = self.install.as_mut().and_then(|i| i.waiver.as_mut()) {
                            wm.reading_time = true;
                        }
                    }
                    return;
                }
            } else {
                let Some(idx) = self.log.index_holding(inst.head) else {
                    self.record_anomaly("finish_install");
                    return;
                };
                let e = self.log.get(idx);
                let Some(eh) = e.hash else {
                    return;
                };
                if !e.intact {
                    return;
                }
                let e_first = e.first;
                if let Some((ch, frame)) = self.cache.get(&e_first)
                    && *ch == eh
                {
                    let Some(ts) = Self::last_record_timestamp(frame) else {
                        if !w.reading_time {
                            self.record_anomaly("finish_install");
                            self.wait_reason = Some("boundary batch has no valid record timestamp");
                            if let Some(wm) = self.install.as_mut().and_then(|i| i.waiver.as_mut())
                            {
                                wm.reading_time = true;
                            }
                        }
                        return;
                    };
                    ts
                } else {
                    if !w.reading_time && self.room() {
                        if let Some(wm) = self.install.as_mut().and_then(|i| i.waiver.as_mut()) {
                            wm.reading_time = true;
                        }
                        let view = self.view;
                        self.issue(
                            DiskOp::Read { first: e_first },
                            Pending::ReadBoundaryTime {
                                first: e_first,
                                hash: eh,
                                view,
                            },
                            out,
                        );
                    }
                    return;
                }
            };
            if !self.room()
                || self.log.len() >= self.cfg.max_batches
                || self.adopting.is_some()
                || self
                    .log
                    .hash_at(self.r9_cap(commit).max(self.commit))
                    .is_none()
                || self.log.base_hash().is_none()
            {
                return;
            }
            let Some(next_inc) = cur_inc.checked_add(1) else {
                self.record_anomaly("finish_install");
                return;
            };
            let Some(inc_first) = inst.head.checked_add(1) else {
                self.record_anomaly("finish_install");
                return;
            };
            let decided_at = self.wall_ms;
            let body = IncarnationBody {
                incarnation: next_inc,
                boundary: Lsn(inst.head),
                hash: boundary_hash,
                decided_at,
            };
            let mut buf = Vec::new();
            if encode_incarnation_entry_batch(
                &mut buf,
                inc_first,
                self.view,
                boundary_hash,
                boundary_time,
                body,
            )
            .is_err()
            {
                self.record_anomaly("finish_install");
                return;
            }
            let frame = Bytes::from(buf);
            let Ok((h, mark)) = decode_replica_batch_header_mark(&frame) else {
                self.record_anomaly("finish_install");
                return;
            };
            if !mark.is_incarnation() {
                self.record_anomaly("finish_install");
                return;
            }
            if commit > self.commit {
                self.set_commit(commit, out);
            }
            self.append_with_mark(h, BatchMark::Incarnation, frame, out);
            self.record_log_incarnation(inc_first, body);
            if let Some(wm) = self.install.as_mut().and_then(|i| i.waiver.as_mut()) {
                wm.boundary_time = Some(boundary_time);
                wm.decided = Some(IncarnationChange {
                    partition: self.cfg.partition,
                    view: self.view,
                    incarnation: next_inc,
                    boundary: Lsn(inst.head),
                    boundary_hash,
                    decided_at,
                    cause: w.cause,
                });
            }
        } else if commit > self.commit {
            self.set_commit(commit, out);
        }
        let prev_log_view = self.log_view;
        self.log_view = self.view;
        if !self.write_log_view_superblock(out) {
            self.log_view = prev_log_view;
            return;
        }
        self.sync = None;
        self.fetch.retain(|_, f| f.kind != Kind::Append);
        self.arrived.clear();
        if let Some(i) = self.install.as_mut() {
            i.written = true;
        }
    }

    fn become_primary(&mut self, now: Nanos, out: &mut Vec<Output>) {
        let decided = self
            .install
            .take()
            .and_then(|i| i.waiver)
            .and_then(|w| w.decided);
        self.status = Status::Normal;
        self.left_normal_at = None;
        self.accept_loss = false;
        self.acks.fill(0);
        self.acks_mem.fill(0);
        self.wanted_mem = 0;
        self.wanted_q = 0;
        self.bound_noted = None;
        self.not_exposed_noted = None;
        if self.k_wait_noted {
            self.k_wait_noted = false;
            self.wait_reason = None;
        }
        self.recovered.fill(0);
        self.rounds.fill(0);
        self.leases.fill(0);
        self.heard.fill(now);
        self.peer_heard.fill(None);
        self.peer_low_water.fill(0);
        self.learner_low_water.clear();
        self.leader_low_water = 0;
        self.sent_low_water = 0;
        self.sent.clear();
        self.view_head = self.log.head();
        if let Some(change) = decided {
            self.lost_memory = false;
            self.lost_goal = None;
            self.counters.incarnation_changes += 1;
            match change.cause {
                IncarnationCause::Automatic => self.counters.incarnation_changes_auto += 1,
                IncarnationCause::Operator => self.counters.incarnation_changes_operator += 1,
            }
            self.incarnation_changes.push(change);
        } else if self.lost_memory {
            self.lost_goal = Some((self.view, self.log.head()));
            self.maybe_clear_lost_memory();
        }
        self.counters.views_started += 1;
        out.push(Output::Role {
            epoch: self.record.epoch,
            view: self.view,
            role: Role::Primary,
        });
        self.send_start_view_all(out);
        self.next_heartbeat = now + self.cfg.heartbeat;
        self.ensure_open_entry(out);
        self.try_commit(now, out);
    }

    // ----- Recovery -----

    fn begin_recovery(&mut self, now: Nanos, out: &mut Vec<Output>) {
        if self.member_role == MemberRole::Retired {
            return;
        }
        self.counters.recoveries += 1;
        self.pending_mark = None;
        if self.pair_recovery.is_some() {
            self.drop_transfer();
        }
        if self.member_role == MemberRole::Member && self.members.len() == 1 {
            // A single member has no peer to recover from and must stay idle.
            self.enter_idle("single member cannot recover without a peer", out);
            return;
        }
        self.clear_view_state(out);
        self.note_left_normal(now);
        self.status = Status::Recovering;
        self.nonce = self.rng.next_u64();
        if self.lost_memory {
            self.lost_nonce = self.nonce;
            self.lost_recovery_sent = now;
            self.lost_goal = None;
        }
        self.answers.fill(None);
        out.push(Output::Role {
            epoch: self.record.epoch,
            view: self.view,
            role: Role::Recovering,
        });
        self.send_all(Body::Recovery { nonce: self.nonce }, out);
        self.recovery_sent = now;
    }

    fn on_recovery(&mut self, from: u16, is_member: bool, nonce: u64, out: &mut Vec<Output>) {
        let is_pair = self.members.len() == 2 && is_member;
        if is_pair
            && self.member_role == MemberRole::Member
            && !self.anchored
            && self.status == Status::Recovering
            && self.pair_recovery.is_none()
        {
            self.wait_reason = Some(PAIR_BOTH_UNANCHORED_REASON);
            return;
        }
        let status_ok = self.status == Status::Normal
            || (is_pair
                && self.status == Status::ViewChange
                && !self.install.as_ref().is_some_and(|i| i.written));
        if !status_ok
            || self.member_role != MemberRole::Member
            || !self.anchored
            || !self.epoch_durable()
            || self.sb_durable.recovering
        {
            return;
        }
        // What the sender acknowledged before it started again may have
        // gone with its disk: no batch is committed on it from now on, nor
        // on an acknowledgement of its earlier life that arrives late, which
        // cannot carry a round sent after this. It counts again once the
        // sender acknowledges anew, having seen such a round.
        if is_member
            && self.is_primary()
            && let Some(pos) = self.members.position_of_node(from)
        {
            self.acks[pos] = 0;
            self.acks_mem[pos] = 0;
            self.peer_low_water[pos] = 0;
            self.sent_low_water = 0;
            self.recovered[pos] = self.round + 1;
            let member_stint = self.members.as_slice()[pos].stint;
            if let Some(bw) = self
                .pending_change
                .as_mut()
                .and_then(|p| p.blob_whole.as_mut())
            {
                bw.reported.remove(&(from, member_stint));
            }
        }
        // Refuse to anchor the other member of a pair while this replica still
        // carries `lost_memory` outside normal primary status — whether from an
        // exposed trusted superblock or an unexposed distrusting boot (which
        // also protects cross-restart memory-acknowledgement downgrades).
        // Answering would mint a trusted unexposed superblock on the peer,
        // risking a permanent view-change wait or bypassing the kept-memory
        // quorum rule after a peer restart.
        if is_pair && self.lost_memory && !(self.status == Status::Normal && self.is_primary()) {
            self.note_waiting_for_kept();
            return;
        }
        if is_pair
            && (self.sb_durable.view != self.log_view || self.sb_durable.voted_view < self.view)
        {
            return;
        }
        let head = self.log.head();
        let head_hash = match self.log.hash_at(head) {
            Some(h) => h,
            None if is_pair => return,
            None => 0,
        };
        let (incarnation, incarnation_at) = if self.v1_peers.contains(&from) {
            (0, 0)
        } else {
            if !self.sb_incarnation_trusted
                && self.has_unresolved_incarnation_for_view(head.saturating_add(1))
            {
                return;
            }
            self.log_incarnation()
        };
        let body = Body::RecoveryResponse {
            nonce,
            commit: self.commit,
            head,
            incarnation,
            incarnation_at,
            normal: self.status == Status::Normal,
            log_view: self.log_view,
            head_hash,
        };
        self.send(from, body, out);
    }

    fn on_recovery_response(
        &mut self,
        now: Nanos,
        from: u16,
        view: u64,
        body: Body,
        out: &mut Vec<Output>,
    ) {
        let Body::RecoveryResponse {
            nonce,
            commit,
            head,
            incarnation,
            incarnation_at,
            normal,
            log_view,
            head_hash,
        } = body
        else {
            return;
        };
        if incarnation == 0 && incarnation_at != 0 {
            self.record_anomaly("on_recovery_response");
            return;
        }
        let is_v2 = !self.v1_peers.contains(&from);
        if self.status == Status::Normal
            && !self.is_primary()
            && self.member_role == MemberRole::Member
            && self.lost_memory
            && self.lost_goal.is_none()
            && nonce == self.lost_nonce
            && normal
            && view == self.view
            && from == self.primary_of(view)
        {
            if is_v2 {
                self.note_followed_view_incarnation(incarnation, incarnation_at);
                if self
                    .view_inc_check
                    .is_none_or(|(v, h, _, _)| v < view || (v == view && head >= h))
                {
                    self.view_inc_check = Some((view, head, incarnation, incarnation_at));
                }
            }
            self.lost_goal = Some((view, head));
            if let Some(s) = self.sync.as_mut() {
                s.raise_goal(head);
            }
            self.maybe_clear_lost_memory();
            return;
        }
        if self.status != Status::Recovering || nonce != self.nonce || view < self.record.first_view
        {
            return;
        }
        let Some(pos) = self.members.position_of_node(from) else {
            return;
        };
        if self.members.len() == 2 && self.member_role == MemberRole::Member {
            self.on_pair_recovery_response(
                now,
                from,
                view,
                normal,
                log_view,
                commit,
                head,
                head_hash,
                incarnation,
                incarnation_at,
                is_v2,
            );
            return;
        }
        if !normal {
            return;
        }
        if let Some((prev_view, prev_commit, prev_head, _, _, _)) = self.answers[pos]
            && (view, commit, head) < (prev_view, prev_commit, prev_head)
        {
            return;
        }
        self.answers[pos] = Some((view, commit, head, incarnation, incarnation_at, is_v2));
        let got: Vec<u64> = self.answers.iter().flatten().map(|a| a.0).collect();
        if got.len() < self.members.recovery_quorum() {
            return;
        }
        let top = got.iter().copied().max().unwrap_or(0);
        let Some((v, commit, head, top_inc, top_inc_at, top_v2)) =
            self.answers[self.members.primary_pos(top)]
        else {
            return;
        };
        // The round rests on the primary of `top` ONLY when that primary's own
        // answer was sent in `top` itself (not a kept lower-view backup answer).
        if v != top {
            return;
        }
        if let Some(rec) = self.recorded.as_mut()
            && top < rec.log_view
        {
            if !rec.low_view_noted {
                rec.low_view_noted = true;
                self.record_anomaly("on_recovery_response");
            }
            return;
        }
        // Keep the round's `(W, h)` across any later view change until the
        // anchoring superblock write persists it (`clear_view_state` preserves
        // `pending_mark`).
        if self.mark != AreaMark::None {
            self.pending_mark = Some(HealingMark::from_round(top, head, true));
        }
        // It writes no superblock yet: it is not anchored until it has
        // brought its log into line with the primary's (D311).
        self.view = top;
        self.clear_view_state(out);
        self.become_backup(now, out);
        if top_v2 {
            self.followed_view_incarnation = Some((top_inc, top_inc_at));
            self.view_inc_check = Some((top, head, top_inc, top_inc_at));
        }
        if self.lost_memory {
            self.start_voted_view = self.start_voted_view.max(top);
            self.lost_goal = Some((top, head));
        }
        self.primary_commit = commit;
        self.view_head = self.view_head.min(head);
        if let Some(s) = self.sync.as_mut() {
            s.goal = Some(head);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn on_pair_recovery_response(
        &mut self,
        now: Nanos,
        from: u16,
        view: u64,
        normal: bool,
        log_view: u64,
        commit: u64,
        head: u64,
        head_hash: u64,
        incarnation: u32,
        incarnation_at: u64,
        is_v2: bool,
    ) {
        if self.pair_recovery.is_some() {
            return;
        }
        let from_normal_primary = normal && from == self.primary_of(view);
        if log_view < self.record.first_view
            || log_view > view
            || (from_normal_primary && log_view != view)
            || commit > head
            || (head == 0 && head_hash != 0)
            || head < self.log.base()
            || (self.record.epoch > 0 && (head < self.record.q || commit < self.record.q))
            || (head == self.log.base() && self.log.base_hash().is_some_and(|bh| bh != head_hash))
        {
            self.record_anomaly("on_pair_recovery_response");
            return;
        }
        if let Some(rec) = self.recorded.as_mut()
            && view < rec.log_view
        {
            if !rec.low_view_noted {
                rec.low_view_noted = true;
                self.record_anomaly("on_pair_recovery_response");
            }
            return;
        }
        if !from_normal_primary && view >= LAST_VIEW {
            self.wait_reason = Some(PAIR_LAST_VIEW_REASON);
            return;
        }
        if matches!(
            self.wait_reason,
            Some(PAIR_BOTH_UNANCHORED_REASON | PAIR_LAST_VIEW_REASON)
        ) {
            self.wait_reason = None;
        }
        if self.mark != AreaMark::None {
            self.pending_mark = Some(HealingMark::from_round(view, head, from_normal_primary));
        }
        self.pair_recovery = Some(PairRecovery {
            peer: from,
            view,
            from_normal_primary,
            log_view,
            commit,
            head,
            head_hash,
            anchored_written: false,
            last_progress: now,
        });
        let mut s = self.new_sync(from, true);
        s.goal = Some(head);
        self.sync = Some(s);
        self.primary_commit = commit;
        if is_v2 {
            self.followed_view_incarnation = Some((incarnation, incarnation_at));
            self.view_inc_check = Some((view, head, incarnation, incarnation_at));
        }
    }

    fn finish_pair_recovery(&mut self, now: Nanos, out: &mut Vec<Output>) {
        let Some(pr) = self.pair_recovery else {
            return;
        };
        let target_view = if pr.from_normal_primary {
            pr.view
        } else {
            pr.view + 1
        };
        if pr.anchored_written {
            if self.epoch_durable()
                && !self.sb_durable.recovering
                && self.sb_durable.view == pr.log_view
                && self.sb_durable.voted_view == target_view
            {
                let Some(pr) = self.pair_recovery.take() else {
                    return;
                };
                if pr.from_normal_primary {
                    self.clear_view_state(out);
                    self.become_backup(now, out);
                    self.primary_commit = pr.commit;
                    self.view_head = self.view_head.min(pr.head);
                    if let Some(s) = self.sync.as_mut() {
                        s.goal = Some(pr.head);
                        s.matched = pr.head;
                        s.shown = pr.head;
                        s.shown_hash = pr.head_hash;
                    }
                    if self.lost_memory {
                        self.start_voted_view = self.start_voted_view.max(pr.view);
                        self.lost_goal = Some((pr.view, pr.head));
                        self.maybe_clear_lost_memory();
                    }
                    self.ack(now, out);
                } else {
                    self.note_left_normal(now);
                    self.status = Status::ViewChange;
                    self.clear_view_state(out);
                    self.counters.view_changes += 1;
                    self.deadline = now + self.spread();
                    self.heard_at(now);
                    if self.lost_memory {
                        self.start_voted_view = self.start_voted_view.max(pr.view);
                    }
                    out.push(Output::Role {
                        epoch: self.record.epoch,
                        view: self.view,
                        role: Role::ViewChange,
                    });
                    self.view_change_progress(now, out);
                }
            }
            return;
        }
        let Some(s) = &self.sync else {
            return;
        };
        if !s.want.is_empty()
            || s.matched < pr.head
            || self.log.base_hash().is_none()
            || self.writes > 0
            || self.held < pr.head
            || self.log.faulty().range(..=pr.head).next().is_some()
        {
            return;
        }
        self.check_recorded(out);
        if self
            .recorded
            .is_some_and(|rec| rec.check != CommitCheck::Passed)
        {
            return;
        }
        if self.past.range(..=pr.head).next().is_some() {
            return;
        }
        if self.log.hash_at(pr.head) != Some(pr.head_hash) {
            self.begin_recovery(now, out);
            return;
        }
        self.check_view_incarnation(out);
        if self.status == Status::Stopped {
            return;
        }
        if self
            .view_inc_check
            .is_some_and(|(v, h, _, _)| v == pr.view && h <= pr.head)
        {
            return;
        }
        if self.pending_install_inc_check.is_some() && self.requires_noted_base() {
            return;
        }
        if self.requires_noted_base() {
            return;
        }
        if pr.head < self.commit.max(self.commit_mem) {
            self.record_anomaly("finish_pair_recovery");
            return;
        }
        if self.log.head() > pr.head {
            if !self.room() || !self.truncate(pr.head, out) {
                return;
            }
            if !self.past.is_empty() {
                self.counters.truncated += self.past.len() as u64;
                self.past.clear();
            }
            return;
        }
        if !self.past.is_empty() {
            if !self.room() {
                return;
            }
            self.issue(DiskOp::Truncate { after: pr.head }, Pending::Truncate, out);
            self.counters.truncated += self.past.len() as u64;
            self.past.clear();
            return;
        }
        if !self.room() || self.adopting.is_some() {
            return;
        }
        let capped_commit = self.r9_cap(pr.commit.min(pr.head));
        let next_commit =
            if capped_commit > self.commit && self.log.hash_at(capped_commit).is_some() {
                capped_commit
            } else {
                self.commit
            };
        if self.log.hash_at(next_commit).is_none() || self.log.base_hash().is_none() {
            self.record_anomaly("finish_pair_recovery");
            return;
        }
        if next_commit > self.commit {
            self.commit = next_commit;
            self.commit_mem = self.commit_mem.max(next_commit);
            self.prune_queued_at();
            self.blocked_since = None;
            out.push(Output::Committed {
                lsn: Lsn(next_commit),
            });
        }
        let prev_log_view = self.log_view;
        let prev_view = self.view;
        let prev_anchored = self.anchored;
        let prev_area_dirty = self.area_dirty;
        let prev_mark = self.mark;
        let taken_mark = self.pending_mark.take();
        self.log_view = pr.log_view;
        self.view = target_view;
        if !self.epoch_durable() || taken_mark.is_some() {
            self.area_dirty = true;
        }
        self.anchored = true;
        if let Some(m) = taken_mark {
            self.mark = AreaMark::Mark(m);
            self.area_dirty = true;
        }
        if !self.write_log_view_superblock(out) {
            self.log_view = prev_log_view;
            self.view = prev_view;
            self.anchored = prev_anchored;
            self.area_dirty = prev_area_dirty;
            self.mark = prev_mark;
            self.pending_mark = taken_mark;
            return;
        }
        self.recorded = None;
        self.sync = None;
        self.fetch.retain(|_, f| f.kind != Kind::Append);
        self.arrived.clear();
        self.hint_only = false;
        self.wait_reason = None;
        if let Some(p) = self.pair_recovery.as_mut() {
            p.anchored_written = true;
        }
    }

    // ----- Following a log -----

    /// Where a sync starts: the commit point, or below the lowest batch at
    /// or below it whose chain hash is not known, so that the source's
    /// headers can tell it (D316), or below the lowest faulty batch there
    /// that has no header, whichever is lower. Of a batch without a header
    /// the replica knows the chain hash at most, from the batch after it,
    /// and not whether it is one batch: only the source's headers show
    /// where a batch ends inside it.
    fn sync_floor(&self) -> (u64, u64) {
        let mut pos = self.commit;
        if let Some(&first) = self.log.unknown().iter().next()
            && first <= self.commit
        {
            pos = first - 1;
        }
        if let Some(first) = self.log.first_without_header()
            && first <= pos
        {
            pos = first - 1;
        }
        (pos, self.log.hash_at(pos).unwrap_or(0))
    }

    /// Where a sync starts again when its source released past the floor
    /// and a snapshot at the source's base would be refused: the lowest end
    /// above `base`, up to the commit point, of a batch whose chain hash is
    /// known. Where a sync started before a run without headers lowered it
    /// (the commit point, or below the first batch of unknown chain hash) is
    /// such an end: where it lies above the base this is never above it,
    /// and this is never at or below the base (DX15130).
    fn floor_above(&self, base: u64) -> (u64, u64) {
        let from = self.log.index_after(base);
        self.log
            .entries()
            .range(from..)
            .take_while(|e| e.last <= self.commit)
            .find_map(|e| e.hash.map(|h| (e.last, h)))
            .unwrap_or((self.commit, self.log.hash_at(self.commit).unwrap_or(0)))
    }

    /// Whether a snapshot taken at `base` would be refused once installed:
    /// committed batches of this log go on past it, and no batch of it ends
    /// there with a known chain hash, so nothing shows that they follow it
    /// (`installed`). Such a snapshot is not asked for (DX15130).
    fn would_refuse(&self, base: u64) -> bool {
        self.log.hash_at(base).is_none() && self.log.head() > base && self.commit > base
    }

    fn new_sync(&self, source: u16, exact: bool) -> Sync {
        let (floor, hash) = self.sync_floor();
        Sync {
            source,
            exact,
            goal: None,
            matched: floor,
            shown: floor,
            shown_hash: hash,
            asked: None,
            want: VecDeque::new(),
            answered: None,
            renewed: None,
        }
    }

    fn sync_progress(&mut self, now: Nanos, out: &mut Vec<Output>) {
        if self.disk_stalled || self.sync.is_none() || self.transfer.is_some() {
            // A snapshot on its way decides where the log starts: the
            // source is asked for more once it is installed.
            return;
        }
        self.append_arrived(now, out);
        self.request_wanted(now, out);
        let window = self.cfg.fetch_window;
        let base = self.log.base();
        let base_known = self.log.base_hash().is_some();
        let full = self.log.len() >= self.cfg.max_batches || !self.room();
        let head = self.log.head();
        let timeout = self.cfg.request_timeout;
        let Some(s) = self.sync.as_mut() else {
            return;
        };
        // A log that does not know the chain hash at its base follows from
        // there, and learns it from the source's headers after the base
        // (D369): it asks for them also where the source's log ends at its
        // base, as it does once no command comes. Until it knows it, it
        // takes no view as its log view, and what lies past the source's
        // head is neither dropped nor taken as the view's.
        let learn_base = !base_known && s.shown == base;
        if s.asked.is_none()
            && s.want.len() < window
            && (s.goal.is_some_and(|g| s.shown < g) || learn_base)
        {
            let after = s.shown;
            // The next batch of this log cannot be read, and the source's
            // batch for its position is on its way or a batch is in the
            // store's hands there: the source's headers are asked for
            // again once the store has answered, and the batch can be
            // told. A batch asked for in an earlier view is not waited
            // for: no peer may hold it, and the source of this view says
            // what its log holds there.
            let view = self.view;
            let asked = self
                .fetch
                .get(&(after + 1))
                .is_some_and(|f| f.kind == Kind::Overwrite { view });
            let writing = self.ops.iter().any(|(_, p)| {
                matches!(
                    p,
                    Pending::Overwrite { header, .. } | Pending::OverwritePast { header, .. }
                        if header.first.0 == after + 1
                )
            });
            let wait_past = after == head
                && !self.past.is_empty()
                && self.log.entries().back().is_some_and(|e| !e.intact)
                && self
                    .past
                    .get(&(head + 1))
                    .is_some_and(|p| p.found.header.is_none());
            if asked || writing || wait_past {
                return;
            }
            if self
                .recorded
                .is_some_and(|rec| rec.check == CommitCheck::Failed)
            {
                return;
            }
            s.asked = Some((after, now));
            let source = s.source;
            self.send(source, Body::HeadersRequest { after }, out);
            return;
        }
        // Batches it wants have come, or are to be fetched, and this log
        // cannot take them: it is full, or its disk is behind. Nothing is
        // asked of the source meanwhile, which would take the peer for one
        // that has gone and stop keeping its log for it. So each request
        // timeout the source is asked for the headers after this log's head,
        // which keeps its log there. The answer names a position that the
        // source's headers were seen past, and is dropped as one not asked
        // for. The requests name nothing new: the hold gives way a hold
        // timeout after the last that did, counted, rather than ending
        // uncounted for want of a word from the peer.
        if s.asked.is_some() || s.want.is_empty() || !full {
            s.renewed = None;
            return;
        }
        match s.renewed {
            Some(at) if now < at + timeout => {}
            Some(_) => {
                s.renewed = Some(now);
                let source = s.source;
                self.send(source, Body::HeadersRequest { after: head }, out);
            }
            None => s.renewed = Some(now),
        }
    }

    /// Appends the wanted batches that have arrived, in order.
    fn append_arrived(&mut self, now: Nanos, out: &mut Vec<Output>) {
        loop {
            let Some(mh) = self.sync.as_ref().and_then(|s| s.want.front().copied()) else {
                return;
            };
            let h = mh.header;
            let first = h.first.0;
            if !self.arrived.contains_key(&first)
                || !self.room()
                || self.log.len() >= self.cfg.max_batches
                || (mh.is_incarnation() && self.has_unresolved_incarnation_before(first))
            {
                return;
            }
            let head = self.log.head();
            if first != head + 1 || self.log.hash_at(head) != Some(h.parent) {
                self.record_anomaly("append_arrived");
                return;
            }
            if !self.anchored {
                if !self.check_header_against_recorded(&mh) {
                    return;
                }
                if !self.past.is_empty() && self.log.entries().back().is_some_and(|e| !e.intact) {
                    return;
                }
            }
            let Some(frame) = self.arrived.remove(&first) else {
                return;
            };
            if mh.is_incarnation() && !self.verify_and_record_incarnation(&h, &frame, out) {
                return;
            }
            if !self.anchored {
                let last = h.last().0;
                self.drop_past_range(first, last);
                self.issue(DiskOp::Remove { first, last }, Pending::Remove, out);
            }
            self.append_with_mark(h, mh.mark, frame, out);
            let Some(s) = self.sync.as_mut() else {
                return;
            };
            s.want.pop_front();
            s.matched = h.last().0;
            let exact = s.exact;
            self.check_recorded(out);
            if exact {
                self.wait_on(now);
            }
        }
    }

    /// Asks the source for the first wanted batches not yet here.
    fn request_wanted(&mut self, now: Nanos, out: &mut Vec<Output>) {
        let Some(s) = &self.sync else {
            return;
        };
        let source = s.source;
        let need: Vec<(u64, u64)> = s
            .want
            .iter()
            .take(self.cfg.fetch_window)
            .filter(|mh| {
                !self.arrived.contains_key(&mh.header.first.0)
                    && !self.fetch.contains_key(&mh.header.first.0)
            })
            .map(|mh| (mh.header.first.0, mh.hash()))
            .collect();
        for (first, hash) in need {
            self.fetch.insert(
                first,
                Fetch {
                    hash,
                    kind: Kind::Append,
                    peer: source,
                    at: now,
                },
            );
            self.send(source, Body::RepairRequest { first, hash }, out);
        }
    }

    fn wanted(&self, mh: &MarkedHeader) -> bool {
        self.sync.as_ref().is_some_and(|s| {
            s.want
                .iter()
                .any(|w| w.header.first == mh.header.first && w.hash() == mh.hash())
        })
    }

    /// Takes the header of the source's batch that follows what the source
    /// has shown so far. Returns false if it cannot be taken, or not yet.
    fn take_header(&mut self, now: Nanos, mh: MarkedHeader, out: &mut Vec<Output>) -> bool {
        if self.disk_stalled {
            return false;
        }
        let h = mh.header;
        let mark = mh.mark;
        let hash = mh.hash();
        let first = h.first.0;
        let last = h.last().0;
        if mark.is_control() && h.count != 1 {
            self.counters.marked_refused += 1;
            self.record_anomaly("take_header");
            return false;
        }
        // In epoch K > 0, the batch covering `record.q` MUST be the exact marked
        // entry recorded for this epoch (checked during R10 sync across `q`).
        if self.record.epoch > 0
            && first <= self.record.q
            && last >= self.record.q
            && (first != self.record.q
                || last != self.record.q
                || !mark.is_group()
                || hash != self.record.hash)
        {
            self.counters.marked_refused += 1;
            self.record_anomaly("take_header");
            return false;
        }
        let Some((want_empty, matched, source)) = self
            .sync
            .as_ref()
            .map(|s| (s.want.is_empty(), s.matched, s.source))
        else {
            return false;
        };
        // R2 along the source's verified chain: no batch may follow an open
        // group entry strictly above `max(commit, record.q)`. Incarnation
        // entries, historical group marks (`<= record.q`), and stale local tail
        // entries (`> matched`) do not block.
        let floor = self.commit.max(self.record.q);
        let open_in_log = self
            .log
            .first_marked_after(floor)
            .is_some_and(|q| q <= matched && first > q);
        let open_in_want = self.sync.as_ref().is_some_and(|s| {
            s.want
                .iter()
                .any(|w| w.is_group() && w.header.first.0 > floor && first > w.header.first.0)
        });
        if !mark.is_incarnation() && (open_in_log || open_in_want) {
            self.counters.marked_refused += 1;
            self.record_anomaly("take_header");
            return false;
        }
        if want_empty && first <= self.log.head() {
            let Some(i) = self.log.index_starting(first) else {
                self.record_anomaly("take_header");
                return false;
            };
            let e = self.log.get(i);
            if e.last == last && e.hash == Some(hash) {
                // The same batch, faulty or not: a faulty one is repaired
                // in place.
                if e.header.is_none() {
                    self.log.learn(i, hash, Some(h));
                    self.log.set_mark(i, mark);
                }
                self.matched_to(mh, out);
                return true;
            }
            if e.last <= self.commit {
                if e.hash.is_none() && e.last == last {
                    // A committed batch whose chain hash was lost: the
                    // source's is the committed one.
                    self.log.learn(i, hash, Some(h));
                    self.log.set_mark(i, mark);
                    self.matched_to(mh, out);
                    return true;
                }
                if e.header.is_none() && !e.intact && last < e.last {
                    self.log.split_mark(i, h, mark);
                    if self
                        .fetch
                        .get(&first)
                        .is_some_and(|f| f.kind == Kind::Replace)
                    {
                        self.fetch.remove(&first);
                    }
                    self.repairs.remove(&first);
                    self.counters.splits += 1;
                    self.matched_to(mh, out);
                    return true;
                }
                // A committed batch that differs from the source's.
                self.record_anomaly("take_header");
                return false;
            }
            if first > self.commit && self.may_be(i, &h) {
                self.ask_over(now, first, hash, source, out);
                return false;
            }
            if self.commit_check_failed() {
                return false;
            }
            let allow_inc_cut =
                mark.is_incarnation() || self.install.as_ref().is_some_and(|i| i.waiver.is_some());
            if matched < self.commit_mem && !allow_inc_cut {
                self.record_anomaly("take_header");
                return false;
            }
            let cut_ok = if allow_inc_cut {
                self.cut_after_for_incarnation(matched, out)
            } else {
                self.cut_after(matched, out)
            };
            if !cut_ok {
                return false;
            }
        }
        if !self.past.is_empty() {
            let has_overlap = self.past.range(first..=last).next().is_some();
            if !want_empty {
                if has_overlap {
                    return false;
                }
                if self.commit_check_failed() {
                    return false;
                }
            } else if first == self.log.head() + 1 {
                let at_first = self.past.get(&first).cloned();
                let strays = first < last && self.past.range((first + 1)..=last).next().is_some();
                match at_first {
                    Some(entry)
                        if entry.found.header.is_some_and(|eh| {
                            eh.last().0 == last
                                && batch_header_hash_for(&eh, entry.mark) == hash
                                && entry.mark == mark
                        }) && (!mark.is_incarnation() || entry.inc_body.is_some()) =>
                    {
                        if (strays && (self.commit_check_failed() || !self.room()))
                            || self.log.len() >= self.cfg.max_batches
                            || (mark.is_incarnation()
                                && self.has_unresolved_incarnation_before(first))
                        {
                            return false;
                        }
                        let mut written = entry.written;
                        if strays {
                            if self.log.entries().back().is_some_and(|e| !e.intact)
                                || !self.check_header_against_recorded(&mh)
                            {
                                return false;
                            }
                            let seq = self.issue(
                                DiskOp::Remove {
                                    first: first + 1,
                                    last,
                                },
                                Pending::Remove,
                                out,
                            );
                            written = written.max(seq);
                        }
                        if let Some(body) = entry.inc_body
                            && mark.is_incarnation()
                            && !self.verify_incarnation_body_at(first, body, out)
                        {
                            return false;
                        }
                        self.drop_past_range(first, last);
                        self.log.push(Entry {
                            first,
                            last,
                            hash: Some(hash),
                            header: Some(h),
                            mark,
                            intact: entry.found.intact,
                            written,
                            total: 0,
                        });
                        if self.cfg.memory_acks.is_on() && written > self.done_seq {
                            self.record_queued_at(first, last, written);
                        }
                        self.matched_to(mh, out);
                        return true;
                    }
                    Some(entry) if entry.found.header.is_none() => {
                        if self.commit_check_failed() || self.writing_over(first) {
                            return false;
                        }
                        let next_after = first
                            .checked_add(1)
                            .and_then(|after| self.past.range(after..).next().map(|(&k, _)| k));
                        let exact_place =
                            next_after.is_none_or(|next| last.checked_add(1) == Some(next));
                        if exact_place {
                            if self.log.entries().back().is_some_and(|e| !e.intact) {
                                return false;
                            }
                            self.ask_over(now, first, hash, source, out);
                            return false;
                        }
                    }
                    Some(_) | None => {
                        if self.commit_check_failed() {
                            return false;
                        }
                    }
                }
            } else if has_overlap || self.commit_check_failed() {
                return false;
            }
        } else if self.commit_check_failed() {
            return false;
        }
        let Some(s) = self.sync.as_mut() else {
            return false;
        };
        s.want.push_back(mh);
        s.shown = last;
        s.shown_hash = hash;
        true
    }

    fn matched_to(&mut self, mh: MarkedHeader, out: &mut Vec<Output>) {
        if let Some(s) = self.sync.as_mut() {
            s.matched = mh.header.last().0;
            s.shown = mh.header.last().0;
            s.shown_hash = mh.hash();
        }
        self.check_recorded(out);
    }

    /// Whether batch `i` of this log, which starts where `h` starts and is
    /// not known to be `h`, may be `h` all the same: it has no header and
    /// is faulty, and nothing known of it rules `h` out. Its chain hash is
    /// not known and it ends where `h` ends; or it is the last batch, whose
    /// end is not known; or `h` ends inside it, where a store that reports
    /// neighbouring batches without headers as one may hold a batch that
    /// ends there, which only that store can tell. A batch with a header,
    /// one that ends before `h` does, or one that ends where `h` ends with
    /// another chain hash is shown to differ from `h`.
    fn may_be(&self, i: usize, h: &BatchHeader) -> bool {
        let e = self.log.get(i);
        if e.header.is_some() || e.intact {
            return false;
        }
        let last = h.last().0;
        if last < e.last {
            return true;
        }
        e.hash.is_none() && (last == e.last || i + 1 == self.log.len())
    }

    /// Whether the store has in hand a batch to write over the batch that
    /// starts at `first`.
    fn writing_over(&self, first: u64) -> bool {
        self.ops.iter().any(|(_, p)| {
            matches!(
                p,
                Pending::Overwrite { header, .. } | Pending::OverwritePast { header, .. }
                    if header.first.0 == first
            )
        })
    }

    /// Asks `peer` for the batch with chain hash `hash`, which the log
    /// followed in this view holds at `first`, to write it over the batch
    /// of this log that starts there. Nothing is asked while a batch is in
    /// the store's hands there: its answer comes first. The same batch
    /// asked for in an earlier view is taken for this view's. A batch of
    /// another log asked for before, or the same positions asked for as
    /// one batch to replace, gives way to it.
    fn ask_over(&mut self, now: Nanos, first: u64, hash: u64, peer: u16, out: &mut Vec<Output>) {
        if self.writing_over(first) {
            return;
        }
        let kind = Kind::Overwrite { view: self.view };
        if let Some(f) = self.fetch.get_mut(&first)
            && matches!(f.kind, Kind::Overwrite { .. })
            && f.hash == hash
        {
            f.kind = kind;
            return;
        }
        let fetch = Fetch {
            hash,
            kind,
            peer,
            at: now,
        };
        self.repairs.remove(&first);
        self.fetch.insert(first, fetch);
        self.send(peer, Body::RepairRequest { first, hash }, out);
    }

    /// The store answered the write of batch `h`, asked for in `view`,
    /// over a batch that could not be read. Nothing is done if that batch
    /// was cut, released or written since.
    ///
    /// Done: the batch of this log there is `h` now, whole; where `h` ends
    /// inside it, what follows is a batch without a header, as it was.
    ///
    /// Refused: what the store holds shows that the batch there is
    /// another one than `h`. While the view lasts in which `h` was asked
    /// for, the log followed holds `h` there, so the batch is shown to
    /// differ from it, and the log is cut before it (D316). In a later
    /// view nothing is cut: the batch is judged against the log followed
    /// then.
    #[allow(clippy::too_many_arguments)]
    fn written_over(
        &mut self,
        now: Nanos,
        h: BatchHeader,
        mark: BatchMark,
        inc_body: Option<IncarnationBody>,
        frame: Bytes,
        view: u64,
        from_peer: Option<u16>,
        done: bool,
        out: &mut Vec<Output>,
    ) {
        let first = h.first.0;
        let Some(i) = self.log.index_starting(first) else {
            return;
        };
        if !self.may_be(i, &h) {
            return;
        }
        if !done {
            if view == self.view {
                let allow_inc_cut = mark.is_incarnation()
                    || self.install.as_ref().is_some_and(|i| i.waiver.is_some());
                if first.saturating_sub(1) < self.commit_mem && !allow_inc_cut {
                    self.record_anomaly("written_over");
                    return;
                }
                if allow_inc_cut {
                    let _ = self.cut_after_for_incarnation(first - 1, out);
                } else if self.anchored {
                    let _ = self.truncate(first - 1, out);
                } else {
                    self.move_tail_to_past(first - 1);
                }
            }
            return;
        }
        if mark.is_incarnation() {
            let Some(body) = inc_body else {
                self.halt_damaged("overwritten incarnation batch missing body", out);
                return;
            };
            if !self.verify_incarnation_body_at(first, body, out) {
                return;
            }
        }
        let last = h.last().0;
        let hash = batch_header_hash_for(&h, mark);
        if last < self.log.get(i).last {
            self.log.split_mark(i, h, mark);
            self.counters.splits += 1;
        } else {
            if last > self.log.get(i).last {
                self.log.set_last_end(last);
            }
            self.log.learn(i, hash, Some(h));
        }
        self.log.rewritten_mark(i, h, mark, self.done_seq);
        self.learner_named_marks.remove(&h.first.0);
        let _ = self.note_frame_fences(first, &frame);
        self.counters.repaired += 1;
        self.push_event(ReplicaEvent::BatchRepaired {
            first_lsn: first,
            last_lsn: last,
            view: h.view,
            from_peer,
        });
        if self.sync.as_ref().is_some_and(|s| s.exact) {
            self.wait_on(now);
        }
    }

    /// The store answered an in-place overwrite of a headerless entry held in
    /// `self.past`. On refusal inside the same view (when the store proves the
    /// headerless run ended earlier or cannot split an overflowing frame),
    /// falls back to removing `first..=last` and appending the fetched frame.
    #[allow(clippy::too_many_arguments)]
    fn written_over_past(
        &mut self,
        now: Nanos,
        h: BatchHeader,
        mark: BatchMark,
        frame: Bytes,
        view: u64,
        from_peer: Option<u16>,
        done: bool,
        out: &mut Vec<Output>,
    ) {
        let mh = MarkedHeader { header: h, mark };
        let hash = mh.hash();
        let first = h.first.0;
        let last = h.last().0;
        if self.anchored
            || first != self.log.head() + 1
            || self.log.hash_at(first - 1) != Some(h.parent)
            || !self
                .past
                .get(&first)
                .is_some_and(|p| p.found.header.is_none())
        {
            return;
        }
        if done {
            if mark.is_incarnation() && !self.verify_and_record_incarnation(&h, &frame, out) {
                return;
            }
            self.past.remove(&first);
            self.log.push(Entry {
                first,
                last,
                hash: Some(hash),
                header: Some(h),
                mark,
                intact: true,
                written: self.done_seq,
                total: 0,
            });
            self.note_learner_mark(first, mark.is_group(), &frame);
            self.remember(first, hash, frame);
            self.counters.repaired += 1;
            self.push_event(ReplicaEvent::BatchRepaired {
                first_lsn: first,
                last_lsn: last,
                view: h.view,
                from_peer,
            });
        } else if view == self.view && self.check_header_against_recorded(&mh) {
            if mark.is_incarnation() && !self.verify_and_record_incarnation(&h, &frame, out) {
                return;
            }
            self.drop_past_range(first, last);
            self.issue(DiskOp::Remove { first, last }, Pending::Remove, out);
            self.append_with_mark(h, mark, frame, out);
        } else {
            return;
        }
        if view == self.view
            && self.sync.as_ref().is_some_and(|s| {
                s.want.is_empty() && s.shown == first - 1 && s.shown_hash == h.parent
            })
        {
            self.matched_to(mh, out);
            self.drain_early(now, out);
        }
    }

    /// A Prepare from the primary: its header extends what the primary has
    /// shown, and its batch is kept for when its turn to be appended comes.
    fn offer(
        &mut self,
        now: Nanos,
        mh: MarkedHeader,
        frame: Bytes,
        want: u8,
        out: &mut Vec<Output>,
    ) {
        if self.disk_stalled {
            return;
        }
        let h = mh.header;
        let first = h.first.0;
        let Some((shown, shown_hash)) = self.sync.as_ref().map(|s| (s.shown, s.shown_hash)) else {
            return;
        };
        if first == shown + 1 {
            if h.parent != shown_hash {
                self.record_anomaly("offer");
                return;
            }
            if !self.take_header(now, mh, out) {
                return;
            }
            self.note_wanted(&mh, want);
            if self.wanted(&mh) {
                self.arrived.insert(first, frame);
            }
            self.drain_early(now, out);
        } else if first > shown + 1 {
            if let Some(existing) = self.early.get_mut(&first) {
                if want > 0 && existing.0 == mh {
                    existing.2 = if existing.2 == 0 {
                        want
                    } else {
                        existing.2.min(want)
                    };
                }
            } else if self.early.len() < self.cfg.pipeline {
                self.early.insert(first, (mh, frame, want));
            }
        } else if self.wanted(&mh) {
            self.note_wanted(&mh, want);
            self.arrived.insert(first, frame);
        } else if want > 0
            && !mh.is_control()
            && self.sync.as_ref().is_some_and(|s| h.last().0 <= s.matched)
            && self.log.hash_at(h.last().0) == Some(mh.hash())
        {
            self.note_wanted(&mh, want);
        }
    }

    /// Takes the Prepares that arrived ahead of their turn and now follow.
    fn drain_early(&mut self, now: Nanos, out: &mut Vec<Output>) {
        while let Some((&first, _)) = self.early.first_key_value() {
            let Some((shown, shown_hash)) = self.sync.as_ref().map(|s| (s.shown, s.shown_hash))
            else {
                return;
            };
            if first > shown + 1 {
                return;
            }
            let Some((mh, frame, want)) = self.early.remove(&first) else {
                return;
            };
            if first <= shown {
                if self.wanted(&mh) {
                    self.note_wanted(&mh, want);
                    self.arrived.insert(first, frame);
                } else if want > 0
                    && !mh.is_control()
                    && self
                        .sync
                        .as_ref()
                        .is_some_and(|s| mh.header.last().0 <= s.matched)
                    && self.log.hash_at(mh.header.last().0) == Some(mh.hash())
                {
                    self.note_wanted(&mh, want);
                }
                continue;
            }
            if mh.header.parent != shown_hash {
                continue;
            }
            if !self.take_header(now, mh, out) {
                return;
            }
            self.note_wanted(&mh, want);
            if self.wanted(&mh) {
                self.arrived.insert(first, frame);
            }
        }
    }

    fn on_headers(&mut self, now: Nanos, from: u16, view: u64, body: Body, out: &mut Vec<Output>) {
        let Body::Headers {
            normal,
            log_view,
            head,
            head_hash,
            after,
            after_hash,
            base,
            base_hash,
            headers,
        } = body
        else {
            return;
        };
        let probed = self.probe.as_ref().is_some_and(|p| {
            !p.rejected
                && p.peer == from
                && p.shown().0 == after
                && (!p.base_only || p.start.is_some() || base > after)
        });
        if probed {
            if base > after {
                self.on_probe_start(now, from, base, base_hash, out);
            } else {
                self.on_probe_headers(now, from, after, after_hash, headers, out);
            }
            return;
        }
        let Some(s) = &self.sync else {
            return;
        };
        if let Some(pr) = self.pair_recovery {
            if pr.anchored_written || from != pr.peer || view < pr.view {
                return;
            }
            let changed = view != pr.view
                || (pr.from_normal_primary && !normal)
                || (log_view, head, head_hash) != (pr.log_view, pr.head, pr.head_hash);
            if changed {
                self.begin_recovery(now, out);
                return;
            }
            if let Some(p) = self.pair_recovery.as_mut() {
                p.last_progress = now;
            }
        } else {
            if from != s.source || view != self.view {
                return;
            }
            if s.exact {
                let Some(inst) = &self.install else {
                    return;
                };
                if (log_view, head, head_hash) != (inst.log_view, inst.head, inst.head_hash) {
                    return;
                }
            } else {
                if !normal || self.status != Status::Normal {
                    return;
                }
                self.heard_at(now);
            }
        }
        let Some(s) = self.sync.as_mut() else {
            return;
        };
        if s.asked.is_some_and(|(a, _)| a == after) {
            s.asked = None;
        }
        if after != s.shown {
            return;
        }
        s.answered = Some(now);
        if !s.exact {
            s.raise_goal(head);
        }
        if base > after {
            let want_empty = s.want.is_empty();
            if let Some(pr) = self.pair_recovery
                && (base > pr.head || (base == pr.head && base_hash != pr.head_hash))
            {
                self.begin_recovery(now, out);
                return;
            }
            // A log that reaches the base with the same chain hash equals
            // the source's up to there; any other needs the source's
            // snapshot (D367), unless that snapshot would be refused: then
            // the sync starts again above the base, and what lies below
            // stays as it is until it is repaired, split or released
            // (DX15130).
            if want_empty && self.log.hash_at(base) == Some(base_hash) {
                if let Some(s) = self.sync.as_mut() {
                    s.matched = s.matched.max(base);
                    s.shown = base;
                    s.shown_hash = base_hash;
                }
                self.check_recorded(out);
            } else if want_empty && self.would_refuse(base) {
                let (floor, hash) = self.floor_above(base);
                if let Some(s) = self.sync.as_mut() {
                    s.matched = s.matched.max(floor);
                    s.shown = floor;
                    s.shown_hash = hash;
                    s.asked = None;
                }
                self.check_recorded(out);
                self.probe_base_start(now, from, base, base_hash, out);
            } else {
                self.want_snapshot(now, from, base);
            }
            return;
        }
        if after == self.log.base() {
            // The base is committed, and the source's log holds the
            // committed chain hash there: a log whose first batch lost its
            // header learns what that batch follows, here or from the batch
            // once it is repaired (D369).
            self.log.learn_base(after_hash);
            if let Some(hash) = self.log.base_hash() {
                s.shown_hash = hash;
            }
        }
        if after_hash != s.shown_hash {
            if self.pair_recovery.is_some() {
                self.begin_recovery(now, out);
            }
            return;
        }
        for mh in headers {
            let h = mh.header;
            let Some((shown, shown_hash)) = self.sync.as_ref().map(|s| (s.shown, s.shown_hash))
            else {
                return;
            };
            if let Some(pr) = self.pair_recovery {
                if h.first.0 != shown + 1 || h.parent != shown_hash || h.last().0 > pr.head {
                    self.begin_recovery(now, out);
                    return;
                }
                if !self.take_header(now, mh, out) {
                    break;
                }
            } else if h.first.0 != shown + 1
                || h.parent != shown_hash
                || !self.take_header(now, mh, out)
            {
                break;
            }
        }
        if let Some(pr) = self.pair_recovery
            && self.sync.as_ref().is_some_and(|s| {
                s.shown > pr.head || (s.shown == pr.head && s.shown_hash != pr.head_hash)
            })
        {
            self.begin_recovery(now, out);
            return;
        }
        self.drain_early(now, out);
    }

    fn on_headers_request(
        &mut self,
        now: Nanos,
        from: u16,
        view: u64,
        is_member: bool,
        after: u64,
        out: &mut Vec<Output>,
    ) {
        if is_member {
            self.heard_from_new_primary(now, from, view);
            // The asker has yet to fetch what follows `after`: the log is kept
            // after a margin below it.
            if let Some(pos) = self.hold_point(after, self.hold_margin()) {
                self.hold_for(now, from, pos, Ask::Headers, (after, 0));
            }
        }
        let after_hash = if after < self.log.base() {
            // Released: the asker learns the base, and needs a snapshot
            // unless its own log reaches it.
            self.log.base_hash().map(|_| 0)
        } else {
            self.log.hash_at(after)
        };
        let Some(after_hash) = after_hash else {
            return;
        };
        let mut headers = Vec::new();
        let from_index = if after < self.log.base() {
            self.log.len()
        } else {
            self.log.index_after(after)
        };
        for i in from_index..self.log.len() {
            if headers.len() >= self.cfg.headers_per_message {
                break;
            }
            let entry = self.log.get(i);
            let Some(h) = entry.header else {
                break;
            };
            headers.push(MarkedHeader {
                header: h,
                mark: entry.mark,
            });
        }
        let head = self.log.head();
        let body = Body::Headers {
            normal: self.status == Status::Normal,
            log_view: self.log_view,
            head,
            head_hash: self.log.hash_at(head).unwrap_or(0),
            after,
            after_hash,
            base: self.log.base(),
            base_hash: self.log.base_hash().unwrap_or(0),
            headers,
        };
        self.send(from, body, out);
    }

    // ----- Repair -----

    #[allow(clippy::too_many_arguments)]
    fn on_repair_request(
        &mut self,
        now: Nanos,
        from: u16,
        view: u64,
        view_member: bool,
        disk_member: bool,
        first: u64,
        hash: u64,
        out: &mut Vec<Output>,
    ) {
        if view_member {
            self.heard_from_new_primary(now, from, view);
        }
        let base = self.log.base();
        // The asker fetches its batches in order, a window at a time: none
        // it has yet to fetch lies a margin below this one, so the log is
        // kept from there, raised or lowered to it.
        if view_member
            && let Some(before) = first.checked_sub(1)
            && before < self.log.head()
            && let Some(pos) = self.hold_point(before, self.hold_margin())
        {
            self.hold_for(now, from, pos, Ask::Batch, (before, 0));
        }
        if let Some((h, frame)) = self.cache.get(&first)
            && *h == hash
        {
            let frame = Some(frame.clone());
            let body = Body::Repair {
                first,
                hash,
                base,
                frame,
            };
            self.send(from, body, out);
            return;
        }
        let have = self
            .log
            .starting(first)
            .is_some_and(|e| e.intact && e.hash == Some(hash));
        if have && self.can_serve_disk(from, disk_member) {
            self.serving += 1;
            self.account_non_member_read(from, disk_member);
            let pending = Pending::Read {
                first,
                serve: Some((from, hash, !disk_member)),
            };
            self.issue(DiskOp::Read { first }, pending, out);
        } else {
            let body = Body::Repair {
                first,
                hash,
                base,
                frame: None,
            };
            self.send(from, body, out);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn on_repair(
        &mut self,
        now: Nanos,
        from: u16,
        first: u64,
        hash: u64,
        base: u64,
        frame: Option<Bytes>,
        out: &mut Vec<Output>,
    ) {
        if self.disk_stalled {
            return;
        }
        let Some((f_hash, f_kind, f_peer)) =
            self.fetch.get(&first).map(|f| (f.hash, f.kind, f.peer))
        else {
            return;
        };
        // A peer without the batch: the request goes to the next peer when
        // it times out. One that released it holds it in its snapshots, and
        // a damaged batch here that a peer released is released, not lost:
        // the peer's snapshot takes its place (D370). Not while this log
        // would refuse a snapshot at the position the peer released to,
        // where its snapshot most likely starts: it would be dropped once
        // named and asked for again, and each time hold back the peer's
        // release past that position, which is what this log waits for
        // (DX15136).
        let Some(frame) = frame else {
            if let Some(pr) = self.pair_recovery {
                if pr.anchored_written {
                    return;
                }
                if from == pr.peer && f_hash == hash && base < first {
                    self.begin_recovery(now, out);
                    return;
                }
            }
            if base >= first && f_hash == hash && !self.would_refuse(base) {
                // A batch to append that a peer other than the source of the
                // sync released, while that source has answered within the
                // hold timeout: the source keeps its log for this replica,
                // and the request went to the peer only because an answer
                // was late. It goes to the source again at once, and the
                // peer's snapshot is not wanted: it would cost a round the
                // source can spare. Past the hold timeout the source may be
                // gone, or silent toward this replica, and the peer's
                // snapshot is taken as before.
                let source = self.sync.as_ref().and_then(|s| {
                    let recent = s
                        .answered
                        .is_some_and(|at| now < at.saturating_add(self.hold_timeout()));
                    (s.source != from && recent).then_some(s.source)
                });
                if f_kind == Kind::Append
                    && let Some(source) = source
                {
                    if f_peer == from
                        && let Some(f) = self.fetch.get_mut(&first)
                    {
                        f.peer = source;
                        f.at = now;
                        self.send(source, Body::RepairRequest { first, hash }, out);
                    }
                    return;
                }
                let need = match f_kind {
                    Kind::Replace => self.log.starting(first).map(|e| e.last),
                    // The end of a batch that cannot be read is not known:
                    // the peer's snapshot takes its place from the peer's
                    // base.
                    Kind::Append | Kind::Overwrite { .. } => Some(base),
                };
                if let Some(need) = need {
                    self.want_snapshot(now, from, need.min(base));
                }
            } else if base >= first && f_hash == hash {
                self.probe_base_from_repair(now, from, base, out);
            }
            return;
        };
        if f_hash != hash || frame.len() > self.cfg.max_batch_bytes {
            return;
        }
        let kind = f_kind;
        let Ok((h, mark)) = check_replica_batch_mark(&frame) else {
            return;
        };
        let mh = MarkedHeader { header: h, mark };
        if h.first.0 != first || mh.hash() != hash {
            return;
        }
        let inc_body = match mark {
            BatchMark::Plain => None,
            BatchMark::Group => {
                if self.validate_marked_frame(&h, &frame).is_err() {
                    self.counters.marked_refused += 1;
                    self.record_anomaly("on_repair");
                    return;
                }
                None
            }
            BatchMark::Incarnation => match parse_incarnation_batch_body(&frame) {
                Ok((_, _, body)) => Some(body),
                Err(_) => {
                    self.halt_damaged("malformed incarnation batch on repair", out);
                    return;
                }
            },
        };
        if let Some(s) = self.sync.as_mut()
            && s.source == from
        {
            s.answered = Some(now);
        }
        if let Some(pr) = self.pair_recovery.as_mut()
            && pr.peer == from
        {
            pr.last_progress = now;
        }
        match kind {
            Kind::Append => {
                self.fetch.remove(&first);
                if self.wanted(&mh) {
                    self.arrived.insert(first, frame);
                }
            }
            Kind::Replace => {
                let Some(i) = self.log.index_starting(first) else {
                    self.fetch.remove(&first);
                    return;
                };
                let e = self.log.get(i);
                if e.intact || e.hash != Some(hash) || e.last != h.last().0 {
                    self.fetch.remove(&first);
                    return;
                }
                if self.log.is_joined(first)
                    || (mark.is_incarnation() && self.has_unresolved_incarnation_before(first))
                {
                    // Wait until earlier parts of a split run or earlier faulty
                    // incarnation/headerless batches are repaired first.
                    self.fetch.remove(&first);
                    self.repairs.insert(first, (mh, frame));
                    return;
                }
                if self.log.hash_at(first - 1).is_some_and(|p| p != h.parent) {
                    self.fetch.remove(&first);
                    if first.saturating_sub(1) < self.commit_mem {
                        self.record_anomaly("on_repair");
                        return;
                    }
                    let _ = self.cut_after(first - 1, out);
                    return;
                }
                if !self.room() {
                    return;
                }
                if self.anchored && h.view > self.view {
                    if self.ops.len().saturating_add(2) > self.cfg.max_disk_ops() {
                        return;
                    }
                    let prev_view = self.view;
                    self.view = h.view;
                    if !self.write_superblock(out) {
                        self.view = prev_view;
                        return;
                    }
                }
                self.fetch.remove(&first);
                if let Some(body) = inc_body
                    && !self.verify_incarnation_body_at(first, body, out)
                {
                    return;
                }
                self.replace_with_mark(i, h, mark, frame, Some(from), out);
                self.drain_repairs(out);
            }
            Kind::Overwrite { view } => {
                if !self.anchored
                    && first == self.log.head() + 1
                    && self
                        .past
                        .get(&first)
                        .is_some_and(|p| p.found.header.is_none())
                {
                    let last = h.last().0;
                    let next_after = first
                        .checked_add(1)
                        .and_then(|after| self.past.range(after..).next().map(|(&k, _)| k));
                    let exact_place =
                        next_after.is_none_or(|next| last.checked_add(1) == Some(next));
                    let fits = !self.commit_check_failed()
                        && self.log.hash_at(first - 1) == Some(h.parent)
                        && exact_place
                        && !self.writing_over(first)
                        && self.check_header_against_recorded(&mh);
                    if !fits {
                        self.fetch.remove(&first);
                        return;
                    }
                    if !self.room()
                        || self.log.len() >= self.cfg.max_batches
                        || self.log.entries().back().is_some_and(|e| !e.intact)
                        || (mark.is_incarnation() && self.has_unresolved_incarnation_before(first))
                    {
                        return;
                    }
                    self.fetch.remove(&first);
                    debug_assert!(
                        first == last || self.past.range((first + 1)..=last).next().is_none()
                    );
                    self.held = self.held.min(first - 1);
                    let op = DiskOp::Overwrite {
                        first,
                        frame: frame.clone(),
                    };
                    self.issue(
                        op,
                        Pending::OverwritePast {
                            header: h,
                            mark,
                            frame,
                            view,
                            from_peer: from,
                        },
                        out,
                    );
                    return;
                }
                let fits = first > self.commit
                    && self.log.hash_at(first - 1) == Some(h.parent)
                    && self
                        .log
                        .index_starting(first)
                        .is_some_and(|i| self.may_be(i, &h))
                    && !self.writing_over(first);
                if !fits {
                    self.fetch.remove(&first);
                    return;
                }
                if self.log.is_joined(first)
                    || !self.room()
                    || (mark.is_incarnation() && self.has_unresolved_incarnation_before(first))
                {
                    return;
                }
                if self.anchored && h.view > self.view {
                    if self.ops.len().saturating_add(2) > self.cfg.max_disk_ops() {
                        return;
                    }
                    let prev_view = self.view;
                    self.view = h.view;
                    if !self.write_superblock(out) {
                        self.view = prev_view;
                        return;
                    }
                }
                debug_assert!(!self.log.is_joined(first));
                self.fetch.remove(&first);
                self.held = self.held.min(first - 1);
                let op = DiskOp::Overwrite {
                    first,
                    frame: frame.clone(),
                };
                self.issue(
                    op,
                    Pending::Overwrite {
                        header: h,
                        mark,
                        inc_body,
                        frame,
                        view,
                        from_peer: from,
                    },
                    out,
                );
            }
        }
    }

    /// Writes held repair frames of split or cut runs in position order once
    /// the preceding part of each run has been given to the store.
    fn drain_repairs(&mut self, out: &mut Vec<Output>) {
        if self.disk_stalled || self.repairs.is_empty() {
            return;
        }
        let mut from = 0u64;
        while let Some(&first) = self.repairs.range(from..).next().map(|(k, _)| k) {
            let Some(i) = self.log.index_starting(first) else {
                self.repairs.remove(&first);
                continue;
            };
            let mh = self.repairs[&first].0;
            let h = mh.header;
            let e = self.log.get(i);
            if e.intact || e.hash != Some(mh.hash()) || e.last != h.last().0 {
                self.repairs.remove(&first);
                continue;
            }
            if self.log.is_joined(first)
                || (mh.is_incarnation() && self.has_unresolved_incarnation_before(first))
            {
                let Some(next) = first.checked_add(1) else {
                    break;
                };
                from = next;
                continue;
            }
            if self.log.hash_at(first - 1).is_some_and(|p| p != h.parent) {
                self.repairs.remove(&first);
                if first.saturating_sub(1) < self.commit_mem {
                    self.record_anomaly("drain_repairs");
                    continue;
                }
                let _ = self.cut_after(first - 1, out);
                continue;
            }
            if !self.room() {
                return;
            }
            if self.anchored && mh.header.view > self.view {
                if self.ops.len().saturating_add(2) > self.cfg.max_disk_ops() {
                    return;
                }
                let prev_view = self.view;
                self.view = mh.header.view;
                if !self.write_superblock(out) {
                    self.view = prev_view;
                    return;
                }
            }
            if let Some((mh, frame)) = self.repairs.remove(&first) {
                if mh.is_incarnation()
                    && !self.verify_and_record_incarnation(&mh.header, &frame, out)
                {
                    return;
                }
                self.replace_with_mark(i, mh.header, mh.mark, frame, None, out);
            }
        }
    }

    /// Asks peers for faulty batches whose chain hash is known.
    fn request_repairs(&mut self, now: Nanos, out: &mut Vec<Output>) {
        if self.disk_stalled || !self.has_peers() || self.log.faulty().is_empty() {
            return;
        }
        let window = self.cfg.fetch_window;
        let mut busy = self
            .fetch
            .values()
            .filter(|f| f.kind == Kind::Replace)
            .count();
        let held = self.repairs.len();
        let mut new = Vec::new();
        for &first in self.log.faulty() {
            if busy >= window {
                break;
            }
            if self.fetch.contains_key(&first)
                || self.repairs.contains_key(&first)
                || self.writing_over(first)
            {
                continue;
            }
            // Keep buffered joined repairs within `fetch_window` without
            // starving unjoined batches whose write unblocks them.
            if self.log.is_joined(first) && busy + held >= window {
                continue;
            }
            if let Some(hash) = self.log.starting(first).and_then(|e| e.hash) {
                new.push((first, hash));
                busy += 1;
            }
        }
        for (first, hash) in new {
            let Some(peer) = self.pick_peer() else {
                break;
            };
            self.fetch.insert(
                first,
                Fetch {
                    hash,
                    kind: Kind::Replace,
                    peer,
                    at: now,
                },
            );
            self.send(peer, Body::RepairRequest { first, hash }, out);
        }
    }

    /// Sends again, to the next peer, each request that timed out.
    fn retry_fetches(&mut self, now: Nanos, out: &mut Vec<Output>) {
        if !self.has_peers() {
            return;
        }
        let timeout = self.cfg.request_timeout;
        let due: Vec<u64> = self
            .fetch
            .iter()
            .filter(|(_, f)| now >= f.at + timeout)
            .map(|(&k, _)| k)
            .collect();
        let me = self.cfg.replica;
        for first in due {
            let stale = match self.fetch.get(&first) {
                Some(f) if f.kind == Kind::Replace => !self
                    .log
                    .starting(first)
                    .is_some_and(|e| !e.intact && e.hash == Some(f.hash)),
                Some(f) if matches!(f.kind, Kind::Overwrite { .. }) => {
                    let in_log = self
                        .log
                        .starting(first)
                        .is_some_and(|e| !e.intact && e.header.is_none());
                    let in_past = !self.anchored
                        && self
                            .past
                            .get(&first)
                            .is_some_and(|p| p.found.header.is_none());
                    !in_log && !in_past
                }
                Some(_) => false,
                None => continue,
            };
            if stale {
                self.fetch.remove(&first);
                continue;
            }
            let Some(prev) = self.fetch.get(&first).map(|f| f.peer) else {
                continue;
            };
            let Some(p) = self.members.next_peer(prev, me) else {
                continue;
            };
            let Some(f) = self.fetch.get_mut(&first) else {
                continue;
            };
            f.peer = p;
            f.at = now;
            let hash = f.hash;
            self.send(p, Body::RepairRequest { first, hash }, out);
        }
    }

    /// What a probe asks about: the lowest faulty run without headers that
    /// ends at or below the commit point, from the end below it, with its
    /// chain hash, to the first end at or after the run's own whose chain
    /// hash is known, with that one. `None` if there is no such run or
    /// either chain hash is not known.
    fn probe_span(&self) -> Option<(u64, u64, u64, u64)> {
        let first = self.log.first_without_header()?;
        let from = first - 1;
        let from_hash = self.log.hash_at(from)?;
        let i = self.log.index_starting(first)?;
        let (to, to_hash) = self
            .log
            .entries()
            .range(i..)
            .take_while(|e| e.header.is_none() && !e.intact && e.last <= self.commit)
            .find_map(|e| e.hash.map(|h| (e.last, h)))?;
        Some((from, from_hash, to, to_hash))
    }

    fn can_probe(&self) -> bool {
        self.has_peers()
            && (self.status == Status::Normal
                || (self.status == Status::ViewChange
                    && (self.install.as_ref().is_some_and(|i| !i.written)
                        || !self.sb_incarnation_trusted)
                    && self.has_unresolved_incarnation_for_view(self.commit.saturating_add(1))))
    }

    /// While this replica follows no log, as a primary does, or follows one
    /// from above the run, because its source released into it, it learns
    /// from a peer where the batches of its lowest run without headers at
    /// or below its commit point end, which a sync would show it
    /// (DX15134). A request that times out goes to the next peer, and what
    /// was taken of the answers before is dropped, with where the peer said
    /// its log starts (DX15137).
    ///
    /// Where the lowest run cannot be asked about, a peer's answer naming a
    /// base whose snapshot this log would refuse starts a direct probe of
    /// that start instead, proved against the first known chain hash in the
    /// run holding it.
    fn probe_progress(&mut self, now: Nanos, out: &mut Vec<Output>) {
        let active = self.can_probe();
        let lowest = if active { self.probe_span() } else { None };
        let span = lowest.filter(|&(from, ..)| {
            // A sync that is still below the run shows where its batches
            // end, and splits it.
            self.sync.as_ref().is_none_or(|s| s.shown > from)
        });
        let Some((from, from_hash, to, to_hash)) = span else {
            if active
                && lowest.is_none()
                && let Some(p) = self.probe.as_ref()
                && p.base_only
                && now < p.asked.saturating_add(self.cfg.request_timeout)
            {
                let keep = p.rejected
                    || match p.start {
                        Some((at, _, end, end_hash)) => {
                            self.run_end_past(at) == Some((end, end_hash))
                        }
                        None => {
                            p.from.checked_add(1).and_then(|at| self.run_end_past(at))
                                == Some((p.to, p.to_hash))
                        }
                    };
                if keep {
                    return;
                }
            }
            self.probe = None;
            return;
        };
        let me = self.cfg.replica;
        let timeout = self.cfg.request_timeout;
        match self.probe.as_mut() {
            Some(p)
                if !p.base_only
                    && (p.from, p.from_hash, p.to, p.to_hash) == (from, from_hash, to, to_hash) =>
            {
                if now < p.asked + timeout {
                    return;
                }
                let Some(next) = self.members.next_peer(p.peer, me) else {
                    self.probe = None;
                    return;
                };
                p.peer = next;
                p.headers.clear();
                p.start = None;
                p.asked = now;
            }
            _ => {
                let Some(first_peer) = self.members.next_peer(me, me) else {
                    self.probe = None;
                    return;
                };
                self.probe = Some(Probe {
                    peer: first_peer,
                    from,
                    from_hash,
                    to,
                    to_hash,
                    start: None,
                    headers: Vec::new(),
                    asked: now,
                    base_only: false,
                    rejected: false,
                });
            }
        }
        let Some(peer) = self.probe.as_ref().map(|p| p.peer) else {
            return;
        };
        self.send(peer, Body::HeadersRequest { after: from }, out);
    }

    /// Starts a probe directly at a peer's refused log base when the lowest
    /// headerless run has no probeable span.
    fn probe_base_start(
        &mut self,
        now: Nanos,
        from: u16,
        base: u64,
        base_hash: u64,
        out: &mut Vec<Output>,
    ) {
        if !self.can_probe() || self.probe.is_some() || self.probe_span().is_some() {
            return;
        }
        let Some(from_pos) = base.checked_sub(1) else {
            return;
        };
        let Some((to, to_hash)) = self.run_end_past(base) else {
            return;
        };
        self.probe = Some(Probe {
            peer: from,
            from: from_pos,
            from_hash: 0,
            to,
            to_hash,
            start: Some((base, base_hash, to, to_hash)),
            headers: Vec::new(),
            asked: now,
            base_only: true,
            rejected: false,
        });
        self.send(from, Body::HeadersRequest { after: base }, out);
    }

    /// Asks a peer that answered a repair request with a refused log base
    /// for headers just below that base so its reported base hash can be
    /// proved without relying on a probeable lowest run.
    fn probe_base_from_repair(&mut self, now: Nanos, from: u16, base: u64, out: &mut Vec<Output>) {
        if !self.can_probe() || self.probe.is_some() || self.probe_span().is_some() {
            return;
        }
        let Some(from_pos) = base.checked_sub(1) else {
            return;
        };
        let Some((to, to_hash)) = self.run_end_past(base) else {
            return;
        };
        self.probe = Some(Probe {
            peer: from,
            from: from_pos,
            from_hash: 0,
            to,
            to_hash,
            start: None,
            headers: Vec::new(),
            asked: now,
            base_only: true,
            rejected: false,
        });
        self.send(from, Body::HeadersRequest { after: from_pos }, out);
    }

    /// A peer's answer to a probe that says its log starts after the
    /// position asked from, because it released past it. Where its log
    /// starts inside the run, or inside a higher run whose snapshot there
    /// this log would refuse, a batch ends there; that is taken only if the
    /// peer's headers from there link its chain hash there to the one known
    /// at the first end after it in that run, so they are asked for, and
    /// the probe goes on from there with this peer (DX15137).
    fn on_probe_start(
        &mut self,
        now: Nanos,
        from: u16,
        base: u64,
        base_hash: u64,
        out: &mut Vec<Output>,
    ) {
        let Some(p) = self.probe.as_ref() else {
            return;
        };
        if from != p.peer || base <= p.from {
            return;
        }
        let Some((to, to_hash)) = self.run_end_past(base) else {
            return;
        };
        let Some(p) = self.probe.as_mut() else {
            return;
        };
        p.start = Some((base, base_hash, to, to_hash));
        p.headers.clear();
        p.asked = now;
        self.send(from, Body::HeadersRequest { after: base }, out);
    }

    /// Where `at` lies inside a faulty run without headers at or below the
    /// commit point, and no batch of it ends at `at` with a known chain
    /// hash: the first end at or after `at` in that run whose chain hash is
    /// known, and that chain hash. `None` otherwise.
    fn run_end_past(&self, at: u64) -> Option<(u64, u64)> {
        let i = self.log.index_holding(at)?;
        let e = self.log.get(i);
        if e.header.is_some() || e.intact || (e.last == at && e.hash.is_some()) {
            return None;
        }
        self.log
            .entries()
            .range(i..)
            .take_while(|e| e.header.is_none() && !e.intact && e.last <= self.commit)
            .find_map(|e| e.hash.map(|h| (e.last, h)))
    }

    /// A peer's answer to a probe. Headers that follow on from what was
    /// taken so far are taken; once one ends at the probe's end with the
    /// chain hash known there, all are used. Headers that reach or pass
    /// that end otherwise are dropped with all taken before them, and the
    /// next peer is asked once the request times out (DX15134).
    fn on_probe_headers(
        &mut self,
        now: Nanos,
        from: u16,
        after: u64,
        after_hash: u64,
        headers: Vec<MarkedHeader>,
        out: &mut Vec<Output>,
    ) {
        let Some(p) = self.probe.as_mut() else {
            return;
        };
        let (mut shown, mut shown_hash) = p.shown();
        if from != p.peer || after != shown || after_hash != shown_hash {
            return;
        }
        let (to, to_hash) = p.end();
        let taken = p.headers.len();
        for mh in headers {
            if mh.is_control() && mh.header.count != 1 {
                break;
            }
            let h = mh.header;
            if h.first.0 != shown + 1 || h.parent != shown_hash {
                break;
            }
            shown = h.last().0;
            shown_hash = mh.hash();
            p.headers.push(mh);
            if shown >= to {
                break;
            }
        }
        if shown >= to {
            if shown == to && shown_hash == to_hash {
                let proved = std::mem::take(&mut p.headers);
                let start = p.start;
                self.probe = None;
                self.counters.probed += 1;
                if let Some((at, hash, ..)) = start {
                    self.cut_at(at, hash);
                }
                self.take_run_headers(proved);
            } else {
                p.headers.clear();
                p.start = None;
                if p.base_only {
                    p.rejected = true;
                }
            }
            return;
        }
        if p.headers.len() > taken {
            // More follows: it is asked for at once.
            p.asked = now;
            let peer = p.peer;
            self.send(peer, Body::HeadersRequest { after: shown }, out);
        }
    }

    /// Records where a peer's log starts inside a run, which a probe proved
    /// to be where a batch ends, with chain hash `hash`: the faulty batch
    /// without a header that holds it is cut there, and the part up to it
    /// learns that chain hash (DX15137).
    fn cut_at(&mut self, at: u64, hash: u64) {
        let Some(i) = self.log.index_holding(at) else {
            return;
        };
        let e = self.log.get(i);
        if e.header.is_some() || e.intact {
            // Learned or written again since it was asked about.
            return;
        }
        let first = e.first;
        if e.last > at {
            self.log.cut(i, at);
            if self
                .fetch
                .get(&first)
                .is_some_and(|f| f.kind == Kind::Replace)
            {
                // Asked for with the chain hash of the whole.
                self.fetch.remove(&first);
            }
            self.repairs.remove(&first);
            self.counters.splits += 1;
        } else if e.hash.is_some_and(|x| x != hash) {
            self.record_anomaly("cut_at");
            return;
        }
        self.log.learn(i, hash, None);
    }

    /// Uses the headers a probe proved, which start where the run does and
    /// follow each other: a batch held without a header in which one ends
    /// is split there, and one that ends where it ends learns it, as a sync
    /// does (DX15122, DX15134).
    fn take_run_headers(&mut self, headers: Vec<MarkedHeader>) {
        for mh in headers {
            let h = mh.header;
            let mark = mh.mark;
            let hash = mh.hash();
            let first = h.first.0;
            let Some(i) = self.log.index_starting(first) else {
                return;
            };
            let e = self.log.get(i);
            if e.header.is_some() || e.intact {
                // Learned or written again since it was asked about.
                continue;
            }
            let last = h.last().0;
            if last < e.last {
                self.log.split_mark(i, h, mark);
                if self
                    .fetch
                    .get(&first)
                    .is_some_and(|f| f.kind == Kind::Replace)
                {
                    // Asked for as one batch, which no peer has.
                    self.fetch.remove(&first);
                }
                self.repairs.remove(&first);
                self.counters.splits += 1;
            } else if last == e.last && e.hash.is_none_or(|x| x == hash) {
                self.log.learn(i, hash, Some(h));
                self.log.set_mark(i, mark);
            } else {
                self.record_anomaly("take_run_headers");
                return;
            }
        }
    }

    /// Reads back the next batch of the log, to find damage while running
    /// (D319).
    fn scrub(&mut self, now: Nanos, out: &mut Vec<Output>) {
        if self.disk_stalled
            || self.member_role == MemberRole::Retired
            || self
                .adopting
                .as_ref()
                .is_some_and(|a| a.new_role == MemberRole::Retired)
            || self.cfg.scrub_interval == 0
            || now < self.next_scrub
            || self.log.len() == 0
            || !self.room()
        {
            return;
        }
        self.next_scrub = now + self.cfg.scrub_interval;
        let mut i = self.log.index_after(self.scrub_after);
        if i >= self.log.len() {
            i = 0;
            self.counters.scrub_passes += 1;
        }
        let e = self.log.get(i);
        self.scrub_after = e.last;
        if e.intact && e.hash.is_some() {
            let first = e.first;
            let pending = Pending::Read { first, serve: None };
            self.issue(DiskOp::Read { first }, pending, out);
        }
    }

    fn read_done(
        &mut self,
        seq: u64,
        first: u64,
        serve: Option<(u16, u64, bool)>,
        bytes: Option<Bytes>,
        out: &mut Vec<Output>,
    ) {
        if serve.is_none() && self.checking == Some(first) {
            self.checking = None;
        }
        let found = bytes.and_then(|b| {
            check_replica_batch_mark(&b)
                .ok()
                .map(|(h, mark)| (MarkedHeader { header: h, mark }, b))
        });
        if let Some(i) = self.log.index_starting(first) {
            let e = self.log.get(i);
            if e.written < seq && e.intact {
                let good = found.as_ref().is_some_and(|(mh, b)| {
                    e.hash == Some(mh.hash())
                        && e.last == mh.header.last().0
                        && e.mark == mh.mark
                        && (!mh.is_incarnation() || parse_incarnation_batch_body(b).is_ok())
                });
                if !good {
                    let (first_lsn, last_lsn) = (e.first, e.last);
                    self.log.mark_faulty(i);
                    self.held = self.held.min(first - 1);
                    self.counters.found_faulty += 1;
                    self.push_event(ReplicaEvent::BatchDamaged {
                        first_lsn,
                        last_lsn,
                        reason: "readback_mismatch",
                    });
                }
            }
        }
        if let Some((to, hash, non_member)) = serve {
            self.serving -= 1;
            self.release_non_member_read(to, non_member);
            let frame = found
                .filter(|(mh, _)| mh.header.first.0 == first && mh.hash() == hash)
                .map(|(_, b)| b);
            let body = Body::Repair {
                first,
                hash,
                base: self.log.base(),
                frame,
            };
            self.send(to, body, out);
        }
    }

    // ----- Releasing the log and snapshot transfer -----

    /// Forgets what it was fetching, holding or keeping for batches at or
    /// below the base.
    fn forget_released(&mut self) {
        let base = self.log.base();
        self.past.retain(|&first, _| first > base);
        self.fetch.retain(|&first, _| first > base);
        self.arrived.retain(|&first, _| first > base);
        self.repairs.retain(|&first, _| first > base);
        self.early.retain(|&first, _| first > base);
        self.learner_named_marks.retain(|&first, _| first > base);
        self.prune_queued_at();
        self.scrub_after = self.scrub_after.max(base);
        if self.checking.is_some_and(|first| first <= base) {
            self.checking = None;
        }
    }

    /// The last position at or before `lsn` where a batch of this log ends,
    /// and its chain hash, if it is committed and its chain hash known.
    fn boundary_before(&self, lsn: u64) -> Option<(u64, u64)> {
        let at = if lsn <= self.log.base() {
            (lsn == self.log.base()).then_some(lsn)?
        } else {
            let e = self.log.get(self.log.index_holding(lsn)?);
            if e.last == lsn { lsn } else { e.first - 1 }
        };
        if at > self.commit {
            return None;
        }
        Some((at, self.log.hash_at(at)?))
    }

    /// Starts receiving a snapshot from `source`, whose log no longer holds
    /// what this one needs, up to `need` at least (D367). A primary takes
    /// none past its commit point: its log there is its view's, which a
    /// peer's snapshot from a later view would change under writes it has
    /// not yet answered (D377). Nor does any replica take one it would
    /// refuse once installed (DX15130).
    fn want_snapshot(&mut self, now: Nanos, source: u16, need: u64) {
        if need <= self.log.base()
            || !self.has_peers()
            || source == self.cfg.replica
            || (self.is_primary() && need > self.commit)
            || self.would_refuse(need)
        {
            return;
        }
        if let Some(t) = self.transfer.as_mut() {
            if t.local_repair {
                if !t.installing && t.id.is_none_or(|id| id.base < need) {
                    // Replace an unstarted or lower-base local snapshot repair
                    // with a higher-base transfer from the peer whose log moved
                    // past ours, even when the source peer is the same.
                } else if t.installing && t.id.is_some_and(|id| id.base <= self.log.base()) {
                    // Preserve `local_repair` while a same-base install is
                    // syncing so its completion clears `snapshot_needed` and
                    // emits `Output::Installed`; the next message starts the
                    // higher-base transfer once `self.transfer` clears.
                    return;
                } else {
                    t.need = t.need.max(need);
                    t.local_repair = false;
                    return;
                }
            } else {
                t.need = t.need.max(need);
                return;
            }
        }
        let prev = self.transfer.replace(Transfer {
            source,
            need,
            id: None,
            written: 0,
            ahead: BTreeMap::new(),
            asked: None,
            idle: 0,
            installing: false,
            wait_until: now,
            notice: None,
            local_repair: false,
            pending_write: None,
            pending_install: None,
            skipped_held: false,
            hint_start: None,
        });
        self.emit_cancel_for_dropped_transfer(prev);
    }

    /// Rotates to the next voting peer after a failed local snapshot repair
    /// attempt and backs off for one `request_timeout`.
    fn note_snap_repair_retry(&mut self, now: Nanos) {
        self.snap_repair_peer = self.snap_repair_peer.wrapping_add(1);
        self.snap_repair_wait_until = now.saturating_add(self.cfg.request_timeout);
    }

    /// Starts a peer snapshot transfer to replace damaged or missing local
    /// snapshots covering `max(self.log.base(), self.snapshot_needed_at)`
    /// (D376, erasure convergence).
    fn start_local_snapshot_repair(&mut self, now: Nanos) {
        let need = self.log.base().max(self.snapshot_needed_at.0);
        if need == 0
            || !self.has_peers()
            || self.transfer.is_some()
            || self.member_role == MemberRole::Retired
            || self.status == Status::Stopped
            || self.status == Status::Crossing
            || self.adopting.is_some()
            || self.idle
        {
            return;
        }
        let n = self.members.len();
        let peer_count = if self.me_pos.is_some() { n - 1 } else { n };
        if peer_count == 0 {
            return;
        }
        let target_idx = self.snap_repair_peer % peer_count;
        let base_pos = self.me_pos.map_or(0, |p| (p + 1) % n);
        let mut seen = 0usize;
        let mut source = None;
        for step in 0..n {
            let candidate = self.members.node(base_pos.wrapping_add(step) % n);
            if candidate == self.cfg.replica {
                continue;
            }
            if seen == target_idx {
                source = Some(candidate);
                break;
            }
            seen += 1;
        }
        let Some(source) = source else {
            return;
        };
        self.transfer = Some(Transfer {
            source,
            need,
            id: None,
            written: 0,
            ahead: BTreeMap::new(),
            asked: None,
            idle: 0,
            installing: false,
            wait_until: now,
            notice: None,
            local_repair: true,
            pending_write: None,
            pending_install: None,
            skipped_held: false,
            hint_start: None,
        });
    }

    /// Moves the transfer on: writes the chunks that follow what was
    /// written, installs the snapshot once it is whole, and asks for the
    /// next window, or again when an answer is late.
    fn transfer_progress(&mut self, now: Nanos, out: &mut Vec<Output>) {
        if self.disk_stalled {
            return;
        }
        let base = self.log.base();
        let chunk = self.cfg.snapshot_chunk as u64;
        let window = self.cfg.snapshot_window as u64;
        let timeout = self.cfg.request_timeout;
        let room = self.room();
        let limit = self.is_primary().then_some(self.commit);
        let refused = self
            .transfer
            .as_ref()
            .and_then(|t| t.id.map(|id| (id, t.local_repair)))
            .is_some_and(|(id, local_repair)| {
                (!local_repair || id.base > base) && self.would_refuse(id.base)
            });
        let streaming = self.streaming_snapshots;
        let resumed_hint = self.resumed_transfer_hint;
        let mut consumed_hint = false;
        let Some(t) = self.transfer.as_mut() else {
            return;
        };
        if t.installing {
            // The store syncs and checks the whole file. Meanwhile the
            // source is asked at the snapshot's length each request
            // timeout, for which it reads nothing: the peer is heard, and
            // the source keeps its log after the base until a hold timeout
            // after the first such request, when the hold gives way,
            // counted, rather than ending unseen as for a silent peer. Only
            // bytes not asked for before keep a hold longer. Its answers,
            // if any, are not taken while the install runs.
            if let Some(id) = t.id
                && t.asked.is_none_or(|(_, at)| now >= at + timeout)
            {
                t.asked = Some((id.total, now));
                let to = t.source;
                let body = Body::SnapRequest {
                    snap_lsn: id.lsn,
                    offset: id.total,
                };
                self.send(to, body, out);
            }
            return;
        }
        let local_need = base.max(self.snapshot_needed_at.0);
        if (!t.local_repair && t.need <= base)
            || (t.local_repair && (!self.snapshot_needed || local_need == 0))
        {
            // Released or installed since: no longer needed.
            self.drop_transfer();
            return;
        }
        if let (Some(limit), Some(id)) = (limit, t.id)
            && id.lsn > limit
        {
            // Begun as a backup by a replica that leads now: a primary takes
            // no snapshot past its commit point (D377).
            let local_repair = t.local_repair;
            self.counters.transfers_restarted += 1;
            self.drop_transfer();
            if local_repair {
                self.note_snap_repair_retry(now);
            }
            return;
        }
        if refused {
            // Since it was named, the commit point passed its base, which no
            // batch of this log ends at with a known chain hash: it would be
            // refused once installed (DX15136).
            let local_repair = t.local_repair;
            self.counters.transfers_restarted += 1;
            self.drop_transfer();
            if local_repair {
                self.note_snap_repair_retry(now);
            }
            return;
        }
        let mut writes = Vec::new();
        let mut stream_write: Option<(SnapId, u64, Bytes)> = None;
        if streaming {
            if t.pending_write.is_none()
                && let Some(id) = t.id
                && let Some(bytes) = t.ahead.remove(&t.written)
            {
                let offset = t.written;
                t.idle = 0;
                stream_write = Some((id, offset, bytes));
            }
        } else if room {
            let max_ops = self.cfg.max_disk_ops();
            while self.ops.len().saturating_add(writes.len()) < max_ops
                && let Some(bytes) = t.ahead.remove(&t.written)
            {
                let offset = t.written;
                t.written += bytes.len() as u64;
                t.idle = 0;
                writes.push(DiskOp::SnapWrite { offset, bytes });
            }
        }
        let install = if streaming {
            None
        } else {
            t.id.filter(|id| t.written == id.total && id.total > 0)
        };
        if install.is_some() {
            t.installing = true;
        }
        let mut ask = None;
        let write_busy = streaming && (t.pending_write.is_some() || stream_write.is_some());
        if install.is_none() && !write_busy {
            if let Some((_, at)) = t.asked
                && now >= at + timeout
            {
                t.asked = None;
                t.idle += 1;
            }
            let ask_window = if streaming && self.member_role != MemberRole::Member {
                1
            } else {
                window
            };
            let window_done = t
                .asked
                .is_some_and(|(from, _)| t.written >= from + ask_window * chunk);
            if (t.asked.is_none() || window_done) && now >= t.wait_until && t.idle < TRANSFER_TRIES
            {
                let (snap_lsn, ask_off) = if let Some(id) = t.id {
                    (id.lsn, t.written)
                } else if streaming
                    && let Some((hint_lsn, hint_off)) = resumed_hint
                    && hint_lsn >= base.max(t.need)
                    && limit.is_none_or(|c| hint_lsn <= c)
                {
                    consumed_hint = true;
                    t.hint_start = Some((hint_lsn, hint_off));
                    (hint_lsn, hint_off)
                } else {
                    (0, t.written)
                };
                t.asked = Some((ask_off, now));
                ask = Some((t.source, snap_lsn, ask_off));
            }
        }
        let give_up = install.is_none() && !write_busy && ask.is_none() && t.idle >= TRANSFER_TRIES;
        if consumed_hint {
            self.resumed_transfer_hint = None;
        }
        if let Some((id, offset, bytes)) = stream_write {
            let expected_end = offset.saturating_add(bytes.len() as u64);
            let req_id = self.alloc_snap_req_id();
            if let Some(t) = self.transfer.as_mut() {
                t.pending_write = Some((req_id, expected_end));
            }
            self.snap_ops.push(SnapOp::Write {
                req_id,
                id,
                offset,
                bytes,
            });
        }
        for op in writes {
            self.issue(op, Pending::SnapWrite, out);
        }
        if let Some(id) = install {
            let op = DiskOp::SnapInstall {
                lsn: id.lsn,
                len: id.total,
            };
            self.issue(op, Pending::SnapInstall(id), out);
        }
        if let Some((to, snap_lsn, offset)) = ask {
            self.send(to, Body::SnapRequest { snap_lsn, offset }, out);
        }
        if give_up {
            // Its sender stopped answering: leave staging state on disk so the
            // next peer can resume from already-verified bytes and runs.
            let local_repair = self.transfer.as_ref().is_some_and(|t| t.local_repair);
            self.counters.transfers_restarted += 1;
            self.transfer = None;
            if local_repair {
                self.note_snap_repair_retry(now);
            }
        }
    }

    /// Takes a chunk of the snapshot being received.
    fn on_install_snap(
        &mut self,
        now: Nanos,
        from: u16,
        id: SnapId,
        offset: u64,
        crc: u32,
        chunk: Bytes,
    ) {
        let base = self.log.base();
        let base_hash = self.log.base_hash();
        let chunk_bytes = self.cfg.snapshot_chunk as u64;
        let window = self.cfg.snapshot_window;
        let limit = self.is_primary().then_some(self.commit);
        let refused = self.would_refuse(id.base);
        let Some(t) = self.transfer.as_mut() else {
            return;
        };
        if from != t.source || t.installing {
            return;
        }
        if id.total == 0 {
            if t.local_repair {
                self.counters.transfers_restarted += 1;
                self.transfer = None;
                self.note_snap_repair_retry(now);
                return;
            }
            // The source has no such snapshot, or no longer has it. When we
            // asked for its newest snapshot (`t.id.is_none()`), rotate to the
            // next peer rather than staying pinned to a peer that cannot serve
            // one; when a specific in-flight snapshot vanished, ask the same
            // peer once for its newest snapshot.
            if let Some(cur) = t.id {
                if id.lsn == 0 || cur.lsn == id.lsn {
                    let exempt_wait = self.streaming_snapshots && t.skipped_held;
                    self.counters.transfers_restarted += 1;
                    t.id = None;
                    t.written = 0;
                    t.ahead.clear();
                    t.asked = None;
                    t.pending_write = None;
                    t.pending_install = None;
                    t.skipped_held = false;
                    t.hint_start = None;
                    t.wait_until = if exempt_wait {
                        now
                    } else {
                        now + self.cfg.request_timeout
                    };
                }
            } else {
                let members = t
                    .notice
                    .as_ref()
                    .map_or(&self.members, |(rec, _)| &rec.members);
                let n = members.len();
                let start = members.position_of_node(t.source).unwrap_or(0);
                let mut next_source = t.source;
                for step in 1..=n {
                    let candidate = members.node((start + step) % n);
                    if candidate != self.cfg.replica {
                        next_source = candidate;
                        break;
                    }
                }
                self.counters.transfers_restarted += 1;
                t.source = next_source;
                t.written = 0;
                t.ahead.clear();
                t.asked = None;
                t.pending_write = None;
                t.pending_install = None;
                t.hint_start = None;
                t.wait_until = now + self.cfg.request_timeout;
            }
            return;
        }
        match t.id {
            None => {
                let unacceptable = if t.local_repair {
                    let required_lsn = base.max(t.need);
                    id.lsn < required_lsn
                        || id.base < base
                        || (id.base == base && base_hash != Some(id.base_hash))
                        || limit.is_some_and(|c| id.lsn > c)
                        || (id.base > base && refused)
                } else {
                    id.base < t.need
                        || id.base <= base
                        || limit.is_some_and(|c| id.lsn > c)
                        || refused
                };
                if unacceptable {
                    // It would not bring this log far enough, or a primary's
                    // past its commit point (D377), or it would be refused
                    // once installed: the source's base lies past what was
                    // asked for, where no batch of this log ends with a known
                    // chain hash, and committed batches of this log go on
                    // past it (DX15136).
                    let local_repair = t.local_repair;
                    self.counters.transfers_restarted += 1;
                    self.drop_transfer();
                    if local_repair {
                        self.note_snap_repair_retry(now);
                    }
                    return;
                }
                t.id = Some(id);
                if let Some((hint_lsn, hint_off)) = t.hint_start.take()
                    && hint_lsn == id.lsn
                    && hint_off < id.total
                    && offset >= hint_off
                {
                    t.written = hint_off;
                    t.skipped_held = hint_off > 0;
                } else {
                    t.written = 0;
                }
                t.ahead.clear();
            }
            Some(cur) if cur != id => return,
            Some(_) => {}
        }
        let end = t
            .written
            .saturating_add((window as u64).saturating_mul(chunk_bytes));
        if crc32c(&chunk) != crc
            || chunk.is_empty()
            || chunk.len() as u64 > chunk_bytes
            || offset < t.written
            || offset >= end
            || (t.ahead.len() >= window && !t.ahead.contains_key(&offset))
        {
            self.counters.chunks_dropped += 1;
            return;
        }
        t.ahead.insert(offset, chunk);
        if let Some(s) = self.sync.as_mut()
            && s.source == from
        {
            s.answered = Some(now);
        }
        if self.install.is_some() {
            // A new primary taking the chosen log through a snapshot is at
            // work on the view.
            self.wait_on(now);
        }
        if let Some(pr) = self.pair_recovery.as_mut()
            && pr.peer == from
        {
            pr.last_progress = now;
        }
    }

    /// Answers a peer that asks for a snapshot: the chunks of a window,
    /// read from the store.
    #[allow(clippy::too_many_arguments)]
    fn on_snap_request(
        &mut self,
        now: Nanos,
        from: u16,
        view: u64,
        view_member: bool,
        disk_member: bool,
        snap_lsn: u64,
        offset: u64,
        out: &mut Vec<Output>,
    ) {
        if view_member {
            self.heard_from_new_primary(now, from, view);
        }
        if self.snapshot_needed {
            self.send(from, Self::no_snapshot(snap_lsn), out);
            return;
        }
        let lsn = if snap_lsn == 0 {
            self.snapshot
        } else {
            snap_lsn
        };
        let named = if lsn == 0 {
            None
        } else {
            self.boundary_before(lsn)
        };
        let Some((base, _)) = named else {
            self.send(from, Self::no_snapshot(snap_lsn), out);
            return;
        };
        // Once it has the snapshot, the asker fetches what follows its base
        // from here.
        if view_member && let Some(pos) = self.hold_point(base, 0) {
            self.hold_for(now, from, pos, Ask::Snapshot, (lsn, offset));
        }
        // A request at the snapshot's length, as the peer sends while it
        // installs it, asks for nothing to be read.
        if disk_member
            && let Some(pos) = self.members.position_of_node(from)
            && self
                .snap_sent
                .get(pos)
                .is_some_and(|s| s.is_some_and(|(at, total)| at == lsn && offset >= total))
        {
            return;
        }
        let chunk = self.cfg.snapshot_chunk as u64;
        for k in 0..self.cfg.snapshot_window as u64 {
            let Some(at) = k
                .checked_mul(chunk)
                .and_then(|step| offset.checked_add(step))
            else {
                break;
            };
            if !self.can_serve_snap_read(from, disk_member) {
                break;
            }
            self.serving += 1;
            self.account_non_member_read(from, disk_member);
            if self.streaming_snapshots {
                let req_id = self.alloc_snap_req_id();
                self.snap_reads.insert(
                    req_id,
                    PendingSnapRead {
                        to: from,
                        lsn,
                        offset: at,
                        non_member: !disk_member,
                    },
                );
                self.snap_ops.push(SnapOp::Read {
                    req_id,
                    to: from,
                    lsn,
                    offset: at,
                    len: self.cfg.snapshot_chunk,
                    non_member: !disk_member,
                });
            } else {
                let op = DiskOp::SnapRead {
                    lsn,
                    offset: at,
                    len: self.cfg.snapshot_chunk,
                };
                let pending = Pending::SnapRead {
                    to: from,
                    lsn,
                    offset: at,
                    non_member: !disk_member,
                };
                self.issue(op, pending, out);
            }
        }
    }

    /// The answer to a request for snapshot `lsn`, 0 for the newest, that
    /// this replica does not have.
    fn no_snapshot(lsn: u64) -> Body {
        Body::InstallSnap {
            snap_lsn: lsn,
            total_len: 0,
            base: 0,
            base_hash: 0,
            offset: 0,
            crc: 0,
            chunk: Bytes::new(),
        }
    }

    /// Sends a chunk of a snapshot the store read for a peer.
    #[allow(clippy::too_many_arguments)]
    fn chunk_read(
        &mut self,
        to: u16,
        lsn: u64,
        offset: u64,
        non_member: bool,
        total: u64,
        bytes: Bytes,
        out: &mut Vec<Output>,
    ) {
        self.serving -= 1;
        self.release_non_member_read(to, non_member);
        if !non_member
            && total > 0
            && let Some(pos) = self.members.position_of_node(to)
            && let Some(sent) = self.snap_sent.get_mut(pos)
            && sent.is_none_or(|(at, _)| lsn >= at)
        {
            *sent = Some((lsn, total));
        }
        if total == 0 {
            // Do not clear `self.snapshot`: a read I/O failure on a snapshot
            // file may be transient, and replaced or damaged snapshots are
            // updated by `snapshot_saved`, `reset_snapshot`, or
            // `need_snapshot`.
            self.send(to, Self::no_snapshot(lsn), out);
            return;
        }
        if bytes.is_empty() {
            // Past the end of the file.
            return;
        }
        let Some((base, base_hash)) = self.boundary_before(lsn) else {
            self.send(to, Self::no_snapshot(lsn), out);
            return;
        };
        self.counters.chunks_sent += 1;
        let body = Body::InstallSnap {
            snap_lsn: lsn,
            total_len: total,
            base,
            base_hash,
            offset,
            crc: crc32c(&bytes),
            chunk: bytes,
        };
        self.send(to, body, out);
    }

    /// The batch of this log without a header that holds position `base`
    /// and goes on past it, where `base` is not released and the commit
    /// point is at or below it, as a snapshot taken at `base` is installed.
    /// It may be one batch across `base`, which would differ from the
    /// committed log, where a batch ends at `base`; or several that the
    /// store reports as one, a batch of which ends there; or one whose end
    /// the store took from the next name it found, where a failed sync of
    /// the directory left the name of the batch after `base` in doubt and
    /// the disk forgot it. Nothing tells which.
    fn across(&self, base: u64) -> Option<usize> {
        if base <= self.log.base() || self.commit > base {
            return None;
        }
        let i = self.log.index_holding(base)?;
        let e = self.log.get(i);
        (e.header.is_none() && !e.intact && e.last > base).then_some(i)
    }

    /// Where a snapshot taken at `base`, whose chain hash there is `hash`,
    /// is installed over batches after `base` that do not follow `hash` in
    /// this log, keeps those batches unless they are shown to differ from
    /// the committed log (D316). What lies at and below `base`
    /// goes with the install, so the chain hash this log holds there shows
    /// nothing; only the batch after `base` does, by a header that names a
    /// parent other than `hash`. A batch after `base` that has no header is
    /// not known to differ, and stays. Where `base` lies inside a batch, a
    /// batch that has its header holds positions on both sides of a
    /// committed batch's end, and differs. One without a header is not
    /// known to (`across`): it is cut at `base`, and the part after `base`
    /// stays. The batch that ends at `base` takes `hash`. A batch kept
    /// without a header stays faulty, and is judged as it is when a replica
    /// starts beside it: it is not acknowledged, committed, read, served or
    /// offered to a view change until a catch-up or a repair shows what it
    /// is. Returns whether the batches are kept.
    fn keep_after(&mut self, base: u64, hash: u64) -> bool {
        if base <= self.log.base()
            || base >= self.log.head()
            || self.commit.max(self.commit_mem) > base
        {
            return false;
        }
        if let Some(i) = self.across(base) {
            self.log.cut(i, base);
            self.log.learn(i, hash, None);
            return true;
        }
        let Some(i) = self.log.index_holding(base) else {
            return false;
        };
        if self.log.get(i).last != base {
            return false;
        }
        if let Some(h) = self.log.entries().get(i + 1).and_then(|n| n.header)
            && h.parent != hash
        {
            return false;
        }
        self.log.learn(i, hash, None);
        true
    }

    /// The store installed a snapshot received from a peer: the log now
    /// starts after the base the peer named, keeping what follows it, if
    /// anything does and nothing shows it to differ; everything up to there
    /// is committed (D368).
    fn installed(&mut self, now: Nanos, id: SnapId, out: &mut Vec<Output>) {
        if self.transfer.as_ref().is_some_and(|t| t.id != Some(id)) {
            return;
        }
        if self.member_role == MemberRole::Retired || self.adopting.is_some() {
            self.drop_transfer();
            return;
        }
        let (notice, local_repair) = match self.transfer.take() {
            Some(t) => (t.notice, t.local_repair),
            None => (None, false),
        };
        if let Some((rec, raw)) = notice
            && rec.epoch > self.record.epoch
        {
            self.install_cross_epoch(now, id, rec, raw, out);
            return;
        }
        if self.status == Status::Crossing
            || self.pair_recovery.is_some_and(|pr| pr.anchored_written)
        {
            return;
        }
        if id.base <= self.log.base() {
            if local_repair {
                let required_lsn = self.log.base().max(self.snapshot_needed_at.0);
                if id.base == self.log.base()
                    && id.lsn >= required_lsn
                    && self.log.base_hash() == Some(id.base_hash)
                {
                    self.snapshot = self.snapshot.max(id.lsn);
                    self.snapshot_needed = false;
                    self.snapshot_needed_at = Lsn::ZERO;
                    self.counters.installed += 1;
                    out.push(Output::Installed { lsn: Lsn(id.lsn) });
                } else if self.snapshot_needed {
                    self.note_snap_repair_retry(now);
                }
            } else {
                self.snapshot = self.snapshot.max(id.lsn);
            }
            // Released this far since: the log needs nothing of it, and
            // the standby is already past it.
            return;
        }
        let head = self.log.head();
        let follows = id.base <= head && self.log.hash_at(id.base) == Some(id.base_hash);
        let prev_at_base = self.incarnation_at(id.base);
        let prev_head = self.log_incarnation();
        let (known_diff, known_same) = self.snapshot_crosses_incarnation(id.base);
        let missed_start_view_mem = !known_same
            && self.followed_view_incarnation.is_none()
            && (self.cfg.memory_acks.is_on() || self.sb_durable.exposed);
        let allow_cross_inc = known_diff || missed_start_view_mem;
        if !follows
            && head > id.base
            && (self.commit > id.base || (self.commit_mem > id.base && !allow_cross_inc))
        {
            // A committed batch (or memory-committed batch in the same
            // incarnation) after the base whose chain does not reach it: the
            // logs differ at a committed position.
            self.record_anomaly("installed");
            return;
        }
        if !follows && self.commit_mem > id.base && allow_cross_inc {
            self.lower_memory_floor_for_incarnation(id.base);
        }
        // On an unanchored replica an install cuts nothing on disk: entries
        // starting past `id.base` move to `self.past` to be judged against the
        // followed log's headers (unless the log already follows `id.base_hash`
        // at `id.base`).
        let kept = if !self.anchored {
            if !follows {
                let moved: Vec<(u64, PastEntry)> = self
                    .log
                    .entries()
                    .iter()
                    .filter(|e| e.first > id.base && !self.log.is_joined(e.first))
                    .map(|e| {
                        (
                            e.first,
                            PastEntry {
                                found: Found {
                                    first: e.first,
                                    header: e.header,
                                    intact: e.intact,
                                    marked: e.mark.is_group(),
                                },
                                mark: e.mark,
                                inc_body: self.log_incarnations.get(&e.first).copied(),
                                written: e.written,
                            },
                        )
                    })
                    .collect();
                for (first, entry) in moved {
                    self.past.insert(first, entry);
                }
            }
            true
        } else {
            !follows && self.keep_after(id.base, id.base_hash)
        };
        let gone = self.log.rebase(id.base, id.base_hash);
        if follows {
            self.release_incarnations(id.base);
        } else {
            self.sb_incarnation_trusted = false;
            if self.anchored && kept {
                self.log_incarnations = self
                    .log_incarnations
                    .split_off(&(id.base.saturating_add(1)));
                self.incarnations_taken_since_log_view
                    .retain(|&p| p > id.base);
            } else {
                self.log_incarnations.clear();
                self.incarnations_taken_since_log_view.clear();
            }
            if known_diff {
                self.incarnations_taken_since_log_view.insert(id.base);
                self.pending_install_inc_check = None;
            } else {
                self.pending_install_inc_check = Some((id.base, prev_at_base, prev_head));
            }
            self.refresh_base_incarnation_from_noted();
        }
        if !follows {
            self.held = self.held.min(id.base);
            if self.anchored && kept {
                self.pending_fences = self.pending_fences.split_off(&(id.base.saturating_add(1)));
            } else {
                self.queued_at.clear();
                self.pending_fences.clear();
            }
        }
        self.snapshot = self.snapshot.max(id.lsn);
        if id.lsn >= self.log.base().max(self.snapshot_needed_at.0) {
            self.snapshot_needed = false;
            self.snapshot_needed_at = Lsn::ZERO;
        }
        self.counters.released += gone as u64;
        self.counters.installed += 1;
        self.forget_released();
        self.advance_recorded(id.base, id.base_hash);
        if !follows {
            // What was judged against the chain this log held at the base
            // is dropped: what it held after the base, if anything, is cut,
            // or kept to be judged again from the base.
            self.fetch.clear();
            self.arrived.clear();
            self.repairs.clear();
            self.early.clear();
            self.cache.clear();
            self.cache_order.clear();
            self.learner_named_marks.clear();
        }
        // What the log held after the base and does not keep goes first, so
        // that whatever a crash leaves follows the superblock it finds: the
        // old one, with the batches up to the base, or a new one, which says
        // the log starts after it.
        let upto = id.base;
        if !follows && !kept && head > upto {
            self.issue(DiskOp::Truncate { after: upto }, Pending::Truncate, out);
        }
        if self.commit < upto {
            self.set_commit(upto, out);
        }
        self.readable = self.readable.max(upto);
        if let Some(s) = self.sync.as_mut() {
            if !follows || s.shown < id.base {
                s.matched = id.base;
                s.shown = id.base;
                s.shown_hash = id.base_hash;
                s.want.clear();
                s.asked = None;
            } else {
                s.matched = s.matched.max(id.base);
            }
        }
        // The superblock that says where the log now starts goes before the
        // files of what it no longer holds; an unanchored replica's is
        // marked as recovering (D366, D369).
        if self.write_superblock(out) {
            self.issue(DiskOp::Release { upto }, Pending::Release, out);
            self.releasing = true;
        }
        self.base_after = self.next_seq - 1;
        out.push(Output::Installed { lsn: Lsn(id.lsn) });
        let restart_pair = if let Some(pr) = self.pair_recovery.as_mut() {
            pr.last_progress = now;
            !pr.anchored_written
                && (id.base > pr.head || (id.base == pr.head && id.base_hash != pr.head_hash))
        } else {
            false
        };
        if restart_pair {
            self.begin_recovery(now, out);
        }
    }

    /// Handles a snapshot installed under a higher-epoch notice BEFORE rebasing
    /// the log (so a replica never remains in an old epoch with a base past an
    /// entry it no longer holds).
    fn install_cross_epoch(
        &mut self,
        now: Nanos,
        id: SnapId,
        rec: GroupRecord,
        raw: Bytes,
        out: &mut Vec<Output>,
    ) {
        self.snapshot = self.snapshot.max(id.lsn);
        if id.base <= self.log.base() {
            return;
        }
        let new_role = self.role_in_record(&rec);
        if new_role == MemberRole::Retired {
            self.retire_to(rec, raw, out);
            return;
        }
        // Snapshot install supplies `id.base_hash` directly, so `base_hash` is
        // guaranteed known after rebase; unlike `can_learner_promote_r4` (exact
        // `rec.q`), restrict to `epoch + 1` because `id.base` may exceed `rec.q`,
        // ensuring `first_view`'s primary is common to both lists (not this learner).
        let learner_promoting = self.member_role == MemberRole::Learner
            && new_role == MemberRole::Member
            && self.epoch_durable()
            && self.mark == AreaMark::None
            && rec.epoch == self.record.epoch.saturating_add(1);
        let can_r4 = rec.q <= id.base
            && (learner_promoting || (self.anchored && !self.sb_durable.recovering))
            && match self.mark {
                AreaMark::None => true,
                AreaMark::Healing => false,
                AreaMark::Mark(m) => {
                    rec.epoch == self.record.epoch.saturating_add(1) && rec.q > m.position
                }
            };
        let head = self.log.head();
        let follows = id.base <= head && self.log.hash_at(id.base) == Some(id.base_hash);
        let prev_at_base = self.incarnation_at(id.base);
        let prev_head = self.log_incarnation();
        let (known_diff, _) = self.snapshot_crosses_incarnation(id.base);
        // A higher-epoch snapshot may have crossed an incarnation inside the
        // new epoch even if `followed_view_incarnation` came from the old epoch.
        let allow_cross_inc =
            !follows && (known_diff || self.cfg.memory_acks.is_on() || self.sb_durable.exposed);
        if ((!follows && head > id.base) || can_r4)
            && (self.commit > id.base || (self.commit_mem > id.base && !allow_cross_inc))
        {
            self.record_anomaly("install_cross_epoch");
            return;
        }
        if !follows && self.commit_mem > id.base && allow_cross_inc {
            self.lower_memory_floor_for_incarnation(id.base);
        }
        let gone = self.log.rebase(id.base, id.base_hash);
        if follows {
            self.release_incarnations(id.base);
        } else {
            self.sb_incarnation_trusted = false;
            self.log_incarnations.clear();
            self.incarnations_taken_since_log_view.clear();
            if known_diff {
                self.incarnations_taken_since_log_view.insert(id.base);
                self.pending_install_inc_check = None;
            } else {
                self.pending_install_inc_check = Some((id.base, prev_at_base, prev_head));
            }
            self.refresh_base_incarnation_from_noted();
        }
        self.held = self.held.min(id.base);
        if !follows {
            self.queued_at.clear();
            self.pending_fences.clear();
        }
        self.snapshot = self.snapshot.max(id.lsn);
        if id.lsn >= self.log.base().max(self.snapshot_needed_at.0) {
            self.snapshot_needed = false;
            self.snapshot_needed_at = Lsn::ZERO;
        }
        self.counters.released += gone as u64;
        self.counters.installed += 1;
        self.forget_released();
        self.advance_recorded(id.base, id.base_hash);
        self.fetch.clear();
        self.arrived.clear();
        self.repairs.clear();
        self.early.clear();
        self.cache.clear();
        self.cache_order.clear();
        self.verifying_notice = None;
        if can_r4 {
            // Re-expose any suffix above `id.base` for strict R4 cut-then-pair order.
            if head > id.base {
                let was_stay_primary = self.adopting.as_ref().is_some_and(|a| a.stay_primary);
                let _ = self.log.truncate_after(id.base);
                self.truncate_incarnations(id.base);
                self.truncate_queued_at(id.base);
                let _ = self.past.split_off(&(id.base.saturating_add(1)));
                let cut_seq =
                    self.issue(DiskOp::Truncate { after: id.base }, Pending::Truncate, out);
                self.crossing = None;
                self.stop_acting_in_old_epoch(out);
                if self.status != Status::Crossing {
                    self.note_left_normal(now);
                }
                if self.status != Status::Crossing || was_stay_primary {
                    self.status = Status::Crossing;
                    out.push(Output::Role {
                        epoch: self.record.epoch,
                        view: self.view,
                        role: Role::Recovering,
                    });
                }
                self.adopting = Some(Adopting {
                    record: rec,
                    record_bytes: raw,
                    new_role,
                    commit_at: id.base,
                    commit_hash: id.base_hash,
                    base_at: id.base,
                    base_hash: id.base_hash,
                    clear_mark: true,
                    phase: AdoptPhase::Cutting { cut_seq },
                    install_lsn: Some(id.lsn),
                    stay_primary: false,
                });
            } else {
                self.begin_adoption(
                    now,
                    rec,
                    raw,
                    new_role,
                    id.base,
                    id.base_hash,
                    true,
                    Some(id.lsn),
                    out,
                );
            }
            return;
        }
        // Second branch: `q(K) > base` or R4 disallowed -> enter epoch `K` unanchored
        // with `recovering = true` at the new base, preserving any matching tail
        // above `id.base` (so committed batches above `id.base` are never cut)
        // and any active mark/healing flag.
        if !follows && head > id.base {
            let _ = self.log.truncate_after(id.base);
            self.truncate_incarnations(id.base);
            let _ = self.past.split_off(&(id.base.saturating_add(1)));
            self.issue(DiskOp::Truncate { after: id.base }, Pending::Truncate, out);
        }
        self.crossing = None;
        self.adopting = None;
        self.pending_mark = None;
        self.hint_only = false;
        self.stop_acting_in_old_epoch(out);
        self.record = rec.clone();
        let _ = self
            .read_only_fence
            .advance_epoch(u64::from(self.record.epoch));
        self.notice_bytes = raw.clone();
        self.has_whole_record = false;
        self.members = self.record.members.clone();
        self.member_role = new_role;
        self.me_pos = (new_role == MemberRole::Member)
            .then(|| self.members.position_of(self.cfg.replica, self.stint))
            .flatten();
        self.anchored = false;
        self.sb_incarnation_trusted = false;
        self.desired_exposed = false;
        self.desired_q_rec = 0;
        self.max_sent_mem_ack = 0;
        self.last_mem_ack_at = None;
        self.not_exposed_noted = None;
        self.reset_tables_for_members(now);
        let old_commit = self.commit;
        self.view = 0;
        self.log_view = 0;
        self.commit = self.commit.max(id.base);
        self.commit_mem = self.commit_mem.max(self.commit);
        self.prune_queued_at();
        self.readable = self.readable.max(id.base);
        let state = SuperblockState {
            cluster_id: self.cfg.cluster_id,
            partition: self.cfg.partition,
            commit_lsn: Lsn(id.base),
            commit_chain_hash: id.base_hash,
            base: Lsn(id.base),
            base_chain_hash: id.base_hash,
            recovering: true,
            read_only_fence: self.superblock_read_only_fence(),
            ..SuperblockState::default()
        };
        let mark = self.mark;
        self.write_superblock_with_area(state, rec, raw.clone(), mark, new_role, out);
        self.issue(DiskOp::Release { upto: id.base }, Pending::Release, out);
        self.releasing = true;
        self.base_after = self.next_seq - 1;
        if self.commit > old_commit {
            out.push(Output::Committed {
                lsn: Lsn(self.commit),
            });
        }
        out.push(Output::Installed { lsn: Lsn(id.lsn) });
        out.push(Output::Members {
            epoch: self.record.epoch,
            role: self.member_role,
            record: raw,
        });
        self.begin_recovery(now, out);
    }

    // ----- Membership-change entry protocol -----

    fn extra_learner_node(&self) -> Option<u16> {
        if let Some(l) = self
            .pending_change
            .as_ref()
            .and_then(|p| p.learner.as_ref())
        {
            return Some(l.node);
        }
        self.open_entry
            .as_ref()
            .and_then(|o| o.extra)
            .map(|e| e.node)
    }

    fn send_all_with_learner(&self, body: Body, out: &mut Vec<Output>) {
        if let Some(extra) = self.extra_learner_node() {
            self.send_all(body.clone(), out);
            self.send(extra, body, out);
        } else {
            self.send_all(body, out);
        }
    }

    fn end_active_hold(&mut self, now: Nanos) {
        if let Some(pending) = self.pending_change.as_mut()
            && let Some(started) = pending.holding_since.take()
        {
            self.counters.head_hold_ns = self
                .counters
                .head_hold_ns
                .saturating_add(now.saturating_sub(started));
        }
    }

    fn clear_proposed(&mut self, out: &mut Vec<Output>) {
        self.end_active_hold(self.last_now);
        self.pending_change = None;
        self.open_entry = None;
        self.loading_open_entry = None;
        self.loading_learner_recovered = 0;
        if self.proposed_emitted {
            self.proposed_emitted = false;
            out.push(Output::Proposed {
                epoch: self.record.epoch,
                members: None,
            });
        }
    }

    fn learner_distance_batches(&self, held: u64) -> u64 {
        let base = self.log.base();
        if held < base {
            (self.log.len() as u64).saturating_add(base - held)
        } else {
            self.log.len().saturating_sub(self.log.index_after(held)) as u64
        }
    }

    fn on_learner_recovery(
        &mut self,
        now: Nanos,
        from: u16,
        stint: u64,
        out: &mut Vec<Output>,
    ) -> bool {
        if !self.is_primary() {
            return true;
        }
        let next_round = self.round.saturating_add(1);
        if self.loading_open_entry.is_some()
            || (self.open_entry.is_none()
                && self.log.has_marked_after(self.commit.max(self.record.q)))
        {
            self.loading_learner_recovered = self.loading_learner_recovered.max(next_round);
        }
        let mut mismatch = false;
        let mut matched = false;
        if let Some(p) = self.pending_change.as_mut()
            && let Some(l) = p.learner.as_mut()
            && l.node == from
        {
            if l.stint != stint {
                mismatch = true;
            } else {
                l.held = 0;
                l.recovered_round = next_round;
                self.learner_low_water.remove(&from);
                if let Some(bw) = p.blob_whole.as_mut() {
                    bw.reported.remove(&(from, stint));
                }
                matched = true;
            }
        }
        if !mismatch
            && !matched
            && let Some(ex) = self.open_entry.as_mut().and_then(|o| o.extra.as_mut())
            && ex.node == from
        {
            if ex.stint != stint {
                mismatch = true;
            } else {
                ex.held = 0;
                ex.recovered_round = next_round;
                self.learner_low_water.remove(&from);
            }
        }
        if mismatch {
            self.counters.stint_mismatches += 1;
            self.send_notice(now, from, out);
            return false;
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn on_learner_prepare_ok(
        &mut self,
        now: Nanos,
        from: u16,
        stint: u64,
        view: u64,
        head: u64,
        hash: u64,
        round: u64,
        low_water: u64,
    ) {
        if !self.is_primary() || view != self.view {
            return;
        }
        let base = self.log.base();
        let hash_matches = self.log.hash_at(head) == Some(hash);
        if let Some(l) = self
            .pending_change
            .as_mut()
            .and_then(|p| p.learner.as_mut())
            && l.node == from
        {
            if l.stint != stint {
                self.counters.stint_mismatches += 1;
                return;
            }
            l.heard = Some(now);
            if round >= l.recovered_round {
                let slot = self.learner_low_water.entry(from).or_insert(0);
                *slot = (*slot).max(low_water);
            }
            if round >= l.recovered_round && head > l.held && hash_matches {
                let new_idx = self.log.index_after(head) as u64;
                let delta = if l.held < base {
                    1u64.saturating_add(new_idx)
                } else {
                    new_idx.saturating_sub(self.log.index_after(l.held) as u64)
                };
                l.held = head;
                l.absorbed_batches = l.absorbed_batches.saturating_add(delta);
            }
            return;
        }
        if let Some(ex) = self.open_entry.as_mut().and_then(|o| o.extra.as_mut())
            && ex.node == from
        {
            if ex.stint != stint {
                self.counters.stint_mismatches += 1;
                return;
            }
            if round >= ex.recovered_round {
                let slot = self.learner_low_water.entry(from).or_insert(0);
                *slot = (*slot).max(low_water);
            }
            if round >= ex.recovered_round && head > ex.held && hash_matches {
                ex.held = head;
            }
        }
    }

    fn expire_or_end_hold(&mut self, now: Nanos) {
        let two_hb = self.cfg.heartbeat.saturating_mul(2);
        let pipeline = self.cfg.pipeline as u64;
        let base = self.log.base();
        let Some((started, hold, learner_info)) = self.pending_change.as_ref().and_then(|p| {
            let s = p.holding_since?;
            Some((s, p.hold, p.learner.as_ref().map(|l| (l.heard, l.held))))
        }) else {
            return;
        };
        let clause1_ok = match learner_info {
            None => true,
            Some((heard, held)) => {
                heard.is_some_and(|t| now.saturating_sub(t) <= two_hb)
                    && held >= base
                    && self.learner_distance_batches(held) <= pipeline
            }
        };
        if clause1_ok {
            self.end_active_hold(now);
        } else if now >= started.saturating_add(hold) {
            let held_for = now.saturating_sub(started);
            self.end_active_hold(now);
            if let Some(p) = self.pending_change.as_mut() {
                p.hold_cooldown_until = now.saturating_add(held_for.saturating_mul(8));
            }
        }
    }

    fn sample_learner_and_eval(&mut self, now: Nanos, out: &mut Vec<Output>) {
        if !self.is_primary() {
            return;
        }
        self.expire_or_end_hold(now);
        let two_hb = self.cfg.heartbeat.saturating_mul(2);
        let pipeline = self.cfg.pipeline as u64;
        let base = self.log.base();
        let log_len = self.log.len() as u64;
        let appended = self.batches_appended;
        let hb = self.cfg.heartbeat;
        let mut started_hold = false;

        if let Some(p) = self.pending_change.as_mut()
            && p.handed_out.is_none()
            && let Some(l) = p.learner.as_mut()
        {
            let hold = p.hold;
            let window = if hold > 0 {
                hold
            } else {
                hb.saturating_mul(4).max(1)
            };
            let step = hb.max(hold / 128).max(1);
            if l.samples
                .back()
                .is_none_or(|&(t, ..)| now >= t.saturating_add(step))
            {
                l.samples.push_back((now, l.absorbed_batches, appended));
            }
            let cutoff = now.saturating_sub(window);
            while l.samples.len() > MAX_HOLD_SAMPLES
                || (l.samples.len() >= 2 && l.samples[1].0 <= cutoff)
            {
                l.samples.pop_front();
            }
            let learner_heard = l.heard.is_some_and(|t| now.saturating_sub(t) <= two_hb);
            let distance = if l.held < base {
                log_len.saturating_add(base - l.held)
            } else {
                self.log.len().saturating_sub(self.log.index_after(l.held)) as u64
            };
            let clause1_ok = learner_heard && l.held >= base && distance <= pipeline;
            let (t0, abs0, app0) =
                l.samples
                    .front()
                    .copied()
                    .unwrap_or((now, l.absorbed_batches, appended));
            let dt = now.saturating_sub(t0);
            let gained = l.absorbed_batches.saturating_sub(abs0);
            let written = appended.saturating_sub(app0);
            let took = if hold == 0 || dt == 0 {
                0
            } else if dt <= hold {
                gained
            } else {
                (u128::from(gained).saturating_mul(u128::from(hold)) / u128::from(dt)) as u64
            };
            if learner_heard
                && !clause1_ok
                && hold > 0
                && p.holding_since.is_none()
                && now >= p.hold_cooldown_until
                && took > 0
                && distance <= took
            {
                p.holding_since = Some(now);
                started_hold = true;
            }
            if clause1_ok || p.holding_since.is_some() {
                l.not_converging = None;
            } else if dt >= window.max(two_hb)
                && gained <= written
                && (hold == 0 || distance > took)
            {
                const NS_PER_SEC: u128 = 1_000_000_000;
                let learner_rate = (u128::from(gained).saturating_mul(NS_PER_SEC) / u128::from(dt))
                    .min(u128::from(u64::MAX)) as u64;
                let load_rate = (u128::from(written).saturating_mul(NS_PER_SEC) / u128::from(dt))
                    .min(u128::from(u64::MAX)) as u64;
                let needed_hold = (gained > 0).then(|| {
                    u128::from(distance)
                        .saturating_mul(u128::from(dt))
                        .div_ceil(u128::from(gained))
                        .min(u128::from(u64::MAX)) as u64
                });
                l.not_converging = Some(NotConverging {
                    distance,
                    learner_rate,
                    load_rate,
                    needed_hold,
                });
            } else if gained > written || (hold > 0 && took > 0 && distance <= took) {
                l.not_converging = None;
            }
        }
        if started_hold {
            self.counters.head_holds = self.counters.head_holds.saturating_add(1);
        }
        self.update_change_progress(now, out);
    }

    fn update_change_progress(&mut self, now: Nanos, out: &mut Vec<Output>) {
        if !self.is_primary() {
            return;
        }
        self.expire_or_end_hold(now);
        if self.open_entry.is_some()
            || self.adopting.is_some()
            || self.log.has_marked_after(self.commit.max(self.record.q))
            || !self.epoch_durable()
            || self.sb_durable.recovering
        {
            return;
        }
        let (learner_heard, clause1_ok, clause2_ok, clause3_ok, clause3_learner_ok, is_add) = {
            let Some(p) = self.pending_change.as_ref() else {
                return;
            };
            if p.handed_out.is_some() || p.retry_at_heartbeat {
                return;
            }
            let two_hb = self.cfg.heartbeat.saturating_mul(2);
            let pipeline = self.cfg.pipeline as u64;
            let base = self.log.base();
            let learner_heard = p
                .learner
                .as_ref()
                .is_some_and(|l| l.heard.is_some_and(|t| now.saturating_sub(t) <= two_hb));
            let clause1_ok = match &p.learner {
                None => true,
                Some(l) => {
                    learner_heard
                        && l.held >= base
                        && self.learner_distance_batches(l.held) <= pipeline
                }
            };
            let is_old_heard = |j: usize| -> bool {
                Some(j) == self.me_pos
                    || self.peer_heard[j].is_some_and(|t| now.saturating_sub(t) <= two_hb)
            };
            let mut old_heard = 0usize;
            for j in 0..self.members.len() {
                if is_old_heard(j) {
                    old_heard += 1;
                }
            }
            let mut new_heard = 0usize;
            for m in p.proposed.iter() {
                if let Some(j) = self.members.position_of(m.node, m.stint) {
                    if is_old_heard(j) {
                        new_heard += 1;
                    }
                } else if let Some(l) = &p.learner
                    && (l.node, l.stint) == (m.node, m.stint)
                    && learner_heard
                {
                    new_heard += 1;
                }
            }
            let old_need = self.members.quorum();
            let is_add = matches!(p.change, MemberChange::Add(_));
            let new_need = if is_add {
                (p.proposed.quorum() + 1).min(p.proposed.len())
            } else {
                p.proposed.quorum()
            };
            let (clause3_ok, clause3_learner_ok) = match &p.blob_whole {
                None => (true, true),
                Some(bw) => {
                    let reported = p
                        .proposed
                        .iter()
                        .filter(|m| bw.reported.contains(&(m.node, m.stint)))
                        .count();
                    let learner_ok = match &p.learner {
                        None => true,
                        Some(l) => bw.reported.contains(&(l.node, l.stint)),
                    };
                    (reported >= p.proposed.quorum() && learner_ok, learner_ok)
                }
            };
            (
                learner_heard,
                clause1_ok,
                old_heard >= old_need && new_heard >= new_need,
                clause3_ok,
                clause3_learner_ok,
                is_add,
            )
        };
        if !clause1_ok {
            if let Some(p) = self.pending_change.as_mut() {
                p.blocked_reason = Some(if learner_heard {
                    "waiting for learner to catch up within one pipeline".to_string()
                } else {
                    "waiting to hear from the learner".to_string()
                });
            }
            return;
        }
        if !clause2_ok {
            if let Some(p) = self.pending_change.as_mut() {
                p.blocked_reason = Some(if is_add {
                    "add waits until enough members are heard; use replace to swap a missing member"
                        .to_string()
                } else {
                    "waiting to hear from a majority of both lists".to_string()
                });
            }
            return;
        }
        if !clause3_ok {
            if let Some(p) = self.pending_change.as_mut() {
                p.blocked_reason = Some(if !clause3_learner_ok {
                    "waiting for learner to confirm blob wholeness".to_string()
                } else {
                    "waiting for proposed quorum to confirm blob wholeness".to_string()
                });
            }
            return;
        }
        let Some(next_epoch) = self.record.epoch.checked_add(1) else {
            return;
        };
        let (kind, proposed, first_view) = {
            let Some(p) = self.pending_change.as_ref() else {
                return;
            };
            let fv = compute_first_view(&self.members, &p.proposed, self.cfg.replica, self.view);
            (p.change.kind(), p.proposed.clone(), fv)
        };
        let Some(first_view) = first_view else {
            if let Some(p) = self.pending_change.as_mut() {
                p.blocked_reason = Some("the epoch is in its last view".to_string());
            }
            return;
        };
        let body = EntryBody {
            kind,
            epoch: next_epoch,
            first_view,
            members: proposed,
        };
        let bytes = Bytes::from(body.to_bytes());
        self.end_active_hold(now);
        if let Some(p) = self.pending_change.as_mut() {
            p.blocked_reason = None;
            p.handed_out = Some(HandedOut {
                body,
                bytes: bytes.clone(),
                view: self.view,
            });
        }
        out.push(Output::HandOut {
            epoch: self.record.epoch,
            body: bytes,
        });
    }

    fn ensure_open_entry(&mut self, out: &mut Vec<Output>) {
        if !self.is_primary() || self.adopting.is_some() {
            return;
        }
        let Some(q) = self.log.first_marked_after(self.commit.max(self.record.q)) else {
            return;
        };
        if self.open_entry.as_ref().is_some_and(|o| o.q == q) {
            return;
        }
        let Some(idx) = self.log.index_starting(q) else {
            return;
        };
        let e = self.log.get(idx);
        if !e.intact || e.written > self.done_seq || self.log.faulty().contains(&q) {
            return;
        }
        let (Some(h), Some(hash)) = (e.header, e.hash) else {
            return;
        };
        if let Some((cached_hash, frame)) = self.cache.get(&q)
            && *cached_hash == hash
        {
            let frame = frame.clone();
            self.activate_open_entry(idx, h, hash, frame, out);
            return;
        }
        if self.loading_open_entry != Some(q) && self.room() {
            self.loading_open_entry = Some(q);
            self.issue(
                DiskOp::Read { first: q },
                Pending::LoadOpenEntry {
                    epoch: self.record.epoch,
                    first: q,
                    hash,
                    view: self.view,
                },
                out,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn load_open_entry_done(
        &mut self,
        seq: u64,
        epoch: u32,
        first: u64,
        hash: u64,
        view: u64,
        bytes: Option<Bytes>,
        out: &mut Vec<Output>,
    ) {
        if self.record.epoch == epoch && self.loading_open_entry == Some(first) {
            self.loading_open_entry = None;
        }
        if !self.is_primary()
            || self.record.epoch != epoch
            || self.view != view
            || self.adopting.is_some()
            || first <= self.commit.max(self.record.q)
        {
            return;
        }
        let Some(idx) = self.log.index_starting(first) else {
            return;
        };
        let e = self.log.get(idx);
        if !e.mark.is_group() || !e.intact || e.hash != Some(hash) || e.written > seq {
            return;
        }
        let Some(h) = e.header else {
            return;
        };
        match bytes {
            Some(frame) => self.activate_open_entry(idx, h, hash, frame, out),
            None => self.mark_open_entry_faulty(idx, first),
        }
    }

    fn mark_open_entry_faulty(&mut self, idx: usize, first: u64) {
        let last_lsn = self.log.get(idx).last;
        if self.log.mark_faulty(idx) {
            self.counters.found_faulty += 1;
            self.push_event(ReplicaEvent::BatchDamaged {
                first_lsn: first,
                last_lsn,
                reason: "open_entry_faulty",
            });
        }
        self.held = self.held.min(first.saturating_sub(1));
        self.cache.remove(&first);
        self.cache_order.retain(|&p| p != first);
    }

    fn activate_open_entry(
        &mut self,
        idx: usize,
        h: BatchHeader,
        hash: u64,
        frame: Bytes,
        out: &mut Vec<Output>,
    ) {
        if header_hash(&h, true) != hash {
            self.mark_open_entry_faulty(idx, h.first.0);
            return;
        }
        let Ok(body) = self.validate_marked_frame(&h, &frame) else {
            self.counters.marked_refused += 1;
            self.mark_open_entry_faulty(idx, h.first.0);
            return;
        };
        self.remember(h.first.0, hash, frame.clone());
        for r in self.reads.drain(..) {
            out.push(Output::ReadFailed {
                id: r.id,
                refusal: Refusal::overloaded(1),
            });
        }
        self.end_active_hold(self.last_now);
        self.pending_change = None;
        let min_round = self.loading_learner_recovered;
        self.loading_learner_recovered = 0;
        let extra = body
            .members
            .iter()
            .find(|m| self.members.position_of(m.node, m.stint).is_none())
            .map(|m| OpenExtra {
                node: m.node,
                stint: m.stint,
                held: 0,
                recovered_round: min_round,
            });
        let proposed_bytes = body.members.to_bytes();
        self.open_entry = Some(OpenEntry {
            q: h.first.0,
            hash,
            batch_view: h.view,
            body,
            extra,
        });
        self.proposed_emitted = true;
        out.push(Output::Proposed {
            epoch: self.record.epoch,
            members: Some(proposed_bytes),
        });
        if let Some(ex) = extra {
            self.send_start_view(ex.node, out);
        }
        let commit = self.commit;
        let commit_mem = self.wire_commit_mem();
        self.send_all_with_learner(
            Body::Prepare {
                commit,
                commit_mem,
                want: 0,
                frame,
            },
            out,
        );
    }

    fn try_commit_open_entry(&mut self, now: Nanos, out: &mut Vec<Output>) {
        if !self.is_primary()
            || !self.epoch_durable()
            || self.sb_durable.recovering
            || self.adopting.is_some()
        {
            return;
        }
        let Some(open) = self.open_entry.as_ref() else {
            return;
        };
        let q = open.q;
        if self.held < q {
            return;
        }
        let Some(e) = self.log.starting(q) else {
            return;
        };
        if !e.mark.is_group() || !e.intact || e.last != q || e.hash != Some(open.hash) {
            return;
        }
        let mut old_have = 0usize;
        for j in 0..self.members.len() {
            let h = if Some(j) == self.me_pos {
                self.held
            } else {
                self.acks[j]
            };
            if h >= q {
                old_have += 1;
            }
        }
        if old_have < self.members.quorum() {
            return;
        }
        let batch_view = open.batch_view;
        let (allow_r4, clear_mark) = match self.mark {
            AreaMark::None => (true, false),
            AreaMark::Healing => (false, false),
            AreaMark::Mark(m) => {
                if m.passes(batch_view, q) {
                    (true, true)
                } else {
                    (false, false)
                }
            }
        };
        let mut new_have = 0usize;
        for m in open.body.members.iter() {
            let h = if let Some(j) = self.members.position_of(m.node, m.stint) {
                if Some(j) == self.me_pos {
                    if allow_r4 { self.held } else { 0 }
                } else {
                    self.acks[j]
                }
            } else if let Some(ex) = open.extra
                && (ex.node, ex.stint) == (m.node, m.stint)
            {
                ex.held
            } else {
                0
            };
            if h >= q {
                new_have += 1;
            }
        }
        if new_have < open.body.members.quorum() {
            return;
        }
        let hash = open.hash;
        let rec = open.body.clone().into_record(q, hash);
        let raw = rec.to_bytes();
        let new_role = self.role_in_record(&rec);
        if allow_r4 {
            self.begin_adoption(now, rec, raw, new_role, q, hash, clear_mark, None, out);
        } else if new_role == MemberRole::Retired {
            self.retire_to(rec, raw, out);
        } else {
            self.begin_r10(now, rec, raw, new_role, None, out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::MemoryQuorum;
    use crate::members::{ChangeKind, Member, encode_group_entry_batch};
    use zr_wal::batch::check_batch;

    const CLUSTER: u64 = 7;

    fn message(from: u16, view: u64, body: Body) -> Message {
        Message {
            cluster_id: CLUSTER,
            partition: 0,
            from,
            epoch: 0,
            stint: 0,
            view,
            body,
        }
    }

    /// A backup that hears its primary through the headers of the log it
    /// follows drops the pre-vote under way: the answers gathered came
    /// while it had not heard. Nothing outside shows the drop, for its wait
    /// runs out again an election timeout later at the soonest, and the
    /// round has run out by then too.
    #[test]
    fn a_backup_that_hears_its_primary_through_headers_drops_the_pre_vote_under_way() {
        let cfg = Config::new(CLUSTER, 0, 1, 3, 5);
        let election = cfg.election_timeout;
        let boot = Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                ..SuperblockState::default()
            }),
            area: None,
            batches: Vec::new(),
            repairs: true,
        };
        let mut out = Vec::new();
        let mut r = Replica::new(cfg, boot, 0, &mut out).expect("it starts");
        let commit = Body::Commit {
            commit: 0,
            commit_mem: 0,
            head: 0,
            round: 1,
        };
        r.receive(1, message(0, 0, commit), &mut out);
        assert_eq!(r.role(), Role::Backup);

        // Its wait runs out, and it asks its peers.
        let later = 1 + 2 * election;
        r.tick(later, &mut out);
        assert!(r.asking.is_some(), "it asks its peers");

        // Then the headers of its primary's log arrive.
        let headers = Body::Headers {
            normal: true,
            log_view: 0,
            head: 0,
            head_hash: 0,
            after: 0,
            after_hash: 0,
            base: 0,
            base_hash: 0,
            headers: Vec::new(),
        };
        r.receive(later + 1, message(0, 0, headers), &mut out);
        assert!(r.asking.is_none(), "the round under way is dropped");
        assert_eq!(r.role(), Role::Backup);
    }

    /// The header of a batch of one record at `first`, after `parent`.
    fn header(first: u64, parent: u64) -> BatchHeader {
        BatchHeader {
            first: Lsn(first),
            count: 1,
            view: 1,
            parent,
            body_len: 8,
            body_crc: first as u32,
        }
    }

    /// A snapshot is installed over a log that does not know its chain hash
    /// at the snapshot's base, where the batch that ends there has no
    /// header. The batch after it gained its header after the start, and
    /// that header names a parent other than the snapshot's chain hash at
    /// the base: it shows the batches after the base to differ from the
    /// committed log, so they go.
    #[test]
    fn an_install_cuts_the_batches_after_its_base_where_the_next_header_names_another_parent() {
        let cfg = Config::new(CLUSTER, 0, 1, 3, 5);
        let h1 = header(1, 0);
        let h2 = header(2, h1.hash());
        let h4 = header(4, 0xdead);
        let h5 = header(5, h4.hash());
        let found = |first, header: Option<BatchHeader>| Found {
            first,
            header,
            intact: header.is_some(),
            marked: false,
        };
        let boot = Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                view: 1,
                voted_view: 1,
                ..SuperblockState::default()
            }),
            area: None,
            batches: vec![
                found(1, Some(h1)),
                found(2, Some(h2)),
                found(3, None),
                found(4, None),
                found(5, Some(h5)),
            ],
            repairs: true,
        };
        let mut out = Vec::new();
        let mut r = Replica::new(cfg, boot, 0, &mut out).expect("it starts");
        assert_eq!(r.log.hash_at(3), None, "nothing tells the chain hash at 3");
        // Batch 4 gains its header, as a catch-up that shows the same batch
        // gives it.
        let i = r.log.index_holding(4).expect("the log holds 4");
        r.log.learn(i, h4.hash(), Some(h4));
        assert_eq!(r.log.hash_at(3), None);
        out.clear();
        let id = SnapId {
            lsn: 3,
            total: 0,
            base: 3,
            base_hash: 0xbeef,
        };
        r.installed(0, id, &mut out);
        assert!(
            out.iter()
                .any(|o| matches!(o, Output::Disk(DiskOp::Truncate { after: 3 }))),
            "the batches after the base are cut: {out:?}"
        );
        assert_eq!(r.log.head(), 3);
    }

    /// A replica that started trusting its superblock, with whole batches
    /// at 1 to 3, a batch at 4 whose header is `fourth` (one that lost it
    /// where `None`), and a whole batch at 5 whose header is `fifth`.
    fn whole_to_3_then(fourth: Option<BatchHeader>, fifth: BatchHeader) -> Replica {
        let cfg = Config::new(CLUSTER, 0, 1, 3, 5);
        let h1 = header(1, 0);
        let h2 = header(2, h1.hash());
        let h3 = header(3, h2.hash());
        let found = |first, header: Option<BatchHeader>| Found {
            first,
            header,
            intact: header.is_some(),
            marked: false,
        };
        let boot = Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                view: 1,
                voted_view: 1,
                ..SuperblockState::default()
            }),
            area: None,
            batches: vec![
                found(1, Some(h1)),
                found(2, Some(h2)),
                found(3, Some(h3)),
                found(4, fourth),
                found(5, Some(fifth)),
            ],
            repairs: true,
        };
        let mut out = Vec::new();
        let r = Replica::new(cfg, boot, 0, &mut out).expect("it starts");
        assert_eq!(r.log.hash_at(3), Some(h3.hash()));
        r
    }

    /// The snapshot at 3 whose chain hash there is not the one the log
    /// holds.
    const OTHER_AT_3: SnapId = SnapId {
        lsn: 3,
        total: 0,
        base: 3,
        base_hash: 0xbeef,
    };

    /// A snapshot is installed over a log that holds a chain hash at the
    /// base other than the snapshot's, where the batch after the base lost
    /// its header. What lies at and below the base goes with the install,
    /// whatever it was; only the header of the batch after the base could
    /// show the batches after it to differ from the committed log. Not
    /// known to differ, they stay, faulty, until a catch-up or a repair
    /// judges them.
    #[test]
    fn an_install_keeps_the_batches_after_its_base_where_the_next_batch_lost_its_header_whatever_chain_hash_the_log_held_at_the_base()
     {
        let mut r = whole_to_3_then(None, header(5, 0xd00d));
        let mut out = Vec::new();
        r.installed(0, OTHER_AT_3, &mut out);
        assert!(
            !out.iter()
                .any(|o| matches!(o, Output::Disk(DiskOp::Truncate { .. }))),
            "nothing is cut: {out:?}"
        );
        assert_eq!((r.log.base(), r.log.head()), (3, 5));
        assert_eq!(r.log.hash_at(3), Some(0xbeef));
        assert_eq!(r.log.faulty().iter().next(), Some(&4));
        assert_eq!(r.counters.anomalies, 0);
    }

    /// The same, where the batch after the base has its header and names as
    /// its parent the chain hash the log held at the base: it is shown to
    /// differ from the committed log, and the batches after the base go.
    #[test]
    fn an_install_cuts_the_batches_after_its_base_where_the_next_header_names_the_chain_hash_the_log_held_at_the_base()
     {
        let h3 = header(3, header(2, header(1, 0).hash()).hash());
        let h4 = header(4, h3.hash());
        let mut r = whole_to_3_then(Some(h4), header(5, h4.hash()));
        let mut out = Vec::new();
        r.installed(0, OTHER_AT_3, &mut out);
        assert!(
            out.iter()
                .any(|o| matches!(o, Output::Disk(DiskOp::Truncate { after: 3 }))),
            "the batches after the base are cut: {out:?}"
        );
        assert_eq!(r.log.head(), 3);
    }

    /// A snapshot is installed whose base lies inside a batch without a
    /// header, and nothing says that a batch starts right after the base.
    /// That the store found no batch there is not shown divergence: a name
    /// a failed sync of the directory left in doubt can be gone while the
    /// batches after it are there. The batch is cut at the base, and the
    /// part after it stays, faulty, with the batch after it.
    #[test]
    fn an_install_whose_base_lies_inside_a_batch_without_a_header_keeps_what_follows_the_base_where_nothing_says_a_batch_starts_after_it()
     {
        let cfg = Config::new(CLUSTER, 0, 1, 3, 5);
        let h1 = header(1, 0);
        let h2 = header(2, h1.hash());
        let h6 = header(6, 0xd00d);
        let found = |first, header: Option<BatchHeader>| Found {
            first,
            header,
            intact: header.is_some(),
            marked: false,
        };
        let boot = Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                view: 1,
                voted_view: 1,
                ..SuperblockState::default()
            }),
            area: None,
            batches: vec![
                found(1, Some(h1)),
                found(2, Some(h2)),
                found(3, None),
                found(6, Some(h6)),
            ],
            repairs: true,
        };
        let mut out = Vec::new();
        let mut r = Replica::new(cfg, boot, 0, &mut out).expect("it starts");
        let i = r.log.index_holding(4).expect("the log holds 4");
        assert_eq!((r.log.get(i).first, r.log.get(i).last), (3, 5));
        out.clear();
        let id = SnapId {
            lsn: 4,
            total: 0,
            base: 4,
            base_hash: 0xbeef,
        };
        r.installed(0, id, &mut out);
        assert!(
            !out.iter()
                .any(|o| matches!(o, Output::Disk(DiskOp::Truncate { .. }))),
            "nothing is cut: {out:?}"
        );
        assert_eq!((r.log.base(), r.log.head()), (4, 6));
        assert_eq!(r.log.hash_at(4), Some(0xbeef));
        let i = r.log.index_holding(5).expect("the log holds 5");
        assert_eq!((r.log.get(i).first, r.log.get(i).last), (5, 5));
        assert_eq!(r.log.hash_at(5), Some(0xd00d));
        assert_eq!(r.log.faulty().iter().next(), Some(&5));
        assert!(r.held <= 4);
        assert_eq!(r.counters.anomalies, 0);
    }

    /// A snapshot is installed over a log whose batch after the base lost
    /// its header, and the batches after the base stay, faulty, as above.
    /// The batch is asked for by its chain hash, which the header after it
    /// gives, and the batch that comes back names as its parent the chain
    /// hash the log held at the base, not the snapshot's: it is of another
    /// history than the committed log. It is not written, and the batches
    /// from it go.
    #[test]
    fn a_repair_of_the_batch_after_an_installed_snapshots_base_that_names_another_parent_cuts_the_log_at_the_base()
     {
        let h3 = header(3, header(2, header(1, 0).hash()).hash());
        let mut records = Records::new();
        records.push(b"four");
        let mut frame = Vec::new();
        encode_batch(&mut frame, Lsn(4), 1, h3.hash(), &records);
        let frame = Bytes::from(frame);
        let h4 = check_batch(&frame).expect("a whole batch");
        let mut r = whole_to_3_then(None, header(5, h4.hash()));
        let mut out = Vec::new();
        r.installed(0, OTHER_AT_3, &mut out);
        assert_eq!((r.log.base(), r.log.head()), (3, 5));
        assert_eq!(r.log.hash_at(4), Some(h4.hash()));
        out.clear();
        r.request_repairs(0, &mut out);
        assert!(
            r.fetch.get(&4).is_some_and(|f| f.kind == Kind::Replace),
            "batch 4 is asked for: {out:?}"
        );
        out.clear();
        r.on_repair(0, 2, 4, h4.hash(), 0, Some(frame), &mut out);
        assert!(
            !out.iter()
                .any(|o| matches!(o, Output::Disk(DiskOp::Replace { .. }))),
            "the batch is not written: {out:?}"
        );
        assert!(
            out.iter()
                .any(|o| matches!(o, Output::Disk(DiskOp::Truncate { after: 3 }))),
            "the batches after the base are cut: {out:?}"
        );
        assert_eq!(r.log.head(), 3);
        assert!(!r.fetch.contains_key(&4));
        assert_eq!(r.counters.repaired, 0);
        assert_eq!(r.counters.anomalies, 0);
    }

    fn encoded_batch(first: u64, count: usize, parent: u64) -> (BatchHeader, Bytes) {
        let mut records = Records::new();
        for k in 0..count {
            records.push(format!("b{first}-{k}").as_bytes());
        }
        let mut frame = Vec::new();
        encode_batch(&mut frame, Lsn(first), 1, parent, &records);
        let frame = Bytes::from(frame);
        let h = check_batch(&frame).expect("a whole batch");
        (h, frame)
    }

    #[test]
    fn a_split_run_issues_replaces_in_position_order_when_later_parts_arrive_first() {
        let h1 = header(1, 0);
        let (h2, f2) = encoded_batch(2, 2, h1.hash());
        let (h4, f4) = encoded_batch(4, 2, h2.hash());
        let (h6, f6) = encoded_batch(6, 2, h4.hash());
        let h8 = header(8, h6.hash());
        let cfg = Config::new(CLUSTER, 0, 2, 3, 5);
        let boot = Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                view: 1,
                voted_view: 1,
                commit_lsn: Lsn(8),
                commit_chain_hash: h8.hash(),
                ..SuperblockState::default()
            }),
            area: None,
            batches: vec![
                Found {
                    first: 1,
                    header: Some(h1),
                    intact: true,
                    marked: false,
                },
                Found {
                    first: 2,
                    header: None,
                    intact: false,
                    marked: false,
                },
                Found {
                    first: 8,
                    header: Some(h8),
                    intact: true,
                    marked: false,
                },
            ],
            repairs: true,
        };
        let mut out = Vec::new();
        let mut r = Replica::new(cfg, boot, 0, &mut out).expect("it starts");
        r.take_run_headers(vec![
            MarkedHeader::plain(h2),
            MarkedHeader::plain(h4),
            MarkedHeader::plain(h6),
        ]);
        assert!(!r.log.is_joined(2));
        assert!(r.log.is_joined(4));
        assert!(r.log.is_joined(6));
        out.clear();
        r.request_repairs(1, &mut out);
        assert!(r.fetch.contains_key(&2));
        assert!(r.fetch.contains_key(&4));
        assert!(r.fetch.contains_key(&6));

        // Later parts arrive first: they stay held until batch 2 is written.
        out.clear();
        r.on_repair(2, 0, 6, h6.hash(), 0, Some(f6), &mut out);
        r.on_repair(3, 0, 4, h4.hash(), 0, Some(f4), &mut out);
        assert!(
            !out.iter()
                .any(|o| matches!(o, Output::Disk(DiskOp::Replace { .. }))),
            "no replace before batch 2 arrives: {out:?}"
        );
        assert_eq!(r.repairs.len(), 2);
        assert_eq!(r.log.faulty().len(), 3);

        // Once batch 2 arrives, all three writes go out in ascending order.
        r.on_repair(4, 0, 2, h2.hash(), 0, Some(f2), &mut out);
        let written: Vec<u64> = out
            .iter()
            .filter_map(|o| match o {
                Output::Disk(DiskOp::Replace { first, .. }) => Some(*first),
                _ => None,
            })
            .collect();
        assert_eq!(written, vec![2, 4, 6]);
        assert!(r.repairs.is_empty());
        assert!(r.log.faulty().is_empty());
        assert!(!r.log.is_joined(4));
        assert!(!r.log.is_joined(6));
        assert_eq!(r.counters.repaired, 3);
        assert_eq!(r.counters.anomalies, 0);
    }

    #[test]
    fn a_full_repair_buffer_for_joined_parts_does_not_starve_the_runs_first_batch() {
        let h1 = header(1, 0);
        let (h2, _) = encoded_batch(2, 1, h1.hash());
        let (h3, f3) = encoded_batch(3, 1, h2.hash());
        let (h4, f4) = encoded_batch(4, 1, h3.hash());
        let (h5, _) = encoded_batch(5, 1, h4.hash());
        let h6 = header(6, h5.hash());
        let mut cfg = Config::new(CLUSTER, 0, 2, 3, 5);
        cfg.fetch_window = 2;
        let boot = Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                view: 1,
                voted_view: 1,
                commit_lsn: Lsn(6),
                commit_chain_hash: h6.hash(),
                ..SuperblockState::default()
            }),
            area: None,
            batches: vec![
                Found {
                    first: 1,
                    header: Some(h1),
                    intact: true,
                    marked: false,
                },
                Found {
                    first: 2,
                    header: None,
                    intact: false,
                    marked: false,
                },
                Found {
                    first: 6,
                    header: Some(h6),
                    intact: true,
                    marked: false,
                },
            ],
            repairs: true,
        };
        let mut out = Vec::new();
        let mut r = Replica::new(cfg, boot, 0, &mut out).expect("it starts");
        r.take_run_headers(vec![
            MarkedHeader::plain(h2),
            MarkedHeader::plain(h3),
            MarkedHeader::plain(h4),
            MarkedHeader::plain(h5),
        ]);
        r.fetch.clear();
        r.repairs.insert(3, (MarkedHeader::plain(h3), f3));
        r.repairs.insert(4, (MarkedHeader::plain(h4), f4));
        out.clear();
        r.request_repairs(1, &mut out);
        assert!(r.fetch.contains_key(&2), "unjoined start is still asked");
        assert!(
            !r.fetch.contains_key(&5),
            "joined tail waits while fetch_window is full"
        );
    }

    #[test]
    fn an_overwrite_of_a_tail_cut_across_the_commit_point_waits_for_the_first_part() {
        let h1 = header(1, 0);
        let (h2, f2) = encoded_batch(2, 2, h1.hash());
        let (h4, f4) = encoded_batch(4, 1, h2.hash());
        let h5 = header(5, h4.hash());
        let h6 = header(6, h5.hash());
        let cfg = Config::new(CLUSTER, 0, 2, 3, 5);
        let boot = Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                view: 1,
                voted_view: 1,
                commit_lsn: Lsn(3),
                commit_chain_hash: h2.hash(),
                ..SuperblockState::default()
            }),
            area: None,
            batches: vec![
                Found {
                    first: 1,
                    header: Some(h1),
                    intact: true,
                    marked: false,
                },
                Found {
                    first: 2,
                    header: None,
                    intact: false,
                    marked: false,
                },
                Found {
                    first: 6,
                    header: Some(h6),
                    intact: true,
                    marked: false,
                },
            ],
            repairs: true,
        };
        let mut out = Vec::new();
        let mut r = Replica::new(cfg, boot, 0, &mut out).expect("it starts");
        assert!(!r.log.is_joined(2));
        assert!(r.log.is_joined(4));
        r.ask_over(1, 4, h4.hash(), 0, &mut out);
        r.request_repairs(1, &mut out);

        // Overwrite arrives before batch 2 is replaced: deferred, kept in fetch.
        out.clear();
        r.on_repair(2, 0, 4, h4.hash(), 0, Some(f4.clone()), &mut out);
        assert!(
            !out.iter()
                .any(|o| matches!(o, Output::Disk(DiskOp::Overwrite { .. }))),
            "no overwrite before batch 2 is written: {out:?}"
        );
        assert!(r.fetch.contains_key(&4));

        // Replace batch 2, then deliver batch 4 again: now overwrite is issued.
        r.on_repair(3, 0, 2, h2.hash(), 0, Some(f2), &mut out);
        assert!(
            out.iter()
                .any(|o| matches!(o, Output::Disk(DiskOp::Replace { first: 2, .. }))),
            "batch 2 replaced: {out:?}"
        );
        assert!(!r.log.is_joined(4));
        out.clear();
        r.on_repair(4, 0, 4, h4.hash(), 0, Some(f4), &mut out);
        assert!(
            out.iter()
                .any(|o| matches!(o, Output::Disk(DiskOp::Overwrite { first: 4, .. }))),
            "batch 4 overwritten once batch 2 was written: {out:?}"
        );
    }

    /// Declaring a view issues `Truncate { after: matched }` before the
    /// anchoring superblock even when the log head does not exceed `matched`,
    /// so a store with parked batches drains them before anchoring.
    #[test]
    fn declare_issues_truncate_at_matched_head_before_anchoring_superblock() {
        let cfg = Config::new(CLUSTER, 0, 1, 3, 5);
        let h1 = header(1, 0);
        let h2 = header(2, h1.hash());
        let boot = Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                view: 1,
                voted_view: 2,
                ..SuperblockState::default()
            }),
            area: None,
            batches: vec![
                Found {
                    first: 1,
                    header: Some(h1),
                    intact: true,
                    marked: false,
                },
                Found {
                    first: 2,
                    header: Some(h2),
                    intact: true,
                    marked: false,
                },
            ],
            repairs: true,
        };
        let mut out = Vec::new();
        let mut r = Replica::new(cfg, boot, 0, &mut out).expect("it starts");
        r.view = 2;
        r.log_view = 1;
        r.sync = Some(Sync {
            source: 2,
            exact: false,
            goal: Some(2),
            matched: 2,
            shown: 2,
            shown_hash: h2.hash(),
            asked: None,
            want: VecDeque::new(),
            answered: None,
            renewed: None,
        });
        assert_eq!(r.log.head(), 2);
        out.clear();
        r.declare(&mut out);
        let disk_ops: Vec<&DiskOp> = out
            .iter()
            .filter_map(|o| match o {
                Output::Disk(op) => Some(op),
                _ => None,
            })
            .collect();
        let trunc = disk_ops
            .iter()
            .position(|op| matches!(op, DiskOp::Truncate { after: 2 }));
        let sb = disk_ops
            .iter()
            .position(|op| op.superblock_state().is_some());
        assert!(trunc.is_some(), "missing Truncate {{ after: 2 }}: {out:?}");
        assert!(sb.is_some(), "missing Superblock: {out:?}");
        assert!(trunc < sb, "truncate must precede superblock: {out:?}");
        assert_eq!(r.log_view, 2);
    }

    #[test]
    fn on_headers_drops_asking_round_only_for_normal_primary_before_timeout() {
        let cfg = Config::new(CLUSTER, 0, 1, 3, 5);
        let election = cfg.election_timeout;
        let boot = Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                ..SuperblockState::default()
            }),
            area: None,
            batches: Vec::new(),
            repairs: true,
        };
        let mut out = Vec::new();
        let mut r = Replica::new(cfg, boot, 0, &mut out).expect("it starts");
        let commit = Body::Commit {
            commit: 0,
            commit_mem: 0,
            head: 0,
            round: 1,
        };
        r.receive(1, message(0, 0, commit), &mut out);
        assert_eq!(r.role(), Role::Backup);

        let since = 1 + 2 * election;
        r.tick(since, &mut out);
        let nonce = r.asking.expect("pre-vote round started").nonce;
        let before_timeout = since + election / 2;
        assert!(before_timeout + 3 < since + election);

        let empty_headers = |normal| Body::Headers {
            normal,
            log_view: 0,
            head: 0,
            head_hash: 0,
            after: 0,
            after_hash: 0,
            base: 0,
            base_hash: 0,
            headers: Vec::new(),
        };

        // Non-normal headers from the primary do not drop the round.
        r.receive(
            before_timeout,
            message(0, 0, empty_headers(false)),
            &mut out,
        );
        assert_eq!(r.asking.map(|a| a.nonce), Some(nonce));

        // Normal headers from a non-primary do not drop the round.
        r.receive(
            before_timeout + 1,
            message(2, 0, empty_headers(true)),
            &mut out,
        );
        assert_eq!(r.asking.map(|a| a.nonce), Some(nonce));

        // Normal headers from the primary in another view do not drop the round.
        r.receive(
            before_timeout + 2,
            message(0, 1, empty_headers(true)),
            &mut out,
        );
        assert_eq!(r.asking.map(|a| a.nonce), Some(nonce));

        // Normal headers from the primary in the current view drop the round immediately.
        r.receive(
            before_timeout + 3,
            message(0, 0, empty_headers(true)),
            &mut out,
        );
        assert!(r.asking.is_none(), "asking round dropped immediately");
        assert_eq!(r.role(), Role::Backup);

        // A stale yes for the dropped round before the timeout elapsed does not raise the view.
        let raised = r.counters.view_changes;
        r.receive(
            before_timeout + 4,
            message(2, 0, Body::PreVoteAnswer { nonce, yes: true }),
            &mut out,
        );
        assert_eq!((r.view, r.counters.view_changes), (0, raised));
    }

    #[test]
    fn probe_base_cuts_higher_run_when_lowest_run_has_unknown_base_hash() {
        let cfg = Config::new(CLUSTER, 0, 1, 3, 5);
        let timeout = cfg.request_timeout;
        let h1 = header(1, 0);
        let h2 = header(2, h1.hash());
        let h3 = header(3, h2.hash());
        let h4 = header(4, h3.hash());
        let h5 = header(5, h4.hash());
        let h6 = header(6, h5.hash());
        let h7 = header(7, h6.hash());
        let h8 = header(8, h7.hash());
        let found = |first, hdr: Option<BatchHeader>| Found {
            first,
            header: hdr,
            intact: hdr.is_some(),
            marked: false,
        };
        let make_replica = || {
            let boot = Boot {
                superblock: None,
                area: None,
                batches: vec![
                    found(3, None),
                    found(4, Some(h4)),
                    found(5, Some(h5)),
                    found(6, None),
                    found(8, Some(h8)),
                ],
                repairs: true,
            };
            let mut out = Vec::new();
            let mut r = Replica::new(cfg.clone(), boot, 0, &mut out).expect("it starts");
            r.status = Status::Normal;
            r.anchored = true;
            r.sb.recovering = false;
            r.sb_durable.recovering = false;
            r.sb.voted_view = 3;
            r.sb_durable.voted_view = 3;
            r.view = 3;
            r.log_view = 1;
            r.commit = 8;
            r.last_heard = 100;
            assert_eq!(r.base(), Lsn(2));
            assert_eq!(r.hash_at(Lsn(2)), None);
            assert!(r.probe_span().is_none(), "lowest run has unknown base hash");
            assert!(r.would_refuse(6), "run [6, 7] is uncut below commit");
            r
        };
        let asked_after = |out: &[Output], peer: u16, pos: u64| {
            out.iter().any(|o| {
                matches!(
                    o,
                    Output::Send { to, message }
                        if *to == peer && matches!(message.body, Body::HeadersRequest { after } if after == pos)
                )
            })
        };

        // Part A: refused base in `on_headers`, forged proof rejected and rate-limited, then proved.
        let mut r = make_replica();
        r.sync = Some(Sync {
            source: 0,
            exact: false,
            goal: Some(8),
            matched: 2,
            shown: 2,
            shown_hash: 0,
            asked: Some((2, 10)),
            want: VecDeque::new(),
            answered: None,
            renewed: None,
        });
        let mut out = Vec::new();
        r.receive(
            100,
            message(
                0,
                3,
                Body::Headers {
                    normal: true,
                    log_view: 1,
                    head: 8,
                    head_hash: h8.hash(),
                    after: 2,
                    after_hash: 0,
                    base: 6,
                    base_hash: h6.hash(),
                    headers: Vec::new(),
                },
            ),
            &mut out,
        );
        assert!(asked_after(&out, 0, 6), "direct probe starts at base 6");
        assert!(r.probe.as_ref().is_some_and(|p| p.base_only && !p.rejected));

        let bad_h7 = BatchHeader {
            body_crc: 999,
            ..header(7, h6.hash())
        };
        out.clear();
        r.receive(
            110,
            message(
                0,
                3,
                Body::Headers {
                    normal: true,
                    log_view: 1,
                    head: 8,
                    head_hash: h8.hash(),
                    after: 6,
                    after_hash: h6.hash(),
                    base: 6,
                    base_hash: h6.hash(),
                    headers: vec![MarkedHeader::plain(bad_h7)],
                },
            ),
            &mut out,
        );
        assert_eq!(r.counters.probed, 0);
        assert!(r.would_refuse(6));
        assert!(r.probe.as_ref().is_some_and(|p| p.base_only && p.rejected));

        // Before the request timeout elapses, another refused base does not re-probe immediately.
        out.clear();
        r.probe_base_start(110, 0, 6, h6.hash(), &mut out);
        assert!(!asked_after(&out, 0, 6), "rejected probe is rate-limited");

        let t2 = 100 + timeout;
        r.last_heard = t2;
        out.clear();
        r.tick(t2, &mut out);
        assert!(r.probe.is_none(), "rejected probe clears after timeout");

        if let Some(s) = r.sync.as_mut() {
            s.shown = 2;
            s.shown_hash = 0;
        }
        out.clear();
        r.receive(
            t2,
            message(
                0,
                3,
                Body::Headers {
                    normal: true,
                    log_view: 1,
                    head: 8,
                    head_hash: h8.hash(),
                    after: 2,
                    after_hash: 0,
                    base: 6,
                    base_hash: h6.hash(),
                    headers: Vec::new(),
                },
            ),
            &mut out,
        );
        assert!(asked_after(&out, 0, 6));

        out.clear();
        r.receive(
            t2 + 1,
            message(
                0,
                3,
                Body::Headers {
                    normal: true,
                    log_view: 1,
                    head: 8,
                    head_hash: h8.hash(),
                    after: 6,
                    after_hash: h6.hash(),
                    base: 6,
                    base_hash: h6.hash(),
                    headers: vec![MarkedHeader::plain(h7)],
                },
            ),
            &mut out,
        );
        assert!(r.probe.is_none());
        assert_eq!(r.counters.probed, 1);
        assert_eq!(r.hash_at(Lsn(6)), Some(h6.hash()));
        assert!(!r.would_refuse(6));
        let cut = r.batch_holding(Lsn(6)).expect("batch at 6");
        assert_eq!((cut.first, cut.last), (Lsn(6), Lsn(6)));

        // Part B: refused base in `on_repair` asks at `base - 1`, ignores `base <= after`, then proves.
        let mut r2 = make_replica();
        r2.fetch.insert(
            3,
            Fetch {
                hash: h3.hash(),
                kind: Kind::Replace,
                peer: 2,
                at: 50,
            },
        );
        out.clear();
        r2.receive(
            100,
            message(
                2,
                3,
                Body::Repair {
                    first: 3,
                    hash: h3.hash(),
                    base: 6,
                    frame: None,
                },
            ),
            &mut out,
        );
        assert!(asked_after(&out, 2, 5), "repair probe asks at base - 1");
        assert!(
            r2.probe
                .as_ref()
                .is_some_and(|p| p.base_only && p.start.is_none() && !p.rejected)
        );

        // A non-advancing answer must not feed the placeholder zero hash into `on_probe_headers`.
        let fake_h6 = header(6, 0);
        let fake_h7 = header(7, fake_h6.hash());
        out.clear();
        r2.receive(
            105,
            message(
                2,
                3,
                Body::Headers {
                    normal: true,
                    log_view: 1,
                    head: 8,
                    head_hash: h8.hash(),
                    after: 5,
                    after_hash: 0,
                    base: 5,
                    base_hash: 0,
                    headers: vec![MarkedHeader::plain(fake_h6), MarkedHeader::plain(fake_h7)],
                },
            ),
            &mut out,
        );
        assert!(
            r2.probe
                .as_ref()
                .is_some_and(|p| p.start.is_none() && !p.rejected)
        );
        assert_eq!(r2.counters.probed, 0);
        assert_eq!(r2.hash_at(Lsn(6)), None);

        // An advancing answer provides the real base hash, and the chained header proves the cut.
        out.clear();
        r2.receive(
            106,
            message(
                2,
                3,
                Body::Headers {
                    normal: true,
                    log_view: 1,
                    head: 8,
                    head_hash: h8.hash(),
                    after: 5,
                    after_hash: 0,
                    base: 6,
                    base_hash: h6.hash(),
                    headers: Vec::new(),
                },
            ),
            &mut out,
        );
        assert!(asked_after(&out, 2, 6));
        assert_eq!(
            r2.probe.as_ref().and_then(|p| p.start),
            Some((6, h6.hash(), 7, h7.hash()))
        );

        out.clear();
        r2.receive(
            107,
            message(
                2,
                3,
                Body::Headers {
                    normal: true,
                    log_view: 1,
                    head: 8,
                    head_hash: h8.hash(),
                    after: 6,
                    after_hash: h6.hash(),
                    base: 6,
                    base_hash: h6.hash(),
                    headers: vec![MarkedHeader::plain(h7)],
                },
            ),
            &mut out,
        );
        assert!(r2.probe.is_none());
        assert_eq!(r2.counters.probed, 1);
        assert_eq!(r2.hash_at(Lsn(6)), Some(h6.hash()));
        assert!(!r2.would_refuse(6));
    }

    #[test]
    fn want_cross_epoch_snapshot_preserves_progress_across_epoch_bumps() {
        let cfg = Config::new(CLUSTER, 0, 1, 3, 5);
        let boot = Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                ..SuperblockState::default()
            }),
            area: None,
            batches: Vec::new(),
            repairs: true,
        };
        let mut out = Vec::new();
        let mut r = Replica::new(cfg, boot, 0, &mut out).expect("it starts");
        let make_rec = |epoch: u32, q: u64, src_stint: u64| {
            let members = Members::from_vec(vec![
                crate::members::Member::new(0, src_stint, Vec::new()).expect("m0"),
                crate::members::Member::formation(1),
                crate::members::Member::formation(2),
            ])
            .expect("members");
            let rec = GroupRecord {
                epoch,
                q,
                hash: q.wrapping_mul(17),
                first_view: u64::from(epoch),
                members,
            };
            let mut raw = Vec::new();
            rec.encode(&mut raw);
            (rec, Bytes::from(raw))
        };

        let (rec1, raw1) = make_rec(1, 5, 0);
        r.want_cross_epoch_snapshot(10, 0, 5, rec1, raw1);
        let snap10 = SnapId {
            lsn: 10,
            total: 1000,
            base: 10,
            base_hash: 0xabc,
        };
        let t = r.transfer.as_mut().expect("transfer started");
        t.id = Some(snap10);
        t.written = 256;
        t.ahead.insert(320, Bytes::from_static(b"chunk"));

        // Higher epoch from same source and stint with id.base >= need keeps progress.
        let (rec2, raw2) = make_rec(2, 8, 0);
        r.want_cross_epoch_snapshot(20, 0, 8, rec2, raw2);
        let t = r.transfer.as_ref().expect("transfer preserved");
        assert_eq!(t.id, Some(snap10));
        assert_eq!(t.written, 256);
        assert_eq!(t.ahead.len(), 1);
        assert_eq!(t.need, 8);
        assert_eq!(t.notice.as_ref().map(|(rec, _)| rec.epoch), Some(2));

        // While installing, a higher epoch with q > id.base keeps the in-flight install
        // and retains the earlier notice so anchored adoption is not downgraded.
        r.transfer.as_mut().expect("transfer").installing = true;
        let (rec3, raw3) = make_rec(3, 12, 0);
        r.want_cross_epoch_snapshot(30, 0, 12, rec3.clone(), raw3.clone());
        let t = r.transfer.as_ref().expect("installing transfer preserved");
        assert!(t.installing);
        assert_eq!(t.id, Some(snap10));
        assert_eq!(t.written, 256);
        assert_eq!(t.need, 12);
        assert_eq!(t.notice.as_ref().map(|(rec, _)| rec.epoch), Some(2));

        // When not installing and id.base < need, the transfer restarts for the newer snapshot.
        r.transfer.as_mut().expect("transfer").installing = false;
        r.want_cross_epoch_snapshot(40, 0, 12, rec3, raw3);
        let t = r.transfer.as_ref().expect("transfer replaced");
        assert_eq!(t.id, None);
        assert_eq!(t.written, 0);
        assert_eq!(t.need, 12);
        assert_eq!(t.notice.as_ref().map(|(rec, _)| rec.epoch), Some(3));

        // Changing the source's stint while not installing replaces the transfer.
        r.transfer.as_mut().expect("transfer").written = 128;
        let (rec4, raw4) = make_rec(4, 12, 9);
        r.want_cross_epoch_snapshot(50, 0, 12, rec4.clone(), raw4.clone());
        let t = r.transfer.as_ref().expect("stint change replaced transfer");
        assert_eq!(t.written, 0);
        assert_eq!(t.notice.as_ref().map(|(rec, _)| rec.epoch), Some(4));

        // Switching to a different source replaces the transfer.
        r.transfer.as_mut().expect("transfer").written = 64;
        r.want_cross_epoch_snapshot(60, 2, 12, rec4, raw4);
        let t = r.transfer.as_ref().expect("new source replaced transfer");
        assert_eq!(t.source, 2);
        assert_eq!(t.written, 0);

        // Two unlisted source entries (`None` stint) must not alias across epoch bumps.
        let (rec5, raw5) = make_rec(5, 12, 9);
        r.want_cross_epoch_snapshot(70, 77, 12, rec5, raw5);
        r.transfer.as_mut().expect("unlisted transfer").written = 64;
        let (rec6, raw6) = make_rec(6, 12, 9);
        r.want_cross_epoch_snapshot(80, 77, 12, rec6, raw6);
        let t = r.transfer.as_ref().expect("unlisted transfer replaced");
        assert_eq!(t.written, 0);
        assert_eq!(t.notice.as_ref().map(|(rec, _)| rec.epoch), Some(6));
    }

    #[test]
    fn lower_epoch_listed_member_gets_full_snap_window_without_touching_view_deadline() {
        let mut cfg = Config::new(CLUSTER, 0, 1, 3, 5);
        cfg.snapshot_window = 3;
        cfg.snapshot_chunk = 64;
        cfg.fetch_window = 8;
        let h1 = header(1, 0);
        let boot = Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                view: 6,
                voted_view: 6,
                commit_lsn: Lsn(1),
                commit_chain_hash: h1.hash(),
                ..SuperblockState::default()
            }),
            area: None,
            batches: vec![Found {
                first: 1,
                header: Some(h1),
                intact: true,
                marked: false,
            }],
            repairs: true,
        };
        let mut out = Vec::new();
        let mut r = Replica::new(cfg, boot, 0, &mut out).expect("it starts");
        let members = Members::from_vec(vec![
            crate::members::Member::new(0, 5, Vec::new()).expect("m0"),
            crate::members::Member::formation(1),
            crate::members::Member::formation(2),
        ])
        .expect("members");
        r.record = GroupRecord {
            epoch: 2,
            q: 1,
            hash: h1.hash(),
            first_view: 4,
            members: members.clone(),
        };
        let mut raw = Vec::new();
        r.record.encode(&mut raw);
        r.notice_bytes = Bytes::from(raw);
        r.members = members;
        r.status = Status::ViewChange;
        r.view = 6;
        r.last_heard = 10;
        r.snapshot_saved(Lsn(1));

        let snap_req = |from: u16, stint: u64| Message {
            cluster_id: CLUSTER,
            partition: 0,
            from,
            epoch: 1,
            stint,
            view: 6,
            body: Body::SnapRequest {
                snap_lsn: 1,
                offset: 0,
            },
        };
        let count_reads = |out: &[Output]| {
            out.iter()
                .filter(|o| matches!(o, Output::Disk(DiskOp::SnapRead { .. })))
                .count()
        };

        // Listed member with matching stint from a lower epoch gets a full window
        // without updating `last_heard` or counting against `non_member_serving`.
        out.clear();
        r.receive(500, snap_req(0, 5), &mut out);
        assert_eq!(count_reads(&out), 3);
        assert_eq!(r.serving, 3);
        assert!(r.non_member_serving.is_empty());
        assert_eq!(r.last_heard, 10);

        // Same node with a mismatched stint is rejected with no disk read.
        out.clear();
        let mismatches = r.counters.stint_mismatches;
        r.receive(510, snap_req(0, 4), &mut out);
        assert_eq!(count_reads(&out), 0);
        assert_eq!(r.counters.stint_mismatches, mismatches + 1);
        assert_eq!(r.serving, 3);

        // An unlisted non-member remains capped to one in-flight snapshot read.
        out.clear();
        r.receive(520, snap_req(77, 0), &mut out);
        assert_eq!(count_reads(&out), 1);
        assert_eq!(r.serving, 4);
        assert_eq!(r.non_member_serving.get(&77), Some(&1));
        assert_eq!(r.last_heard, 10);
    }

    #[test]
    fn fence_view_resets_on_r10_entry_before_superblock_lands() {
        let cfg = Config::new(CLUSTER, 0, 1, 3, 21);
        let sb = SuperblockState {
            cluster_id: CLUSTER,
            view: 5,
            voted_view: 5,
            ..SuperblockState::default()
        };
        let boot = Boot {
            superblock: Some(sb),
            area: None,
            batches: Vec::new(),
            repairs: true,
        };
        let mut out = Vec::new();
        let mut r = Replica::new(cfg, boot, 0, &mut out).expect("it starts");
        assert_eq!(r.epoch(), 0);
        assert_eq!(r.durable_record.epoch, 0);
        assert_eq!(r.sb_durable.voted_view, 5);
        assert_eq!(r.fence_view(), 5);

        let rec1 = GroupRecord {
            epoch: 1,
            q: 1,
            hash: 0x1234,
            first_view: 0,
            members: Members::formation(3).expect("members"),
        };
        let raw1 = rec1.to_bytes();
        out.clear();
        r.begin_r10(100, rec1, raw1, MemberRole::Member, None, &mut out);

        assert_eq!(r.epoch(), 1);
        assert_eq!(r.durable_record.epoch, 0);
        assert_eq!(r.sb_durable.voted_view, 5);
        assert_eq!(
            r.fence_view(),
            0,
            "old epoch sb_durable.voted_view must not leak into new epoch fence_view"
        );
    }

    #[test]
    fn stalled_multi_replica_primary_steps_down_without_disk_ops_and_single_replica_stays_put() {
        // 1. Single-replica group (`!has_peers()`) stays primary when stalled.
        let cfg1 = Config::new(CLUSTER, 0, 0, 1, 17);
        let boot1 = Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                ..SuperblockState::default()
            }),
            area: None,
            batches: Vec::new(),
            repairs: true,
        };
        let mut out = Vec::new();
        let mut r1 = Replica::new(cfg1, boot1, 0, &mut out).expect("1-replica start");
        while let Some(op) = out.iter().find_map(|o| match o {
            Output::Disk(DiskOp::Superblock(_)) => Some(DiskDone::Done),
            _ => None,
        }) {
            out.clear();
            r1.disk_done(1, op, &mut out);
        }
        assert_eq!(r1.role(), Role::Primary);
        out.clear();
        r1.set_disk_stalled(100, true, &mut out);
        assert!(r1.is_disk_stalled());
        assert_eq!(r1.role(), Role::Primary);
        assert!(out.is_empty());

        // 2. 3-replica primary steps down to `(v + 1, ViewChange)` with zero
        //    `Output::Disk` items, fails open reads with `NotLeader`, refuses
        //    pre-votes while stalled, and flushes its deferred superblock once
        //    unstalled.
        let mut cfg3 = Config::new(CLUSTER, 0, 1, 3, 29);
        cfg3.scrub_interval = 10;
        let boot3 = Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                view: 0,
                voted_view: 0,
                ..SuperblockState::default()
            }),
            area: None,
            batches: Vec::new(),
            repairs: true,
        };
        out.clear();
        let mut r = Replica::new(cfg3, boot3, 0, &mut out).expect("3-replica start");
        out.clear();
        // Drive view change to view 1 where replica 1 is primary.
        r.start_view_change(10, 1, &mut out);
        assert!(
            out.iter()
                .any(|o| matches!(o, Output::Disk(DiskOp::Superblock(_))))
        );
        out.clear();
        r.disk_done(11, DiskDone::Done, &mut out);
        out.clear();
        r.receive(
            12,
            Message {
                cluster_id: CLUSTER,
                partition: 0,
                from: 0,
                epoch: 0,
                stint: 0,
                view: 1,
                body: Body::DoViewChange {
                    log_view: 0,
                    commit: 0,
                    head: 0,
                    head_hash: 0,
                    whole: true,
                    flags: 0,
                    q_rec: 0,
                    incarnation: 0,
                    incarnation_at: 0,
                },
            },
            &mut out,
        );
        // Complete anchoring superblock write for view 1.
        out.clear();
        r.disk_done(13, DiskDone::Done, &mut out);
        assert_eq!(r.role(), Role::Primary);
        assert_eq!(r.view(), 1);

        // Enqueue an open read before stalling.
        out.clear();
        r.read(20, 42, &mut out).expect("read accepted as primary");
        out.clear();

        // Transition to stalled: steps down to view 2 with zero DiskOps!
        r.set_disk_stalled(100, true, &mut out);
        assert!(r.is_disk_stalled());
        assert_eq!(r.view(), 2);
        assert_eq!(r.role(), Role::ViewChange);
        assert_eq!(r.counters().step_downs, 1);
        assert!(
            !out.iter().any(|o| matches!(o, Output::Disk(_))),
            "set_disk_stalled(true) must emit zero DiskOps: {out:?}"
        );
        assert!(out.iter().any(|o| matches!(
            o,
            Output::Role {
                view: 2,
                role: Role::ViewChange,
                ..
            }
        )));
        assert!(out.iter().any(|o| matches!(
            o,
            Output::ReadFailed { id: 42, refusal } if refusal.code == zr_core::RefusalCode::NotLeader
        )));

        // Ticking, receiving pre-votes, and attempting reads/submits while
        // stalled emit zero DiskOps and grant no pre-votes.
        out.clear();
        let err = r.read(110, 43, &mut out).expect_err("stalled must refuse");
        assert_eq!(err.code, zr_core::RefusalCode::NotLeader);
        r.tick(10_000_000_000, &mut out);
        assert!(
            !out.iter().any(|o| matches!(o, Output::Disk(_))),
            "tick while stalled must emit zero DiskOps: {out:?}"
        );
        assert!(
            !out.iter().any(|o| matches!(
                o,
                Output::Send {
                    message: Message {
                        body: Body::PreVote { .. }
                            | Body::StartViewChange
                            | Body::DoViewChange { .. },
                        ..
                    },
                    ..
                }
            )),
            "tick while stalled must not start elections or send view-change messages: {out:?}"
        );

        out.clear();
        r.receive(
            20_000_000_000,
            Message {
                cluster_id: CLUSTER,
                partition: 0,
                from: 2,
                epoch: 0,
                stint: 0,
                view: 2,
                body: Body::PreVote { nonce: 77 },
            },
            &mut out,
        );
        assert!(out.iter().any(|o| matches!(
            o,
            Output::Send {
                to: 2,
                message: Message {
                    body: Body::PreVoteAnswer {
                        nonce: 77,
                        yes: false
                    },
                    ..
                }
            }
        )));
        assert!(!out.iter().any(|o| matches!(o, Output::Disk(_))));

        // Unstalling flushes the deferred superblock write for view 2.
        out.clear();
        r.set_disk_stalled(20_000_000_100, false, &mut out);
        assert!(!r.is_disk_stalled());
        assert!(
            out.iter().any(|o| matches!(
                o,
                Output::Disk(DiskOp::Superblock(sb)) if sb.voted_view == 2
            )),
            "clearing disk_stalled must flush deferred superblock: {out:?}"
        );
    }

    #[test]
    fn without_primary_since_reports_lone_backup_and_stepped_down_primary() {
        let make = |replica: u16, seed: u64| {
            let cfg = Config::new(CLUSTER, 0, replica, 3, seed);
            let boot = Boot {
                superblock: Some(SuperblockState {
                    cluster_id: CLUSTER,
                    view: 0,
                    voted_view: 0,
                    ..SuperblockState::default()
                }),
                area: None,
                batches: Vec::new(),
                repairs: true,
            };
            let mut out = Vec::new();
            let r = Replica::new(cfg, boot, 0, &mut out).expect("3-replica start");
            (r, out)
        };

        // 1. Primary in view 1 reports None while normal and lists all 3 voting acks.
        let (mut p, mut out) = make(1, 41);
        out.clear();
        p.start_view_change(10, 1, &mut out);
        out.clear();
        p.disk_done(11, DiskDone::Done, &mut out);
        out.clear();
        p.receive(
            12,
            message(
                0,
                1,
                Body::DoViewChange {
                    log_view: 0,
                    commit: 0,
                    head: 0,
                    head_hash: 0,
                    whole: true,
                    flags: 0,
                    q_rec: 0,
                    incarnation: 0,
                    incarnation_at: 0,
                },
            ),
            &mut out,
        );
        out.clear();
        p.disk_done(13, DiskDone::Done, &mut out);
        assert_eq!(p.role(), Role::Primary);
        assert_eq!(p.without_primary_since(), None);
        assert_eq!(p.primary_commit_hint(), Lsn(0));
        let mut acks = Vec::new();
        p.member_acks(&mut acks);
        assert_eq!(acks, vec![(0, Lsn(0)), (1, Lsn(0)), (2, Lsn(0))]);

        // 2. Two peers stop; lone surviving backup hears a Commit at t=10 then
        //    stays in Status::Normal running Pre-Vote without hearing again.
        let (mut b, mut bout) = make(2, 42);
        let election = b.cfg.election_timeout;
        b.receive(
            10,
            message(
                0,
                0,
                Body::Commit {
                    commit: 5,
                    commit_mem: 5,
                    head: 5,
                    round: 1,
                },
            ),
            &mut bout,
        );
        assert_eq!(b.role(), Role::Backup);
        assert_eq!(b.without_primary_since(), Some(10));
        assert_eq!(b.primary_commit_hint(), Lsn(5));
        b.member_acks(&mut acks);
        assert!(acks.is_empty());
        b.tick(10 + 2 * election, &mut bout);
        assert!(b.asking.is_some(), "lone backup enters Pre-Vote");
        assert_eq!(b.status, Status::Normal);
        assert_eq!(b.without_primary_since(), Some(10));

        // 3. Stepped-down primary in Status::ViewChange reports left_normal_at.min(last_heard).
        out.clear();
        p.start_view_change(20, 2, &mut out);
        assert_eq!(p.role(), Role::ViewChange);
        let expected = p
            .left_normal_at
            .map_or(p.last_heard, |t| t.min(p.last_heard));
        assert_eq!(p.without_primary_since(), Some(expected));
        assert!(p.without_primary_since().is_some_and(|t| t <= 20));
        p.member_acks(&mut acks);
        assert!(acks.is_empty());

        // Stopped and retired replicas report None.
        p.status = Status::Stopped;
        assert_eq!(p.without_primary_since(), None);
        b.member_role = MemberRole::Retired;
        assert_eq!(b.without_primary_since(), None);
    }

    #[test]
    fn streaming_snapshots_skip_rewind_and_install_bypass_disk_fifo() {
        let mut cfg = Config::new(CLUSTER, 0, 1, 3, 42);
        cfg.snapshot_chunk = 16;
        cfg.snapshot_window = 2;
        let boot = Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                view: 0,
                voted_view: 0,
                ..SuperblockState::default()
            }),
            area: None,
            batches: Vec::new(),
            repairs: true,
        };
        let mut out = Vec::new();
        let mut r = Replica::new(cfg, boot, 0, &mut out).expect("replica starts");
        r.set_streaming_snapshots(true);
        r.ops.clear();
        out.clear();
        let mut snaps = Vec::new();

        r.want_snapshot(10, 0, 50);
        r.transfer_progress(10, &mut out);
        assert!(
            r.ops.is_empty(),
            "streaming mode must not touch log DiskOp FIFO"
        );
        let id = SnapId {
            lsn: 60,
            total: 128,
            base: 50,
            base_hash: 0xabc,
        };
        let chunk0 = Bytes::from_static(&[1u8; 16]);
        let chunk1 = Bytes::from_static(&[2u8; 16]);
        r.on_install_snap(11, 0, id, 0, crc32c(&chunk0), chunk0.clone());
        r.on_install_snap(11, 0, id, 16, crc32c(&chunk1), chunk1);
        r.transfer_progress(12, &mut out);
        r.take_snap_ops(&mut snaps);
        assert_eq!(snaps.len(), 1);
        let write_req = match &snaps[0] {
            SnapOp::Write {
                req_id,
                id: got,
                offset: 0,
                bytes,
            } => {
                assert_eq!(*got, id);
                assert_eq!(*bytes, chunk0);
                *req_id
            }
            other => panic!("expected SnapOp::Write, got {other:?}"),
        };
        assert!(r.ops.is_empty());

        // Jump forward over already-held runs (16..96): stale chunk at 16 must be dropped.
        snaps.clear();
        out.clear();
        r.snap_done(
            13,
            SnapDone::Written {
                req_id: write_req,
                id,
                outcome: SnapWriteOutcome::NeedOffset {
                    next_offset: 96,
                    skipped_bytes: 80,
                },
            },
            &mut out,
        );
        assert!(out.iter().any(|o| matches!(
            o,
            Output::Send {
                to: 0,
                message: Message {
                    body: Body::SnapRequest {
                        snap_lsn: 60,
                        offset: 96
                    },
                    ..
                }
            }
        )));
        let t = r.transfer.as_ref().expect("transfer active");
        assert!(t.skipped_held);
        assert!(t.ahead.is_empty());

        // Feed chunk at 96 -> ReadyToInstall -> SnapOp::Install.
        out.clear();
        let chunk96 = Bytes::from_static(&[3u8; 16]);
        r.on_install_snap(14, 0, id, 96, crc32c(&chunk96), chunk96);
        r.transfer_progress(14, &mut out);
        r.take_snap_ops(&mut snaps);
        let write_req2 = match &snaps[0] {
            SnapOp::Write {
                req_id, offset: 96, ..
            } => *req_id,
            other => panic!("expected SnapOp::Write at 96, got {other:?}"),
        };
        snaps.clear();
        out.clear();
        r.snap_done(
            15,
            SnapDone::Written {
                req_id: write_req2,
                id,
                outcome: SnapWriteOutcome::ReadyToInstall,
            },
            &mut out,
        );
        r.take_snap_ops(&mut snaps);
        let install_req = match &snaps[0] {
            SnapOp::Install { req_id, id: got } => {
                assert_eq!(*got, id);
                *req_id
            }
            other => panic!("expected SnapOp::Install, got {other:?}"),
        };

        // Install verification failure rewinds to offset 48.
        snaps.clear();
        out.clear();
        r.snap_done(
            16,
            SnapDone::Installed {
                req_id: install_req,
                id,
                outcome: SnapInstallOutcome::Rewind { next_offset: 48 },
            },
            &mut out,
        );
        assert!(out.iter().any(|o| matches!(
            o,
            Output::Send {
                to: 0,
                message: Message {
                    body: Body::SnapRequest {
                        snap_lsn: 60,
                        offset: 48
                    },
                    ..
                }
            }
        )));
        let t = r.transfer.as_ref().expect("transfer still active");
        assert!(!t.installing);
        assert_eq!(t.written, 48);
    }

    #[test]
    fn streaming_snapshots_refused_keeps_staging_and_step_up_cancels() {
        let mut cfg = Config::new(CLUSTER, 0, 1, 3, 43);
        cfg.snapshot_chunk = 16;
        cfg.snapshot_window = 2;
        let boot = Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                view: 0,
                voted_view: 0,
                ..SuperblockState::default()
            }),
            area: None,
            batches: Vec::new(),
            repairs: true,
        };
        let mut out = Vec::new();
        let mut r = Replica::new(cfg, boot, 0, &mut out).expect("replica starts");
        r.set_streaming_snapshots(true);
        out.clear();
        let mut snaps = Vec::new();
        let id = SnapId {
            lsn: 40,
            total: 64,
            base: 32,
            base_hash: 0x555,
        };
        let chunk = Bytes::from_static(&[9u8; 16]);

        // Transient Refused keeps staging metadata (no CancelReceive emitted).
        r.want_snapshot(10, 0, 32);
        r.on_install_snap(10, 0, id, 0, crc32c(&chunk), chunk.clone());
        r.transfer_progress(10, &mut out);
        r.take_snap_ops(&mut snaps);
        let req1 = match &snaps[0] {
            SnapOp::Write { req_id, .. } => *req_id,
            other => panic!("expected SnapOp::Write, got {other:?}"),
        };
        snaps.clear();
        out.clear();
        r.snap_done(
            11,
            SnapDone::Written {
                req_id: req1,
                id,
                outcome: SnapWriteOutcome::Refused,
            },
            &mut out,
        );
        r.take_snap_ops(&mut snaps);
        assert!(snaps.is_empty(), "Refused must not emit CancelReceive");
        assert!(r.transfer.is_none());

        // Resumed transfer hint jumps initial request offset directly to 32.
        r.set_resumed_transfer_hint(40, 32);
        r.want_snapshot(20, 0, 32);
        r.transfer_progress(20, &mut out);
        assert!(out.iter().any(|o| matches!(
            o,
            Output::Send {
                to: 0,
                message: Message {
                    body: Body::SnapRequest {
                        snap_lsn: 40,
                        offset: 32
                    },
                    ..
                }
            }
        )));
        r.on_install_snap(21, 0, id, 32, crc32c(&chunk), chunk);
        assert_eq!(r.transfer.as_ref().unwrap().written, 32);
        assert!(r.transfer.as_ref().unwrap().skipped_held);

        // Lost round after skipping held runs is exempt from request_timeout backoff.
        r.on_install_snap(
            22,
            0,
            SnapId {
                lsn: 40,
                total: 0,
                base: 0,
                base_hash: 0,
            },
            0,
            0,
            Bytes::new(),
        );
        assert_eq!(r.transfer.as_ref().unwrap().wait_until, 22);

        // Step-up to primary with id.lsn > commit cancels and emits CancelReceive (D377).
        r.transfer.as_mut().unwrap().id = Some(id);
        r.status = Status::Normal;
        r.view = 1; // replica 1 is primary of view 1 in a 3-node group
        r.commit = 10;
        r.transfer_progress(23, &mut out);
        r.take_snap_ops(&mut snaps);
        assert_eq!(snaps, vec![SnapOp::CancelReceive]);
        assert!(r.transfer.is_none());
    }

    #[test]
    fn snap_request_u64_max_offset_emits_at_most_one_read_without_overflow() {
        let mut cfg = Config::new(CLUSTER, 0, 0, 3, 5);
        cfg.snapshot_window = 4;
        cfg.snapshot_chunk = 64;
        let h1 = BatchHeader {
            view: 0,
            ..header(1, 0)
        };
        let boot = Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                view: 0,
                voted_view: 0,
                commit_lsn: Lsn(1),
                commit_chain_hash: h1.hash(),
                ..SuperblockState::default()
            }),
            area: None,
            batches: vec![Found {
                first: 1,
                header: Some(h1),
                intact: true,
                marked: false,
            }],
            repairs: true,
        };
        let mut out = Vec::new();
        let mut r = Replica::new(cfg, boot, 0, &mut out).expect("it starts");
        r.snapshot_saved(Lsn(1));

        let count_reads = |out: &[Output]| {
            out.iter()
                .filter(|o| matches!(o, Output::Disk(DiskOp::SnapRead { .. })))
                .count()
        };

        // Group member requesting offset = u64::MAX gets exactly 1 SnapRead and 1 serving slot.
        out.clear();
        r.receive(
            10,
            message(
                1,
                0,
                Body::SnapRequest {
                    snap_lsn: 0,
                    offset: u64::MAX,
                },
            ),
            &mut out,
        );
        assert_eq!(count_reads(&out), 1);
        assert_eq!(r.serving, 1);

        // Unlisted non-member routed through `serve_read_only` also gets 1 SnapRead and no leak.
        out.clear();
        r.receive(
            11,
            Message {
                cluster_id: CLUSTER,
                partition: 0,
                from: 77,
                epoch: 0,
                stint: 0,
                view: 0,
                body: Body::SnapRequest {
                    snap_lsn: 0,
                    offset: u64::MAX,
                },
            },
            &mut out,
        );
        assert_eq!(count_reads(&out), 1);
        assert_eq!(r.serving, 2);
        assert_eq!(r.non_member_serving.get(&77), Some(&1));

        // Near-boundary offset where k=0 fits and k=1 overflows breaks cleanly without leaking slots.
        out.clear();
        r.receive(
            12,
            message(
                2,
                0,
                Body::SnapRequest {
                    snap_lsn: 0,
                    offset: u64::MAX - 10,
                },
            ),
            &mut out,
        );
        assert_eq!(count_reads(&out), 1);
        assert_eq!(r.serving, 3);
    }

    #[test]
    fn arbitrary_wire_decoded_bodies_across_all_replica_statuses_do_not_panic() {
        struct SplitMix64(u64);
        impl SplitMix64 {
            fn next(&mut self) -> u64 {
                self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = self.0;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                z ^ (z >> 31)
            }
            fn pick_u64(&mut self, pool: &[u64]) -> u64 {
                let x = self.next();
                if x & 1 == 0 {
                    pool[(x as usize) % pool.len()]
                } else {
                    x
                }
            }
        }

        let bounds = [0u64, 1, u64::MAX - (1 << 20), u64::MAX - 1, u64::MAX];
        let mut rng = SplitMix64(0x436_5eed);
        let (_, batch_frame) = encoded_batch(2, 1, header(1, 0).hash());
        let batch_hdr = header(2, header(1, 0).hash());
        let valid_epoch = GroupRecord {
            epoch: 1,
            q: 2,
            hash: 0x1234,
            first_view: 3,
            members: Members::formation(3).expect("formation of 3"),
        }
        .to_bytes();

        let make_replica = |kind: u8| -> Replica {
            let mut cfg = Config::new(CLUSTER, 0, 0, 3, 5);
            cfg.snapshot_window = 4;
            cfg.snapshot_chunk = 64;
            let h1 = BatchHeader {
                view: 0,
                ..header(1, 0)
            };
            let sb = SuperblockState {
                cluster_id: CLUSTER,
                view: 0,
                voted_view: 0,
                commit_lsn: Lsn(1),
                commit_chain_hash: h1.hash(),
                ..SuperblockState::default()
            };
            let boot = Boot {
                superblock: (kind != 3).then_some(sb),
                area: None,
                batches: vec![Found {
                    first: 1,
                    header: Some(h1),
                    intact: true,
                    marked: false,
                }],
                repairs: true,
            };
            let mut out = Vec::new();
            let mut r = Replica::new(cfg, boot, 0, &mut out).expect("it starts");
            r.snapshot_saved(Lsn(1));
            match kind {
                0 => {
                    // Normal primary.
                    r.status = Status::Normal;
                    r.view = 0;
                    r.log_view = 0;
                    r.anchored = true;
                }
                1 => {
                    // Normal backup.
                    r.status = Status::Normal;
                    r.view = 1;
                    r.log_view = 0;
                    r.anchored = true;
                    r.sync = Some(r.new_sync(1, false));
                }
                2 => {
                    // ViewChange.
                    r.status = Status::ViewChange;
                }
                3 => {
                    // Recovering.
                    r.status = Status::Recovering;
                }
                4 => {
                    // Crossing.
                    let rec = GroupRecord {
                        epoch: 1,
                        q: 2,
                        hash: 0x1234,
                        first_view: 3,
                        members: Members::formation(3).expect("formation of 3"),
                    };
                    r.status = Status::Crossing;
                    r.crossing = Some(Crossing {
                        record: rec.clone(),
                        record_bytes: rec.to_bytes(),
                        source: (1, 0),
                        anchor_pos: 1,
                        anchor_hash: h1.hash(),
                        shown: 1,
                        shown_hash: h1.hash(),
                        headers: Vec::new(),
                        verified: false,
                        body_verified: false,
                        asked: None,
                        want: VecDeque::new(),
                        fetching: BTreeMap::new(),
                        check_view_only: false,
                    });
                }
                5 => {
                    // Stopped.
                    r.status = Status::Stopped;
                }
                6 => {
                    // Retired.
                    r.status = Status::Normal;
                    r.member_role = MemberRole::Retired;
                }
                _ => {
                    // Adopting.
                    let rec = GroupRecord {
                        epoch: 1,
                        q: 2,
                        hash: 0x1234,
                        first_view: 3,
                        members: Members::formation(3).expect("formation of 3"),
                    };
                    r.status = Status::Crossing;
                    r.adopting = Some(Adopting {
                        record: rec.clone(),
                        record_bytes: rec.to_bytes(),
                        new_role: MemberRole::Member,
                        commit_at: 1,
                        commit_hash: h1.hash(),
                        base_at: 0,
                        base_hash: 0,
                        clear_mark: false,
                        phase: AdoptPhase::Writing { sb_seq: 1 },
                        install_lsn: None,
                        stay_primary: false,
                    });
                }
            }
            r
        };

        let mut replicas: Vec<Replica> = (0..8u8).map(make_replica).collect();
        let mut wire = Vec::new();
        let mut out = Vec::new();
        let version = Versions::KNOWN.highest();

        for iter in 0..80u64 {
            let a = rng.pick_u64(&bounds);
            let b = rng.pick_u64(&bounds);
            let c = rng.pick_u64(&bounds);
            let d = rng.pick_u64(&bounds);
            let body = match iter % 20 {
                0 => Body::Prepare {
                    commit: a,
                    commit_mem: b,
                    want: (c % 4) as u8,
                    frame: batch_frame.clone(),
                },
                1 => Body::PrepareOk {
                    head: a,
                    hash: b,
                    round: c,
                    lease: d,
                    memory: a,
                    memory_hash: b,
                    low_water: c,
                    store: StorePosition::NONE,
                },
                2 => Body::Commit {
                    commit: a,
                    commit_mem: b,
                    head: c,
                    round: d,
                },
                3 => Body::StartViewChange,
                4 => Body::DoViewChange {
                    log_view: a,
                    commit: b,
                    head: c,
                    head_hash: d,
                    whole: iter & 1 == 0,
                    flags: 0,
                    q_rec: 0,
                    incarnation: 0,
                    incarnation_at: 0,
                },
                5 => Body::StartView {
                    commit: a,
                    head: b,
                    incarnation: 0,
                    incarnation_at: 0,
                },
                6 => Body::HeadersRequest { after: a },
                7 => Body::Headers {
                    normal: iter & 1 == 0,
                    log_view: a,
                    head: b,
                    head_hash: c,
                    after: d,
                    after_hash: a,
                    base: b,
                    base_hash: c,
                    headers: vec![MarkedHeader::plain(batch_hdr)],
                },
                8 => Body::RepairRequest { first: a, hash: b },
                9 => Body::Repair {
                    first: a,
                    hash: b,
                    base: c,
                    frame: (iter & 1 == 0).then(|| batch_frame.clone()),
                },
                10 => Body::Recovery { nonce: a },
                11 => Body::RecoveryResponse {
                    nonce: a,
                    commit: b,
                    head: c,
                    incarnation: 0,
                    incarnation_at: 0,
                    normal: iter & 1 == 0,
                    log_view: d,
                    head_hash: a,
                },
                12 => Body::InstallSnap {
                    snap_lsn: a.max(1),
                    total_len: u64::MAX,
                    base: b,
                    base_hash: c,
                    offset: u64::MAX - 4,
                    crc: crc32c(b"abcd"),
                    chunk: Bytes::from_static(b"abcd"),
                },
                13 => Body::SnapRequest {
                    snap_lsn: a,
                    offset: b,
                },
                14 => Body::PreVote { nonce: a },
                15 => Body::PreVoteAnswer {
                    nonce: a,
                    yes: iter & 1 == 0,
                },
                16 => Body::Epoch {
                    record: valid_epoch.clone(),
                },
                17 => Body::ArchiveSegRequest {
                    first_lsn: a.max(1),
                    incarnation: 0,
                    offset: b,
                    max_bytes: 64,
                    digest: [0u8; 32],
                },
                18 => Body::ArchiveSegReply {
                    first_lsn: a.max(1),
                    incarnation: 0,
                    total_len: 0,
                    offset: 0,
                    digest: [0u8; 32],
                    found: false,
                    chunk: Bytes::new(),
                },
                _ => Body::LowWater { low_water: a },
            };

            let raw_msg = Message {
                cluster_id: CLUSTER,
                partition: 0,
                from: 1,
                epoch: u32::from(iter % 20 == 16),
                stint: 0,
                view: 0,
                body,
            };
            wire.clear();
            raw_msg.encode_at(version, &mut wire).expect("body encodes");
            let decoded = Message::decode_at(version, &Bytes::copy_from_slice(&wire))
                .expect("encoded body decodes");

            for r in &mut replicas {
                out.clear();
                r.receive(100 + iter, decoded.clone(), &mut out);
                let mut targeted = decoded.clone();
                targeted.view = r.view;
                targeted.epoch = r.record.epoch;
                out.clear();
                r.receive(200 + iter, targeted, &mut out);
            }
        }

        // Also exercise `on_install_snap` end-offset saturation directly near `u64::MAX`.
        let mut r = make_replica(1);
        r.want_snapshot(1, 1, 1);
        let id = SnapId {
            lsn: 2,
            total: u64::MAX,
            base: 1,
            base_hash: header(1, 0).hash(),
        };
        if let Some(t) = r.transfer.as_mut() {
            t.id = Some(id);
            t.written = u64::MAX - 2;
        }
        let chunk = Bytes::from_static(b"x");
        r.on_install_snap(2, 1, id, u64::MAX - 2, crc32c(&chunk), chunk);
    }

    #[test]
    fn refused_group_marked_prepare_does_not_follow_or_truncate_with_empty_goal() {
        let cfg = Config::new(CLUSTER, 0, 1, 3, 5);
        let h1 = header(1, 0);
        let (h2, _) = encoded_batch(2, 1, h1.hash());
        let (h3, _) = encoded_batch(3, 1, h2.hash());
        let boot = Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                view: 1,
                voted_view: 1,
                commit_lsn: Lsn(1),
                commit_chain_hash: h1.hash(),
                ..SuperblockState::default()
            }),
            area: None,
            batches: vec![
                Found {
                    first: 1,
                    header: Some(h1),
                    intact: true,
                    marked: false,
                },
                Found {
                    first: 2,
                    header: Some(h2),
                    intact: true,
                    marked: false,
                },
                Found {
                    first: 3,
                    header: Some(h3),
                    intact: true,
                    marked: false,
                },
            ],
            repairs: true,
        };
        let mut out = Vec::new();
        let mut r = Replica::new(cfg, boot, 0, &mut out).expect("it starts");
        r.status = Status::Normal;
        r.view = 1;
        r.log_view = 1;
        r.anchored = true;
        r.sb_durable.view = 1;
        r.sb_durable.voted_view = 1;
        r.sb_durable.recovering = false;
        r.sync = Some(r.new_sync(1, false));
        assert_eq!(r.head(), Lsn(3));

        // Build a group-marked Prepare for view 2 (primary is node 2) with a valid batch
        // checksum but invalid epoch (9 != 1), so `validate_marked_frame` rejects it.
        let bad_entry = EntryBody {
            kind: ChangeKind::Add,
            epoch: 9,
            first_view: 2,
            members: Members::formation(3).expect("formation of 3"),
        };
        let mut marked_bytes = Vec::new();
        encode_group_entry_batch(
            &mut marked_bytes,
            4,
            2,
            h3.hash(),
            Timestamp(10),
            &bad_entry,
        )
        .expect("marked batch encodes");
        let frame = Bytes::from(marked_bytes);
        assert!(check_replica_batch_mark(&frame).is_ok());

        out.clear();
        r.receive(
            10,
            message(
                2,
                2,
                Body::Prepare {
                    commit: 1,
                    commit_mem: 1,
                    want: 0,
                    frame,
                },
            ),
            &mut out,
        );
        assert_eq!(r.counters().marked_refused, 1);
        assert_eq!(r.view(), 1);
        assert_eq!(r.head(), Lsn(3));
        assert!(
            !out.iter()
                .any(|o| matches!(o, Output::Disk(DiskOp::Truncate { .. }))),
            "refused Prepare must not truncate: {out:?}"
        );
        assert!(
            !out.iter()
                .any(|o| matches!(o, Output::Disk(DiskOp::Superblock(s)) if s.view == 2)),
            "refused Prepare must not anchor log_view 2: {out:?}"
        );

        // Now deliver Commit { commit: 1, commit_mem: 1, head: 4, round: 1 } in view 2:
        // backup enters view 2 with goal == Some(4), waiting to match through 4.
        out.clear();
        r.receive(
            11,
            message(
                2,
                2,
                Body::Commit {
                    commit: 1,
                    commit_mem: 1,
                    head: 4,
                    round: 1,
                },
            ),
            &mut out,
        );
        assert_eq!(r.view(), 2);
        assert_eq!(r.log_view, 1);
        assert_eq!(r.sync.as_ref().and_then(|s| s.goal), Some(4));
        assert!(
            !out.iter()
                .any(|o| matches!(o, Output::Disk(DiskOp::Truncate { .. }))),
            "must not truncate before matching head 4: {out:?}"
        );
        assert!(
            !out.iter()
                .any(|o| matches!(o, Output::Disk(DiskOp::Superblock(s)) if s.view == 2)),
            "must not anchor log_view 2 before matching head 4: {out:?}"
        );
        // Complete the vote superblock for view 2.
        for o in out.drain(..) {
            if matches!(o, Output::Disk(_)) {
                r.disk_done(12, DiskDone::Done, &mut Vec::new());
            }
        }
        assert_eq!(r.log_view, 1);

        // Supply headers and batch 4 so `matched` reaches 4; only then does `declare()`
        // truncate/anchor `log_view = 2`.
        let (h4, f4) = encoded_batch(4, 1, h3.hash());
        out.clear();
        r.receive(
            13,
            message(
                2,
                2,
                Body::Headers {
                    normal: true,
                    log_view: 2,
                    head: 4,
                    head_hash: h4.hash(),
                    after: 1,
                    after_hash: h1.hash(),
                    base: 0,
                    base_hash: 0,
                    headers: vec![
                        MarkedHeader::plain(h2),
                        MarkedHeader::plain(h3),
                        MarkedHeader::plain(h4),
                    ],
                },
            ),
            &mut out,
        );
        assert_eq!(r.log_view, 1, "still waiting for batch 4");
        out.clear();
        r.receive(
            14,
            message(
                2,
                2,
                Body::Repair {
                    first: 4,
                    hash: h4.hash(),
                    base: 0,
                    frame: Some(f4),
                },
            ),
            &mut out,
        );
        assert!(
            out.iter()
                .any(|o| matches!(o, Output::Disk(DiskOp::Truncate { after: 4 }))),
            "expected Truncate after 4 once matched reached 4: {out:?}"
        );
        assert!(
            out.iter()
                .any(|o| matches!(o, Output::Disk(DiskOp::Superblock(s)) if s.view == 2)),
            "expected log_view = 2 superblock once matched reached 4: {out:?}"
        );
        assert_eq!(r.log_view, 2);
    }

    #[test]
    fn backup_waits_for_voted_view_superblock_before_sending_in_new_view() {
        for mode in [QueryMode::Lease, QueryMode::Quorum] {
            for commit_head in [1u64, 3u64] {
                let mut cfg = Config::new(CLUSTER, 0, 1, 3, 5);
                cfg.query_mode = mode;
                let h1 = header(1, 0);
                let boot = Boot {
                    superblock: Some(SuperblockState {
                        cluster_id: CLUSTER,
                        view: 1,
                        voted_view: 1,
                        commit_lsn: Lsn(1),
                        commit_chain_hash: h1.hash(),
                        ..SuperblockState::default()
                    }),
                    area: None,
                    batches: vec![Found {
                        first: 1,
                        header: Some(h1),
                        intact: true,
                        marked: false,
                    }],
                    repairs: true,
                };
                let mut out = Vec::new();
                let mut r = Replica::new(cfg, boot, 0, &mut out).expect("it starts");
                r.status = Status::Normal;
                r.view = 1;
                r.log_view = 1;
                r.anchored = true;
                r.sb_durable.view = 1;
                r.sb_durable.voted_view = 1;
                r.sb_durable.recovering = false;
                r.sync = Some(r.new_sync(1, false));

                out.clear();
                r.receive(
                    10,
                    message(
                        2,
                        2,
                        Body::Commit {
                            commit: 1,
                            commit_mem: 1,
                            head: commit_head,
                            round: 1,
                        },
                    ),
                    &mut out,
                );
                assert!(
                    out.iter().any(
                        |o| matches!(o, Output::Disk(DiskOp::Superblock(s)) if s.voted_view == 2)
                    ),
                    "mode={mode:?} head={commit_head}: expected vote superblock for view 2: {out:?}"
                );
                assert!(
                    !out.iter()
                        .any(|o| matches!(o, Output::Send { message, .. } if message.view == 2)),
                    "mode={mode:?} head={commit_head}: must not send in view 2 before vote superblock lands: {out:?}"
                );

                // Complete the first (vote) superblock op and confirm expected sends fire immediately.
                // When commit_head == 1, declare() also queued Truncate + log_view Superblock behind it.
                let first_op = out
                    .iter()
                    .find_map(|o| match o {
                        Output::Disk(op) => Some(op),
                        _ => None,
                    })
                    .expect("expected vote superblock disk op");
                assert!(
                    matches!(first_op, DiskOp::Superblock(s) if s.voted_view == 2),
                    "mode={mode:?} head={commit_head}: first disk op must be vote superblock: {first_op:?}"
                );
                let expected_disk_ops = if commit_head == 1 { 3 } else { 1 };
                let disk_ops = out.iter().filter(|o| matches!(o, Output::Disk(_))).count();
                assert_eq!(disk_ops, expected_disk_ops);
                out.clear();
                r.disk_done(11, DiskDone::Done, &mut out);
                assert!(
                    out.iter().any(|o| matches!(
                        o,
                        Output::Send {
                            to: 2,
                            message: Message {
                                view: 2,
                                body: Body::PrepareOk { .. },
                                ..
                            }
                        }
                    )),
                    "mode={mode:?} head={commit_head}: expected PrepareOk in view 2 after vote superblock: {out:?}"
                );
                if commit_head == 3 {
                    assert!(
                        out.iter().any(|o| matches!(
                            o,
                            Output::Send {
                                to: 2,
                                message: Message {
                                    view: 2,
                                    body: Body::HeadersRequest { .. },
                                    ..
                                }
                            }
                        )),
                        "mode={mode:?} head={commit_head}: expected HeadersRequest in view 2 after vote superblock: {out:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn startup_truncates_only_uncommitted_incarnation_entry_above_durable_view() {
        let mut cfg = Config::new(CLUSTER, 0, 1, 3, 5);
        cfg.memory_acks = MemoryAcks::with_defaults(MemoryQuorum::Majority);
        let h1 = header(1, 0);
        let h2 = header(2, h1.hash());
        let inc_body = IncarnationBody {
            incarnation: 1,
            boundary: Lsn(2),
            hash: h2.hash(),
            decided_at: 1_700_000_000_000,
        };
        let mut inc_frame = Vec::new();
        encode_incarnation_entry_batch(
            &mut inc_frame,
            3,
            1, // view 1 > durable sb.view 0
            h2.hash(),
            Timestamp(1_700_000_000),
            inc_body,
        )
        .expect("incarnation batch encodes");
        let (h3, _) = check_replica_batch_mark(&inc_frame).expect("valid incarnation batch");
        let boot = Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                view: 0,
                voted_view: 1,
                commit_lsn: Lsn(2),
                commit_chain_hash: h2.hash(),
                ..SuperblockState::default()
            }),
            area: None,
            batches: vec![
                Found {
                    first: 1,
                    header: Some(h1),
                    intact: true,
                    marked: false,
                },
                Found {
                    first: 2,
                    header: Some(h2),
                    intact: true,
                    marked: false,
                },
                Found {
                    first: 3,
                    header: Some(h3),
                    intact: true,
                    marked: false,
                },
            ],
            repairs: true,
        };
        let mut out = Vec::new();
        let r = Replica::new_with_incarnations(
            cfg,
            boot,
            &[FoundIncarnation {
                first: 3,
                body: Some(inc_body),
            }],
            0,
            &mut out,
        )
        .expect("replica restarts cleanly");
        assert!(
            out.iter()
                .any(|o| matches!(o, Output::Disk(DiskOp::Truncate { after: 2 }))),
            "expected Truncate after 2 for uncommitted incarnation entry 3: {out:?}"
        );
        assert_eq!(r.head(), Lsn(2));
        assert_eq!(r.commit(), Lsn(2));
    }

    #[test]
    fn startup_after_epoch_change_never_truncates_old_epoch_incarnation_entry() {
        let members = Members::from_vec(vec![
            Member::formation(0),
            Member::formation(1),
            Member::formation(2),
        ])
        .expect("members");

        // Part 1: Direct post-epoch-change Boot with an old-epoch incarnation entry at
        // sb.commit_lsn < 3 <= record.q (5) whose batch view (4) exceeds sb.view (2).
        let h1 = header(1, 0);
        let h2 = header(2, h1.hash());
        let inc3 = IncarnationBody {
            incarnation: 1,
            boundary: Lsn(2),
            hash: h2.hash(),
            decided_at: 1_700_000_000_000,
        };
        let mut inc3_frame = Vec::new();
        let inc3_hash = encode_incarnation_entry_batch(
            &mut inc3_frame,
            3,
            4, // old epoch reached view 4 > new epoch first_view/sb.view 2
            h2.hash(),
            Timestamp(10),
            inc3,
        )
        .expect("inc3 encodes");
        let (h3, _) = check_replica_batch_mark(&inc3_frame).expect("valid inc3");
        let h4 = BatchHeader {
            first: Lsn(4),
            count: 1,
            view: 4,
            parent: inc3_hash,
            body_len: 0,
            body_crc: 0,
        };
        let rec = GroupRecord {
            epoch: 1,
            q: 5,
            hash: 0xfeed_face,
            first_view: 2,
            members: members.clone(),
        };
        let area = GroupArea {
            role: MemberRole::Member,
            mark: AreaMark::None,
            node: 1,
            stint: 0,
            record: rec,
        };
        let boot = Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                view: 2,
                voted_view: 2,
                commit_lsn: Lsn(1),
                commit_chain_hash: h1.hash(),
                incarnation: 1,
                incarnation_at: 1_700_000_000_000,
                ..SuperblockState::default()
            }),
            area: Some(area.to_arc()),
            batches: vec![
                Found {
                    first: 1,
                    header: Some(h1),
                    intact: true,
                    marked: false,
                },
                Found {
                    first: 2,
                    header: Some(h2),
                    intact: true,
                    marked: false,
                },
                Found {
                    first: 3,
                    header: Some(h3),
                    intact: true,
                    marked: false,
                },
                Found {
                    first: 4,
                    header: Some(h4),
                    intact: true,
                    marked: false,
                },
            ],
            repairs: true,
        };
        let mut out = Vec::new();
        let mut cfg = Config::new(CLUSTER, 0, 1, 3, 5);
        cfg.memory_acks = MemoryAcks::with_defaults(MemoryQuorum::Majority);
        let r = Replica::new_with_incarnations(
            cfg.clone(),
            boot,
            &[FoundIncarnation {
                first: 3,
                body: Some(inc3),
            }],
            0,
            &mut out,
        )
        .expect("post-epoch replica starts");
        assert!(
            !out.iter()
                .any(|o| matches!(o, Output::Disk(DiskOp::Truncate { .. }))),
            "must never truncate old-epoch incarnation entry <= record.q: {out:?}"
        );
        assert_eq!(r.head(), Lsn(4));

        // Part 2: Full epoch change (epoch 0 -> epoch 1) with committed incarnation entry <= q
        // and uncommitted incarnation entry > q cut during adoption, followed by restart.
        let mut epoch0_h1_parent = 0u64;
        let b1 = header(1, epoch0_h1_parent);
        epoch0_h1_parent = b1.hash();
        let inc2 = IncarnationBody {
            incarnation: 1,
            boundary: Lsn(1),
            hash: epoch0_h1_parent,
            decided_at: 1_700_000_000_100,
        };
        let mut inc2_frame = Vec::new();
        let inc2_hash = encode_incarnation_entry_batch(
            &mut inc2_frame,
            2,
            1,
            epoch0_h1_parent,
            Timestamp(20),
            inc2,
        )
        .expect("inc2 encodes");
        let (b2, _) = check_replica_batch_mark(&inc2_frame).expect("valid inc2");

        let entry_body = EntryBody {
            kind: ChangeKind::Add,
            epoch: 1,
            first_view: 2,
            members: members.clone(),
        };
        let mut q3_frame = Vec::new();
        let q3_hash =
            encode_group_entry_batch(&mut q3_frame, 3, 1, inc2_hash, Timestamp(30), &entry_body)
                .expect("q3 encodes");
        let (b3, _) = check_replica_batch_mark(&q3_frame).expect("valid q3");

        let inc4 = IncarnationBody {
            incarnation: 2,
            boundary: Lsn(3),
            hash: q3_hash,
            decided_at: 1_700_000_000_200,
        };
        let mut inc4_frame = Vec::new();
        encode_incarnation_entry_batch(&mut inc4_frame, 4, 1, q3_hash, Timestamp(40), inc4)
            .expect("inc4 encodes");
        let (b4, _) = check_replica_batch_mark(&inc4_frame).expect("valid inc4");

        let boot0 = Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                view: 1,
                voted_view: 1,
                commit_lsn: Lsn(2),
                commit_chain_hash: inc2_hash,
                incarnation: 1,
                incarnation_at: inc2.decided_at,
                ..SuperblockState::default()
            }),
            area: None,
            batches: vec![
                Found {
                    first: 1,
                    header: Some(b1),
                    intact: true,
                    marked: false,
                },
                Found {
                    first: 2,
                    header: Some(b2),
                    intact: true,
                    marked: false,
                },
                Found {
                    first: 3,
                    header: Some(b3),
                    intact: true,
                    marked: true,
                },
                Found {
                    first: 4,
                    header: Some(b4),
                    intact: true,
                    marked: false,
                },
            ],
            repairs: true,
        };
        out.clear();
        let mut live = Replica::new_with_incarnations(
            cfg.clone(),
            boot0,
            &[
                FoundIncarnation {
                    first: 2,
                    body: Some(inc2),
                },
                FoundIncarnation {
                    first: 4,
                    body: Some(inc4),
                },
            ],
            0,
            &mut out,
        )
        .expect("epoch 0 replica starts");
        assert_eq!(live.head(), Lsn(4));
        // Adopt epoch 1 at q = 3: truncates uncommitted incarnation entry 4, keeps 1..=3.
        let rec1 = entry_body.into_record(3, q3_hash);
        let raw1 = rec1.to_bytes();
        out.clear();
        live.begin_adoption(
            10,
            rec1,
            raw1,
            MemberRole::Member,
            3,
            q3_hash,
            false,
            None,
            &mut out,
        );
        assert!(
            out.iter()
                .any(|o| matches!(o, Output::Disk(DiskOp::Truncate { after: 3 }))),
            "adoption at q=3 must truncate uncommitted entry 4: {out:?}"
        );
        // Complete the Truncate op -> emits SuperblockWithArea.
        let mut adopted_sb = None;
        let mut adopted_area = None;
        for _ in 0..4 {
            let mut next_out = Vec::new();
            live.disk_done(11, DiskDone::Done, &mut next_out);
            for o in next_out {
                if let Output::Disk(DiskOp::SuperblockWithArea(s, a)) = o {
                    adopted_sb = Some(s);
                    adopted_area = Some(a);
                }
            }
            if adopted_sb.is_some() {
                break;
            }
        }
        let adopted_sb = adopted_sb.expect("adoption emitted SuperblockWithArea");
        let adopted_area = adopted_area.expect("adoption area bytes");
        assert_eq!(adopted_sb.commit_lsn, Lsn(3));

        // Restart from the adopted superblock, area, and kept batches 1..=3.
        out.clear();
        let restarted = Replica::new_with_incarnations(
            cfg,
            Boot {
                superblock: Some(adopted_sb),
                area: Some(adopted_area),
                batches: vec![
                    Found {
                        first: 1,
                        header: Some(b1),
                        intact: true,
                        marked: false,
                    },
                    Found {
                        first: 2,
                        header: Some(b2),
                        intact: true,
                        marked: false,
                    },
                    Found {
                        first: 3,
                        header: Some(b3),
                        intact: true,
                        marked: true,
                    },
                ],
                repairs: true,
            },
            &[FoundIncarnation {
                first: 2,
                body: Some(inc2),
            }],
            20,
            &mut out,
        )
        .expect("restarted epoch 1 replica starts");
        assert!(
            !out.iter()
                .any(|o| matches!(o, Output::Disk(DiskOp::Truncate { .. }))),
            "restart after epoch change must keep all committed batches 1..=3: {out:?}"
        );
        assert_eq!(restarted.head(), Lsn(3));
        assert_eq!(restarted.commit(), Lsn(3));
    }

    #[test]
    fn replica_boots_recovering_with_durable_area_when_superblock_withheld() {
        let members = Members::from_vec(vec![
            Member::new(0, 0, Vec::new()).expect("member 0"),
            Member::new(1, 0, Vec::new()).expect("member 1"),
            Member::new(4, 7, Vec::new()).expect("member 4"),
        ])
        .expect("members");
        let record = GroupRecord {
            epoch: 1,
            first_view: 1,
            q: 1,
            hash: 1,
            members,
        };
        let area = GroupArea {
            role: MemberRole::Member,
            mark: AreaMark::None,
            node: 4,
            stint: 7,
            record,
        };
        let mut area_bytes = Vec::new();
        area.encode(&mut area_bytes);
        let cfg = Config::new(CLUSTER, 0, 4, 3, 404);
        let mut out = Vec::new();
        let r = Replica::new_with_incarnations(
            cfg,
            Boot {
                superblock: None,
                area: Some(Arc::from(area_bytes)),
                batches: Vec::new(),
                repairs: true,
            },
            &[],
            0,
            &mut out,
        )
        .expect("node 4 with durable area boots recovering even when superblock is withheld");
        assert_eq!(r.role(), Role::Recovering);
        assert_eq!(r.epoch(), 1);
        assert_eq!(r.stint(), 7);
        assert!(r.has_durable_area);
        assert!(r.has_whole_record);
        assert!(!r.hint_only);
    }
}
