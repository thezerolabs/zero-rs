//! Non-blocking administration handle, published membership snapshots, and
//! dedicated runtime administration worker thread (`zr-rt-admin`).
//!
//! HTTP administration listeners execute on edge threads that must never block
//! on partition threads or disk I/O. Read requests (`GET /admin/node` and
//! `GET /admin/members/<partition>`) read published per-partition state directly
//! through [`AdminHandle`]. State-changing requests (`POST` join, change,
//! drop-change, drop-partition, forget, and new-group) enqueue an
//! [`AdminCommand`] onto a bounded queue without blocking and immediately return
//! a monotonic command number; the `zr-rt-admin` thread runs each command
//! asynchronously and records its [`AdminCommandStatus`] for polling.

use std::collections::VecDeque;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};

use zr_cluster::{
    AddressUse, ChangeAccepted, ChangeError, GroupRecord, IncarnationChange, JoinError,
    MemberAddress, MemberChange, MemberRole, Members, MembersInfo, NO_NODE, ReadOnlyFence, Role,
    TransferError, TransferStatus,
};
use zr_core::{Lsn, Nanos, PartitionId};

use crate::gossip::PlacementSnapshot;

/// Maximum number of membership administration commands allowed to wait in the
/// runtime admin queue at once before further submissions are refused as full.
pub const MAX_ADMIN_QUEUE: usize = 64;

/// Maximum number of completed command outcomes retained for status polling.
pub const KEPT_ADMIN_OUTCOMES: usize = 128;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Durable move/change record carried by a joining learner so concurrent moves
/// to the same target node never share or drop each other's learner.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct LearnerMove {
    /// Source member `(node, stint)` being replaced, or `None` for an `add`.
    pub replace: Option<(u16, u64)>,
}

/// Published metadata of a learner's durable move record.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LearnerMoveInfo {
    /// Move kind recorded at join (`replace: Some((node, stint))` or `None` for add).
    pub move_for: LearnerMove,
    /// Unix epoch timestamp in milliseconds when the learner joined.
    pub joined_at_ms: u64,
}

/// Expected registered change checked atomically on a partition's thread before
/// dropping a pending change registration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExpectedChange {
    /// Expect an `Add` registration naming `(node, stint)`.
    Add {
        /// Incoming node number.
        node: u16,
        /// Incoming member stint.
        stint: u64,
    },
    /// Expect a `Remove` registration naming `(node, stint)`.
    Remove {
        /// Node number being removed.
        node: u16,
        /// Stint of the member being removed.
        stint: u64,
    },
    /// Expect a `Replace` registration naming `(old_node, old_stint)` by `(new_node, new_stint)`.
    Replace {
        /// Node number being replaced.
        old_node: u16,
        /// Stint of the member being replaced.
        old_stint: u64,
        /// Replacement node number.
        new_node: u16,
        /// Replacement member stint.
        new_stint: u64,
    },
    /// Expect a `NewAddress` registration naming `(node, stint)`.
    NewAddress {
        /// Node number whose addresses are changing.
        node: u16,
        /// Stint of that member.
        stint: u64,
    },
    /// Expect any registration whose incoming learner is `(node, stint)`.
    Learner {
        /// Learner node number.
        node: u16,
        /// Learner stint.
        stint: u64,
    },
}

impl ExpectedChange {
    /// Returns whether `actual` matches this expected registration identity.
    pub fn matches(&self, actual: &MemberChange) -> bool {
        match (self, actual) {
            (Self::Add { node, stint }, MemberChange::Add(m)) => {
                m.node == *node && m.stint == *stint
            }
            (
                Self::Remove { node, stint },
                MemberChange::Remove {
                    node: an,
                    stint: as_,
                },
            ) => an == node && as_ == stint,
            (
                Self::Replace {
                    old_node,
                    old_stint,
                    new_node,
                    new_stint,
                },
                MemberChange::Replace {
                    old_node: aon,
                    old_stint: aos,
                    new,
                },
            ) => {
                aon == old_node
                    && aos == old_stint
                    && new.node == *new_node
                    && new.stint == *new_stint
            }
            (
                Self::NewAddress { node, stint },
                MemberChange::NewAddress {
                    node: an,
                    stint: as_,
                    ..
                },
            ) => an == node && as_ == stint,
            (Self::Learner { node, stint }, other) => other
                .learner()
                .is_some_and(|m| m.node == *node && m.stint == *stint),
            _ => false,
        }
    }

    /// Returns the incoming learner `(node, stint)` named by this expectation,
    /// if any.
    pub fn learner(&self) -> Option<(u16, u64)> {
        match *self {
            Self::Add { node, stint }
            | Self::Replace {
                new_node: node,
                new_stint: stint,
                ..
            }
            | Self::Learner { node, stint } => Some((node, stint)),
            Self::Remove { .. } | Self::NewAddress { .. } => None,
        }
    }
}

/// Published role of one partition on this node, for `GET /admin/node`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodePartitionRole {
    /// Partition index.
    pub partition: PartitionId,
    /// Role label (`"member"`, `"learner"`, or `"retired"`).
    pub role: &'static str,
}

/// Non-blocking snapshot of this node's identity and held partitions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminNodeSnapshot {
    /// Operator-assigned node number (`0..=65_534`).
    pub node: u16,
    /// Cluster identity.
    pub cluster_id: u64,
    /// Held partitions (active members, learners, and retired tombstones).
    pub partitions: Vec<NodePartitionRole>,
}

/// Active replica membership snapshot published by a partition's thread.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveMembers {
    /// Core membership summary (in-memory epoch record, role, mark, pending
    /// change, and open entry).
    pub info: MembersInfo,
    /// Epoch of the superblock pair last written and synced on disk, or `None`
    /// if no group area has been durably synced yet.
    pub durable_epoch: Option<u32>,
    /// Current consensus role (`Primary`, `Backup`, `ViewChange`, `Recovering`).
    pub consensus_role: Role,
    /// Current view within `info.record.epoch`.
    pub view: u64,
    /// Current leader node number, if known.
    pub leader: Option<u16>,
    /// Current leader's administration address (use 3) from `info.record`, if any.
    pub leader_admin: Option<String>,
    /// Learner's durable move record when `info.role == MemberRole::Learner`.
    pub learner_move: Option<LearnerMoveInfo>,
    /// Current committed position in memory.
    pub commit: u64,
    /// Current durable readable position on disk.
    pub readable: u64,
    /// Current durable held position on disk.
    pub held: u64,
    /// This node's advertised addresses by use (peer, client, admin).
    pub addresses: Vec<MemberAddress>,
    /// Whether every registered view on this partition is active, unskipped,
    /// and caught up to `commit` (and the replica is not still healing).
    pub views_live: bool,
    /// Names of registered views on this partition that are out of service or
    /// whose checkpoint lies behind the start of the local log (`D380`).
    pub skipped_views: Vec<String>,
    /// Whether every registered non-leader-only sink on this partition is
    /// active, uncut, unskipped, and caught up to `commit` (and the replica is
    /// not still healing).
    pub sinks_live: bool,
}

/// State of one partition slot on this node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PartitionSlotState {
    /// This node does not hold this partition.
    Empty,
    /// This node holds a retired tombstone for this partition.
    Retired {
        /// Stint this node held before retirement.
        stint: u64,
        /// Epoch record this node retired under.
        record: GroupRecord,
        /// Durable epoch of the retired superblock pair (equals `record.epoch`).
        durable_epoch: u32,
        /// Whether log and snapshot data have been removed while retaining the
        /// retired superblock pair.
        forgotten: bool,
    },
    /// This node runs an active replica (`Member` or `Learner`).
    Active(Box<ActiveMembers>),
}

/// Full operator-facing membership snapshot for one partition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartitionMembers {
    /// Partition index.
    pub partition: PartitionId,
    /// Cluster identity.
    pub cluster_id: u64,
    /// This node's number.
    pub node: u16,
    /// Current state of this partition slot on this node.
    pub state: PartitionSlotState,
}

impl PartitionMembers {
    /// Returns the in-memory epoch if this node holds the partition (active or retired).
    pub fn epoch(&self) -> Option<u32> {
        match &self.state {
            PartitionSlotState::Empty => None,
            PartitionSlotState::Retired { record, .. } => Some(record.epoch),
            PartitionSlotState::Active(a) => Some(a.info.record.epoch),
        }
    }

    /// Returns the epoch of the superblock pair last written and synced on disk.
    pub fn durable_epoch(&self) -> Option<u32> {
        match &self.state {
            PartitionSlotState::Empty => None,
            PartitionSlotState::Retired { durable_epoch, .. } => Some(*durable_epoch),
            PartitionSlotState::Active(a) => a.durable_epoch,
        }
    }

    /// Returns the active replica snapshot if this partition is running.
    pub fn active(&self) -> Option<&ActiveMembers> {
        match &self.state {
            PartitionSlotState::Active(a) => Some(a),
            PartitionSlotState::Empty | PartitionSlotState::Retired { .. } => None,
        }
    }
}

/// Outcome of a successful learner join on this node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinResult {
    /// Partition joined.
    pub partition: PartitionId,
    /// This node's number.
    pub node: u16,
    /// Non-zero membership stint assigned to this learner.
    pub stint: u64,
    /// This node's advertised addresses by use (peer, client, admin).
    pub addresses: Vec<MemberAddress>,
    /// Whether this node was already holding the matching learner.
    pub already_learner: bool,
    /// Durable move record stored for this learner.
    pub move_for: LearnerMove,
}

/// Outcome of a successful `forget` call on a retired partition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForgetResult {
    /// Partition forgotten.
    pub partition: PartitionId,
    /// Whether any log or snapshot data files were removed during this call.
    pub deleted_data: bool,
    /// Whether a retired superblock pair tombstone remains on disk.
    pub kept_tombstone: bool,
    /// Epoch of the retained retired tombstone, if any.
    pub epoch: Option<u32>,
}

/// Outcome of a successful live `new_group` formation call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewGroupResult {
    /// Partition formed.
    pub partition: PartitionId,
    /// Epoch formed (always `0`).
    pub epoch: u32,
    /// Ordered epoch-0 member list.
    pub members: Members,
    /// Whether the partition was already running at epoch 0 with this exact list.
    pub already_formed: bool,
}

/// Outcome of a successful view rebuild on this node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RebuildViewResult {
    /// Partition whose view was rebuilt.
    pub partition: PartitionId,
    /// Registered name of the rebuilt view.
    pub name: String,
    /// Checkpoint position reached after seeding and catching up.
    pub checkpoint: Lsn,
}

/// Outcome of a successful operator `accept_loss` waiver on this node.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct AcceptLossResult {
    /// Partition on which the volatile `accept_loss` waiver was recorded.
    pub partition: PartitionId,
    /// Local durable log head (`H`) at the waiver; volatile memory-acknowledged
    /// positions above the chosen quorum boundary in the closed incarnation may be lost.
    pub durable_head: Lsn,
    /// Local durable commit point at the waiver.
    pub commit: Lsn,
    /// Replica log incarnation after processing the waiver.
    pub incarnation: u32,
    /// Newly decided [`IncarnationChange`] when this replica was the view-change
    /// collector and immediately formed the new incarnation on this call.
    pub decided: Option<IncarnationChange>,
}

/// Why a membership administration operation was refused or failed.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MembershipError {
    /// Partition index is outside `0..partitions`.
    UnknownPartition(PartitionId),
    /// This node is not configured as a replication group.
    NotGrouped,
    /// The runtime is shutting down.
    ShuttingDown,
    /// This node does not hold an active replica of `partition`.
    NotHeld(PartitionId),
    /// The partition slot is busy transitioning or has failed.
    Busy(String),
    /// Core join validation refused the request.
    Join(JoinError),
    /// Core change or drop validation refused the request.
    Change {
        /// Underlying core refusal.
        error: ChangeError,
        /// Administration address of the leader named by `ChangeError::NotPrimary`,
        /// when known from the local epoch record.
        leader_admin: Option<String>,
    },
    /// Core leadership transfer validation refused the request.
    Transfer {
        /// Underlying leadership transfer refusal.
        error: TransferError,
        /// Current leader node number, when known locally.
        leader: Option<u16>,
        /// Administration address of `leader`, when known from the local epoch record.
        leader_admin: Option<String>,
    },
    /// A learner already exists on this node for a different move or add.
    ConflictingMove {
        /// Partition holding the conflicting learner.
        partition: PartitionId,
        /// This node's number.
        node: u16,
        /// Existing learner stint.
        existing_stint: u64,
        /// Source `(node, stint)` of the existing learner's move, or `None` for add.
        existing_replace: Option<(u16, u64)>,
        /// Unix epoch milliseconds when the existing learner joined.
        joined_at_ms: u64,
    },
    /// `drop_change` found a different registered change than expected.
    ChangeMismatch {
        /// Human-readable description of the mismatch.
        detail: String,
    },
    /// A learner drop was refused because a registered change or open entry
    /// names the learner, or the learner's move record or stint differs.
    DropRefused(String),
    /// A read-only fence or unfence request supplied a stale monotonic epoch.
    StaleFenceEpoch(String),
    /// This node already holds [`crate::GroupConfig::max_moves`] learner replicas.
    Overloaded(String),
    /// Configuration, validation, or storage failure.
    Invalid(String),
    /// Underlying I/O or runtime error.
    Failed(String),
}

impl MembershipError {
    /// Machine-readable reason tag for HTTP JSON responses.
    pub fn reason_code(&self) -> &'static str {
        match self {
            Self::UnknownPartition(_) => "unknown_partition",
            Self::NotGrouped => "not_grouped",
            Self::ShuttingDown => "shutting_down",
            Self::NotHeld(_) => "not_held",
            Self::Busy(_) => "busy",
            Self::Join(JoinError::AlreadyMember { .. }) => "already_member",
            Self::Join(JoinError::ListedInRecord { .. }) => "listed_in_record",
            Self::Join(JoinError::NewerEpoch { .. }) => "newer_epoch",
            Self::Join(JoinError::WrongNode { .. }) => "wrong_node",
            Self::Join(_) => "invalid_join",
            Self::Change {
                error: ChangeError::NotPrimary { .. },
                ..
            } => "not_primary",
            Self::Change {
                error: ChangeError::EntryOpen,
                ..
            } => "entry_open",
            Self::Change {
                error: ChangeError::HandedOut,
                ..
            } => "handed_out",
            Self::Change {
                error: ChangeError::AnotherInProgress,
                ..
            } => "another_in_progress",
            Self::Change {
                error: ChangeError::BlobsUnsupported,
                ..
            } => "blobs_unsupported",
            Self::Change {
                error: ChangeError::DropRefusedMember,
                ..
            } => "drop_refused_member",
            Self::Change {
                error: ChangeError::DropRefusedCounted { .. },
                ..
            } => "drop_refused_counted",
            Self::Change { .. } => "change_refused",
            Self::Transfer {
                error: TransferError::NotPrimary,
                ..
            } => "not_primary",
            Self::Transfer {
                error: TransferError::UnknownTarget,
                ..
            } => "unknown_target",
            Self::Transfer {
                error: TransferError::Busy,
                ..
            } => "busy",
            Self::Transfer {
                error: TransferError::ChangeInProgress,
                ..
            } => "change_in_progress",
            Self::Transfer {
                error: TransferError::ViewExhausted,
                ..
            } => "view_exhausted",
            Self::ConflictingMove { .. } => "conflicting_move",
            Self::ChangeMismatch { .. } => "change_mismatch",
            Self::DropRefused(_) => "drop_refused",
            Self::StaleFenceEpoch(_) => "stale_epoch",
            Self::Overloaded(_) => "overloaded",
            Self::Invalid(_) => "invalid",
            Self::Failed(_) => "failed",
        }
    }

    /// Returns `(leader_node, leader_admin_addr)` when this error is
    /// [`ChangeError::NotPrimary`] or [`TransferError::NotPrimary`].
    pub fn leader_hint(&self) -> (Option<u16>, Option<&str>) {
        match self {
            Self::Change {
                error: ChangeError::NotPrimary { leader },
                leader_admin,
            } => (*leader, leader_admin.as_deref()),
            Self::Transfer {
                error: TransferError::NotPrimary,
                leader,
                leader_admin,
            } => (*leader, leader_admin.as_deref()),
            _ => (None, None),
        }
    }
}

impl fmt::Display for MembershipError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownPartition(p) => write!(f, "no such partition {p}"),
            Self::NotGrouped => f.write_str("runtime is not part of a replication group"),
            Self::ShuttingDown => f.write_str("runtime is shutting down"),
            Self::NotHeld(p) => write!(
                f,
                "this node does not hold an active replica for partition {p}"
            ),
            Self::Busy(why)
            | Self::DropRefused(why)
            | Self::StaleFenceEpoch(why)
            | Self::Overloaded(why)
            | Self::Invalid(why)
            | Self::Failed(why) => f.write_str(why),
            Self::Join(e) => write!(f, "{e}"),
            Self::Change { error, .. } => write!(f, "{error}"),
            Self::Transfer { error, .. } => write!(f, "{error}"),
            Self::ConflictingMove {
                partition,
                node,
                existing_stint,
                existing_replace,
                joined_at_ms,
            } => match existing_replace {
                Some((from_node, from_stint)) => write!(
                    f,
                    "a learner of another move: from node {from_node} (stint {from_stint}), \
                     joined at {joined_at_ms}; finish that move, cancel it, or remove the \
                     learner (zr-ctl remove {partition} {node} --stint {existing_stint})"
                ),
                None => write!(
                    f,
                    "a learner of another change (add), joined at {joined_at_ms}; finish that \
                     add or remove the learner (zr-ctl remove {partition} {node} --stint \
                     {existing_stint})"
                ),
            },
            Self::ChangeMismatch { detail } => f.write_str(detail),
        }
    }
}

impl std::error::Error for MembershipError {}

/// Asynchronous administration command submitted to the runtime's
/// `zr-rt-admin` thread.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AdminCommand {
    /// Join this node as a learner of `partition` using `record` and durable
    /// `move_for`.
    Join {
        /// Target partition.
        partition: PartitionId,
        /// Current epoch record of the group.
        record: GroupRecord,
        /// Change/move record stored durably with the learner.
        move_for: LearnerMove,
    },
    /// Register a membership change on `partition`'s primary with `hold`.
    Change {
        /// Target partition.
        partition: PartitionId,
        /// Single-step membership change.
        change: MemberChange,
        /// Maximum head-hold duration in nanoseconds (`0..=MAX_CHANGE_HOLD`).
        hold: Nanos,
    },
    /// Drop a registered membership change on `partition`'s primary, checking
    /// `expected` atomically on the partition's thread when provided.
    DropChange {
        /// Target partition.
        partition: PartitionId,
        /// Expected change identity, or `None` to drop any pre-handout change.
        expected: Option<ExpectedChange>,
    },
    /// Stop and remove an unwanted learner partition on this node, checking
    /// optional `stint` and `expected_move` before dropping.
    DropPartition {
        /// Target partition.
        partition: PartitionId,
        /// Optional expected learner stint.
        stint: Option<u64>,
        /// Optional expected durable move record.
        expected_move: Option<LearnerMove>,
    },
    /// Delete data files of a retired partition while retaining its retired
    /// superblock pair tombstone, after confirming a voting majority of the
    /// next epoch durably recorded that epoch (or a newer one).
    Forget {
        /// Target partition.
        partition: PartitionId,
    },
    /// Delete data files of a retired partition while retaining its retired
    /// superblock pair tombstone, skipping the remote durable-epoch quorum
    /// check.
    ForgetForced {
        /// Target partition.
        partition: PartitionId,
    },
    /// Format and start an unformatted partition slot with an explicit epoch-0
    /// member list.
    NewGroup {
        /// Target partition.
        partition: PartitionId,
        /// Ordered epoch-0 member list (odd count, stint 0, including this node).
        members: Members,
    },
    /// Transfer leadership of `partition` to voting member `target`.
    TransferLeadership {
        /// Target partition.
        partition: PartitionId,
        /// Voting member node number to transfer leadership to.
        target: u16,
    },
    /// Rebuild a skipped or out-of-service view named `name` on `partition`.
    ///
    /// Peer transfers stream pages bounded by
    /// [`GroupConfig::with_view_transfer_max_bytes`](crate::GroupConfig::with_view_transfer_max_bytes)
    /// and a per-entry limit; larger views require raising that limit or using
    /// offline `zr-ctl view restore`.
    RebuildView {
        /// Target partition.
        partition: PartitionId,
        /// Registered view name.
        name: String,
    },
    /// Hard-fence `partition` (or every partition when `None`) into read-only
    /// mode at monotonic `epoch`.
    FenceReadOnly {
        /// Optional target partition (`None` fences every partition).
        partition: Option<PartitionId>,
        /// Monotonic fence epoch (`>= current_epoch`).
        epoch: u64,
    },
    /// Clear the read-only write fence on `partition` (or every partition when
    /// `None`) at strictly higher monotonic `epoch`.
    UnfenceReadOnly {
        /// Optional target partition (`None` unfences every partition).
        partition: Option<PartitionId>,
        /// Strictly higher monotonic epoch (`> current_epoch`).
        epoch: u64,
    },
    /// Record the operator's volatile `accept_loss` waiver on `partition` while
    /// out of normal status so a `restart_quorum` can open a new incarnation.
    AcceptLoss {
        /// Target partition.
        partition: PartitionId,
    },
}

/// Successful completion payload of an [`AdminCommand`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AdminOutcome {
    /// Result of [`AdminCommand::Join`].
    Joined(JoinResult),
    /// Result of [`AdminCommand::Change`].
    Changed(ChangeAccepted),
    /// Result of [`AdminCommand::DropChange`].
    DroppedChange(bool),
    /// Result of [`AdminCommand::DropPartition`].
    DroppedPartition(bool),
    /// Result of [`AdminCommand::Forget`].
    Forgotten(ForgetResult),
    /// Result of [`AdminCommand::NewGroup`].
    Formed(NewGroupResult),
    /// Result of [`AdminCommand::TransferLeadership`].
    TransferredLeadership {
        /// Partition whose leadership transfer was initiated or satisfied.
        partition: PartitionId,
        /// Transfer outcome reported by consensus.
        status: TransferStatus,
    },
    /// Result of [`AdminCommand::RebuildView`].
    RebuiltView(RebuildViewResult),
    /// Result of [`AdminCommand::FenceReadOnly`].
    FencedReadOnly {
        /// Monotonic epoch committed for the fence.
        epoch: u64,
        /// Committed `(partition, lsn)` positions.
        partitions: Vec<(PartitionId, Lsn)>,
    },
    /// Result of [`AdminCommand::UnfenceReadOnly`].
    UnfencedReadOnly {
        /// Strictly higher monotonic epoch committed for the unfence.
        epoch: u64,
        /// Committed `(partition, lsn)` positions.
        partitions: Vec<(PartitionId, Lsn)>,
    },
    /// Result of [`AdminCommand::AcceptLoss`].
    AcceptedLoss(AcceptLossResult),
}

/// Polling status of an asynchronous command submitted to [`AdminHandle`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdminCommandStatus {
    /// Queued or executing on `zr-rt-admin`.
    Pending,
    /// Completed successfully.
    Done(AdminOutcome),
    /// Refused or failed.
    Refused(MembershipError),
    /// Command id was never issued.
    Unknown,
    /// Command id completed earlier and was evicted past [`KEPT_ADMIN_OUTCOMES`].
    Gone,
}

/// Error returned immediately when submitting to [`AdminHandle`] fails without
/// queuing.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AdminQueueError {
    /// The bounded queue already holds [`MAX_ADMIN_QUEUE`] waiting commands.
    Full,
    /// The runtime administration thread has stopped.
    Stopped,
}

impl fmt::Display for AdminQueueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Full => f.write_str("too many administration commands are already queued"),
            Self::Stopped => f.write_str("the runtime administration thread has stopped"),
        }
    }
}

impl std::error::Error for AdminQueueError {}

/// Per-partition published membership state read lock-free or via a cold
/// per-partition mutex that never contends with the command/query hot path.
struct PublishedSlot {
    /// Structural snapshot updated on membership/role/pending transitions.
    state: Mutex<PartitionSlotState>,
    /// Lock-free hot positions updated by the partition thread without locking.
    commit: AtomicU64,
    readable: AtomicU64,
    held: AtomicU64,
}

impl PublishedSlot {
    fn new(initial: PartitionSlotState) -> Self {
        let (commit, readable, held) = match &initial {
            PartitionSlotState::Active(a) => (a.commit, a.readable, a.held),
            PartitionSlotState::Empty | PartitionSlotState::Retired { .. } => (0, 0, 0),
        };
        Self {
            state: Mutex::new(initial),
            commit: AtomicU64::new(commit),
            readable: AtomicU64::new(readable),
            held: AtomicU64::new(held),
        }
    }
}

type FollowerStateReader =
    Arc<dyn Fn(PartitionId, Lsn, bool) -> (bool, Vec<String>, bool) + Send + Sync>;

/// Non-blocking published state for all partitions of a replication group node.
pub(crate) struct PublishedNode {
    node: u16,
    cluster_id: u64,
    slots: Vec<PublishedSlot>,
    /// Node's own advertised addresses (configured via `GroupConfig` plus
    /// optional listener addresses attached when `Server` binds).
    own_addresses: Mutex<Vec<MemberAddress>>,
    /// Non-blocking reader for the node's live [`PlacementSnapshot`].
    placement_reader: OnceLock<Arc<dyn Fn() -> PlacementSnapshot + Send + Sync>>,
    /// Non-blocking reader for per-partition published [`ReadOnlyFence`] state.
    fence_reader: OnceLock<Arc<dyn Fn(PartitionId) -> Option<ReadOnlyFence> + Send + Sync>>,
    /// Non-blocking reader for per-partition `(views_live, skipped_views, sinks_live)`.
    follower_state_reader: OnceLock<FollowerStateReader>,
}

impl PublishedNode {
    pub(crate) fn new(
        node: u16,
        cluster_id: u64,
        partitions: usize,
        own_addresses: Vec<MemberAddress>,
    ) -> Self {
        let slots = (0..partitions)
            .map(|_| PublishedSlot::new(PartitionSlotState::Empty))
            .collect();
        Self {
            node,
            cluster_id,
            slots,
            own_addresses: Mutex::new(own_addresses),
            placement_reader: OnceLock::new(),
            fence_reader: OnceLock::new(),
            follower_state_reader: OnceLock::new(),
        }
    }

    pub(crate) fn set_placement_reader(
        &self,
        reader: Arc<dyn Fn() -> PlacementSnapshot + Send + Sync>,
    ) {
        let _ = self.placement_reader.set(reader);
    }

    pub(crate) fn placement_snapshot(&self) -> Option<PlacementSnapshot> {
        self.placement_reader.get().map(|f| f())
    }

    pub(crate) fn set_fence_reader(
        &self,
        reader: Arc<dyn Fn(PartitionId) -> Option<ReadOnlyFence> + Send + Sync>,
    ) {
        let _ = self.fence_reader.set(reader);
    }

    pub(crate) fn read_only_fence(&self, partition: PartitionId) -> Option<ReadOnlyFence> {
        self.fence_reader.get().and_then(|f| f(partition))
    }

    pub(crate) fn set_follower_state_reader(&self, reader: FollowerStateReader) {
        let _ = self.follower_state_reader.set(reader);
    }

    pub(crate) fn node(&self) -> u16 {
        self.node
    }

    pub(crate) fn cluster_id(&self) -> u64 {
        self.cluster_id
    }

    pub(crate) fn partitions(&self) -> u32 {
        self.slots.len() as u32
    }

    pub(crate) fn own_addresses(&self) -> Vec<MemberAddress> {
        lock(&self.own_addresses).clone()
    }

    /// Fills any unset [`AddressUse`] entries from `candidates` without
    /// overriding addresses already configured for the same use.
    pub(crate) fn seed_own_addresses(&self, candidates: &[MemberAddress]) {
        let mut addrs = lock(&self.own_addresses);
        for cand in candidates {
            if !addrs.iter().any(|a| a.use_kind == cand.use_kind) {
                addrs.push(cand.clone());
            }
        }
    }

    /// Fills any unset [`AddressUse::Client`] or [`AddressUse::Admin`] address
    /// from bound server listeners without overriding addresses already
    /// explicitly configured on [`crate::GroupConfig`].
    pub(crate) fn set_listener_addresses(&self, client: Option<String>, admin: Option<String>) {
        let mut addrs = lock(&self.own_addresses);
        if let Some(addr) = client
            && !addrs.iter().any(|a| a.use_kind == AddressUse::Client)
            && let Ok(ma) = MemberAddress::new(AddressUse::Client, addr)
        {
            addrs.push(ma);
        }
        if let Some(addr) = admin
            && !addrs.iter().any(|a| a.use_kind == AddressUse::Admin)
            && let Ok(ma) = MemberAddress::new(AddressUse::Admin, addr)
        {
            addrs.push(ma);
        }
    }

    pub(crate) fn set_slot(&self, partition: PartitionId, state: PartitionSlotState) {
        let Some(slot) = self.slots.get(partition as usize) else {
            return;
        };
        if let PartitionSlotState::Active(a) = &state {
            slot.commit.store(a.commit, Ordering::Release);
            slot.readable.store(a.readable, Ordering::Release);
            slot.held.store(a.held, Ordering::Release);
        } else {
            slot.commit.store(0, Ordering::Release);
            slot.readable.store(0, Ordering::Release);
            slot.held.store(0, Ordering::Release);
        }
        *lock(&slot.state) = state;
    }

    /// Lock-free update of a running replica's log positions.
    pub(crate) fn set_positions(
        &self,
        partition: PartitionId,
        commit: u64,
        readable: u64,
        held: u64,
    ) {
        let Some(slot) = self.slots.get(partition as usize) else {
            return;
        };
        slot.commit.store(commit, Ordering::Release);
        slot.readable.store(readable, Ordering::Release);
        slot.held.store(held, Ordering::Release);
    }

    pub(crate) fn node_snapshot(&self) -> AdminNodeSnapshot {
        let mut partitions = Vec::new();
        for (idx, slot) in self.slots.iter().enumerate() {
            let role = match &*lock(&slot.state) {
                PartitionSlotState::Empty => continue,
                PartitionSlotState::Retired { .. } => "retired",
                PartitionSlotState::Active(a) => match a.info.role {
                    MemberRole::Member => "member",
                    MemberRole::Learner => "learner",
                    MemberRole::Retired => "retired",
                },
            };
            partitions.push(NodePartitionRole {
                partition: idx as PartitionId,
                role,
            });
        }
        AdminNodeSnapshot {
            node: self.node,
            cluster_id: self.cluster_id,
            partitions,
        }
    }

    pub(crate) fn learner_count(&self, except: Option<PartitionId>) -> usize {
        let mut count = 0usize;
        for (idx, slot) in self.slots.iter().enumerate() {
            if except == Some(idx as PartitionId) {
                continue;
            }
            if let PartitionSlotState::Active(a) = &*lock(&slot.state)
                && a.info.role == MemberRole::Learner
            {
                count += 1;
            }
        }
        count
    }

    pub(crate) fn members(&self, partition: PartitionId) -> Option<PartitionMembers> {
        let slot = self.slots.get(partition as usize)?;
        let mut state = lock(&slot.state).clone();
        if let PartitionSlotState::Active(a) = &mut state {
            a.commit = slot.commit.load(Ordering::Acquire);
            a.readable = slot.readable.load(Ordering::Acquire);
            a.held = slot.held.load(Ordering::Acquire);
            a.addresses = self.own_addresses();
            if let Some(reader) = self.follower_state_reader.get() {
                let healing = a.info.mark == zr_cluster::AreaMark::Healing;
                let (views_live, skipped_views, sinks_live) =
                    reader(partition, Lsn(a.commit), healing);
                a.views_live = views_live;
                a.skipped_views = skipped_views;
                a.sinks_live = sinks_live;
            }
        }
        Some(PartitionMembers {
            partition,
            cluster_id: self.cluster_id,
            node: self.node,
            state,
        })
    }
}

#[derive(Default)]
struct QueueState {
    next_id: u64,
    running: Option<u64>,
    waiting: VecDeque<(u64, AdminCommand)>,
    outcomes: VecDeque<(u64, Result<AdminOutcome, MembershipError>)>,
    stop: bool,
    exited: bool,
}

/// Bounded queue and outcome ring shared between [`AdminHandle`] and the
/// runtime's `zr-rt-admin` thread.
pub(crate) struct AdminQueue {
    state: Mutex<QueueState>,
    wake: Condvar,
    stopped: AtomicBool,
}

impl AdminQueue {
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new(QueueState::default()),
            wake: Condvar::new(),
            stopped: AtomicBool::new(false),
        }
    }

    pub(crate) fn submit(&self, cmd: AdminCommand) -> Result<u64, AdminQueueError> {
        if self.stopped.load(Ordering::Acquire) {
            return Err(AdminQueueError::Stopped);
        }
        let mut q = lock(&self.state);
        if q.stop || q.exited {
            return Err(AdminQueueError::Stopped);
        }
        if q.waiting.len() >= MAX_ADMIN_QUEUE {
            return Err(AdminQueueError::Full);
        }
        q.next_id += 1;
        let id = q.next_id;
        q.waiting.push_back((id, cmd));
        drop(q);
        self.wake.notify_all();
        Ok(id)
    }

    pub(crate) fn status(&self, id: u64) -> AdminCommandStatus {
        if id == 0 {
            return AdminCommandStatus::Unknown;
        }
        let q = lock(&self.state);
        if id > q.next_id {
            return AdminCommandStatus::Unknown;
        }
        if let Some((_, res)) = q.outcomes.iter().find(|(n, _)| *n == id) {
            return match res {
                Ok(out) => AdminCommandStatus::Done(out.clone()),
                Err(err) => AdminCommandStatus::Refused(err.clone()),
            };
        }
        if q.running == Some(id) || q.waiting.iter().any(|(n, _)| *n == id) {
            if q.exited {
                return AdminCommandStatus::Refused(MembershipError::ShuttingDown);
            }
            return AdminCommandStatus::Pending;
        }
        AdminCommandStatus::Gone
    }

    pub(crate) fn next_job(&self) -> Option<(u64, AdminCommand)> {
        let mut q = lock(&self.state);
        while !q.stop && q.waiting.is_empty() {
            q = self.wake.wait(q).unwrap_or_else(PoisonError::into_inner);
        }
        if q.stop {
            return None;
        }
        let job = q.waiting.pop_front()?;
        q.running = Some(job.0);
        Some(job)
    }

    pub(crate) fn complete(&self, id: u64, result: Result<AdminOutcome, MembershipError>) {
        let mut q = lock(&self.state);
        if q.running == Some(id) {
            q.running = None;
        }
        if q.outcomes.len() >= KEPT_ADMIN_OUTCOMES {
            q.outcomes.pop_front();
        }
        q.outcomes.push_back((id, result));
    }

    pub(crate) fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        let mut q = lock(&self.state);
        q.stop = true;
        drop(q);
        self.wake.notify_all();
    }

    pub(crate) fn mark_exited(&self) {
        self.stopped.store(true, Ordering::Release);
        let mut q = lock(&self.state);
        q.exited = true;
        if let Some(id) = q.running.take() {
            if q.outcomes.len() >= KEPT_ADMIN_OUTCOMES {
                q.outcomes.pop_front();
            }
            q.outcomes
                .push_back((id, Err(MembershipError::ShuttingDown)));
        }
        while let Some((id, _)) = q.waiting.pop_front() {
            if q.outcomes.len() >= KEPT_ADMIN_OUTCOMES {
                q.outcomes.pop_front();
            }
            q.outcomes
                .push_back((id, Err(MembershipError::ShuttingDown)));
        }
        drop(q);
        self.wake.notify_all();
    }
}

/// Non-blocking handle to a replication group runtime's administration
/// subsystem.
///
/// Safe to hold on HTTP edge threads: every read answers immediately from
/// published state without touching partition threads or disk, and every
/// mutation queues work onto the runtime's `zr-rt-admin` thread and returns a
/// command number immediately.
#[derive(Clone)]
pub struct AdminHandle {
    published: Arc<PublishedNode>,
    queue: Arc<AdminQueue>,
}

impl fmt::Debug for AdminHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminHandle")
            .field("node", &self.published.node())
            .field("cluster_id", &self.published.cluster_id())
            .field("partitions", &self.published.partitions())
            .finish()
    }
}

impl AdminHandle {
    pub(crate) fn new(published: Arc<PublishedNode>, queue: Arc<AdminQueue>) -> Self {
        Self { published, queue }
    }

    /// Operator-assigned node number (`0..=65_534`, or `None` when reserved).
    pub fn node(&self) -> Option<u16> {
        let n = self.published.node();
        (n != NO_NODE).then_some(n)
    }

    /// Cluster identity of this replication group node.
    pub fn cluster_id(&self) -> u64 {
        self.published.cluster_id()
    }

    /// Number of partition slots configured on this runtime.
    pub fn partitions(&self) -> u32 {
        self.published.partitions()
    }

    /// Non-blocking snapshot of this node's identity and held partitions.
    pub fn node_snapshot(&self) -> AdminNodeSnapshot {
        self.published.node_snapshot()
    }

    /// Non-blocking snapshot of `partition`'s published membership state, or
    /// `None` when `partition` is out of range.
    pub fn members(&self, partition: PartitionId) -> Option<PartitionMembers> {
        self.published.members(partition)
    }

    /// Advertised addresses currently known for this node.
    pub fn own_addresses(&self) -> Vec<MemberAddress> {
        self.published.own_addresses()
    }

    /// Fills any unset client or administration listener addresses discovered
    /// when a server binds its sockets, without overriding addresses already
    /// configured on [`crate::GroupConfig`].
    pub fn set_listener_addresses(&self, client: Option<String>, admin: Option<String>) {
        self.published.set_listener_addresses(client, admin);
    }

    /// Non-blocking snapshot of this node's live placement gossip table, if
    /// placement gossip is active on this node.
    pub fn placement(&self) -> Option<PlacementSnapshot> {
        self.published.placement_snapshot()
    }

    /// Non-blocking snapshot of `partition`'s published [`ReadOnlyFence`]
    /// state, or `None` when `partition` is out of range.
    pub fn read_only_fence(&self, partition: PartitionId) -> Option<ReadOnlyFence> {
        self.published.read_only_fence(partition)
    }

    /// Queues an asynchronous administration command on the runtime's
    /// `zr-rt-admin` thread without blocking, returning its command number.
    pub fn submit(&self, command: AdminCommand) -> Result<u64, AdminQueueError> {
        self.queue.submit(command)
    }

    /// Convenience helper queuing [`AdminCommand::FenceReadOnly`].
    pub fn fence_read_only(
        &self,
        partition: Option<PartitionId>,
        epoch: u64,
    ) -> Result<u64, AdminQueueError> {
        self.submit(AdminCommand::FenceReadOnly { partition, epoch })
    }

    /// Convenience helper queuing [`AdminCommand::UnfenceReadOnly`].
    pub fn unfence_read_only(
        &self,
        partition: Option<PartitionId>,
        epoch: u64,
    ) -> Result<u64, AdminQueueError> {
        self.submit(AdminCommand::UnfenceReadOnly { partition, epoch })
    }

    /// Convenience helper queuing [`AdminCommand::TransferLeadership`].
    pub fn transfer_leadership(
        &self,
        partition: PartitionId,
        target: u16,
    ) -> Result<u64, AdminQueueError> {
        self.submit(AdminCommand::TransferLeadership { partition, target })
    }

    /// Convenience helper queuing [`AdminCommand::RebuildView`].
    pub fn rebuild_view(
        &self,
        partition: PartitionId,
        name: impl Into<String>,
    ) -> Result<u64, AdminQueueError> {
        self.submit(AdminCommand::RebuildView {
            partition,
            name: name.into(),
        })
    }

    /// Convenience helper queuing [`AdminCommand::AcceptLoss`].
    pub fn accept_loss(&self, partition: PartitionId) -> Result<u64, AdminQueueError> {
        self.submit(AdminCommand::AcceptLoss { partition })
    }

    /// Polls the current status of command `id` without blocking.
    pub fn command_status(&self, id: u64) -> AdminCommandStatus {
        self.queue.status(id)
    }
}

/// Follows higher `record.epoch` entries observed across `snapshots` up to
/// 8 hops starting from `local`, returning the highest-epoch record found.
#[doc(hidden)]
pub fn forget_target_record(local: &GroupRecord, snapshots: &[PartitionMembers]) -> GroupRecord {
    let mut target = local.clone();
    for _ in 0..8 {
        let mut next: Option<&GroupRecord> = None;
        for snap in snapshots {
            let rec = match &snap.state {
                PartitionSlotState::Active(a) => &a.info.record,
                PartitionSlotState::Retired { record, .. } => record,
                PartitionSlotState::Empty => continue,
            };
            if rec.epoch > target.epoch && next.is_none_or(|n| rec.epoch > n.epoch) {
                next = Some(rec);
            }
        }
        match next {
            Some(rec) => target = rec.clone(),
            None => break,
        }
    }
    target
}

/// Checks whether a strict majority of voting members in `target` report an
/// active member matching `(node, stint)` with `durable_epoch >= target.epoch`.
#[doc(hidden)]
pub fn check_forget_quorum(
    target: &GroupRecord,
    snapshots: &[PartitionMembers],
) -> Result<(usize, usize), (usize, usize)> {
    let need = zr_cluster::quorum(target.members.len());
    let mut confirmed = 0usize;
    for m in target.members.iter() {
        let ok = snapshots.iter().any(|snap| {
            snap.node == m.node
                && matches!(
                    &snap.state,
                    PartitionSlotState::Active(a)
                        if a.info.role == MemberRole::Member
                            && a.info.stint == m.stint
                            && a.durable_epoch.is_some_and(|de| de >= target.epoch)
                )
        });
        if ok {
            confirmed += 1;
        }
    }
    if confirmed >= need {
        Ok((confirmed, need))
    } else {
        Err((confirmed, need))
    }
}

/// Runs the `zr-rt-admin` thread loop until `queue.stop()` is called,
/// executing each queued command via `exec` and recording its outcome.
pub(crate) fn run_worker(
    queue: Arc<AdminQueue>,
    mut exec: impl FnMut(AdminCommand) -> Result<AdminOutcome, MembershipError>,
) {
    struct ExitGuard(Arc<AdminQueue>);
    impl Drop for ExitGuard {
        fn drop(&mut self) {
            self.0.mark_exited();
        }
    }
    let _guard = ExitGuard(queue.clone());
    while let Some((id, cmd)) = queue.next_job() {
        let result = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| exec(cmd))) {
            Ok(res) => res,
            Err(_) => Err(MembershipError::Failed(
                "runtime administration worker panicked while executing command".to_string(),
            )),
        };
        queue.complete(id, result);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zr_cluster::Member;

    #[test]
    fn expected_change_matches_each_kind_strictly() {
        let m4 = Member::new(
            4,
            99,
            vec![MemberAddress::new(AddressUse::Peer, "127.0.0.1:7004").unwrap()],
        )
        .unwrap();
        let add = MemberChange::Add(m4.clone());
        assert!(ExpectedChange::Add { node: 4, stint: 99 }.matches(&add));
        assert!(!ExpectedChange::Add { node: 4, stint: 98 }.matches(&add));
        assert!(ExpectedChange::Learner { node: 4, stint: 99 }.matches(&add));
        assert!(!ExpectedChange::Remove { node: 4, stint: 99 }.matches(&add));

        let rem = MemberChange::Remove { node: 2, stint: 0 };
        assert!(ExpectedChange::Remove { node: 2, stint: 0 }.matches(&rem));
        assert!(!ExpectedChange::Remove { node: 2, stint: 1 }.matches(&rem));
        assert!(!ExpectedChange::Learner { node: 2, stint: 0 }.matches(&rem));

        let rep = MemberChange::Replace {
            old_node: 1,
            old_stint: 7,
            new: m4,
        };
        assert!(
            ExpectedChange::Replace {
                old_node: 1,
                old_stint: 7,
                new_node: 4,
                new_stint: 99,
            }
            .matches(&rep)
        );
        assert!(
            !ExpectedChange::Replace {
                old_node: 1,
                old_stint: 8,
                new_node: 4,
                new_stint: 99,
            }
            .matches(&rep)
        );
        assert!(ExpectedChange::Learner { node: 4, stint: 99 }.matches(&rep));

        let na = MemberChange::NewAddress {
            node: 0,
            stint: 0,
            addresses: vec![MemberAddress::new(AddressUse::Peer, "127.0.0.1:7100").unwrap()],
        };
        assert!(ExpectedChange::NewAddress { node: 0, stint: 0 }.matches(&na));
        assert!(!ExpectedChange::NewAddress { node: 1, stint: 0 }.matches(&na));
    }

    #[test]
    fn admin_queue_bounds_waiting_retains_outcomes_and_handles_stop() {
        let queue = Arc::new(AdminQueue::new());
        let mut ids = Vec::new();
        for i in 0..MAX_ADMIN_QUEUE {
            let id = queue
                .submit(AdminCommand::Forget {
                    partition: i as u32,
                })
                .unwrap();
            ids.push(id);
            assert_eq!(queue.status(id), AdminCommandStatus::Pending);
        }
        assert_eq!(
            queue.submit(AdminCommand::Forget { partition: 999 }),
            Err(AdminQueueError::Full)
        );
        assert_eq!(queue.status(0), AdminCommandStatus::Unknown);
        assert_eq!(
            queue.status((MAX_ADMIN_QUEUE as u64) + 1),
            AdminCommandStatus::Unknown
        );

        let (first_id, _) = queue.next_job().unwrap();
        assert_eq!(first_id, ids[0]);
        queue.complete(
            first_id,
            Ok(AdminOutcome::Forgotten(ForgetResult {
                partition: 0,
                deleted_data: false,
                kept_tombstone: false,
                epoch: None,
            })),
        );
        assert!(matches!(
            queue.status(first_id),
            AdminCommandStatus::Done(AdminOutcome::Forgotten(_))
        ));

        queue.stop();
        assert_eq!(
            queue.submit(AdminCommand::Forget { partition: 0 }),
            Err(AdminQueueError::Stopped)
        );
        queue.mark_exited();
        assert_eq!(
            queue.status(ids[1]),
            AdminCommandStatus::Refused(MembershipError::ShuttingDown)
        );
    }
}
